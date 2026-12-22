//! What a paired machine may and may not make this one do.
//!
//! Pairing trusts a device with one folder. Every path that arrives over the
//! wire is joined onto that folder's root before anything is read, written or
//! deleted, and a join does not confine: `..` climbs out, and an absolute path
//! replaces the root. None of it was checked, so a paired machine that was
//! compromised — or simply ran a bug — could write into the Startup folder,
//! delete through a tombstone for `../`, or read the device key through a
//! block request. These tests hand a session the frames such a peer would
//! send, directly, and look at the disk afterwards.

use syncapp_core::fs::RealFs;
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{BLOCKS_IN_FLIGHT, Session};
use syncapp_core::transfer::{Bundle, BundledFile};
use syncapp_core::versions::VersionVector;
use syncapp_core::walk;
use syncapp_core::wire::Frame;

const FOLDER: FolderId = 1;

struct Side {
    _dir: tempfile::TempDir,
    /// Beside the folder, where nothing from the peer may ever land.
    outside: std::path::PathBuf,
    root: std::path::PathBuf,
    index: Index,
}

fn side(name: &str) -> Side {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(name);
    std::fs::create_dir_all(&root).unwrap();
    let index = Index::open_default(&dir.path().join("index.redb")).unwrap();
    Side {
        outside: dir.path().to_path_buf(),
        _dir: dir,
        root,
        index,
    }
}

fn reindex(s: &Side) {
    Scanner::new(&s.index, FOLDER)
        .device(PeerId::synthetic(b's'))
        .rules(syncapp_core::ignore_rules::IgnoreRules::load(&s.root).map(std::sync::Arc::new))
        .scan(
            walk::walk_with(
                &s.root,
                0,
                syncapp_core::ignore_rules::IgnoreRules::load(&s.root).map(std::sync::Arc::new),
            ),
            |e| walk::hash_file(&s.root, e),
        )
        .unwrap();
}

/// A session that has been greeted, as one is before it ever asks for files.
fn greeted<'a>(fs: &'a RealFs, s: &'a Side) -> Session<'a, RealFs> {
    let mut session = Session::new(fs, &s.index, FOLDER, &s.root);
    session
        .handle(Frame::Hello {
            folder: FOLDER,
            protocol: syncapp_core::wire::VERSION,
            files: 0,
            bytes: 0,
        })
        .unwrap();
    session
}

fn newer() -> VersionVector {
    let mut v = VersionVector::new();
    v.bump(PeerId::synthetic(b'p'));
    v.bump(PeerId::synthetic(b'p'));
    v
}

fn file(path: &str, content: Option<&[u8]>) -> BundledFile {
    BundledFile {
        path: path.to_string(),
        content: content.map(<[u8]>::to_vec),
        was: None,
        version: newer(),
    }
}

#[test]
fn names_that_would_leave_the_folder_are_not_safe() {
    for bad in [
        "",
        "..",
        "../x",
        "a/../../x",
        "a/./b",
        "/etc/passwd",
        "a//b",
        "a/",
        ".syncapp/trash/x",
        ".syncapp",
        "nul\0byte",
    ] {
        assert!(!walk::is_safe_rel(bad), "{bad:?} was let through");
    }
    if cfg!(windows) {
        for bad in [
            r"a\..\..\x",
            "C:/Windows/x",
            "file.txt:stream",
            "CON",
            "a/nul.txt",
            "COM1.log",
        ] {
            assert!(
                !walk::is_safe_rel(bad),
                "{bad:?} was let through on Windows"
            );
        }
    }
    for good in [
        "a.txt",
        "deep/nested/file.bin",
        "..hidden/x",
        "x..y",
        ".syncapp-notes.txt",
        "export-tg/чат/фото.jpg",
        "COM10.txt",
    ] {
        assert!(walk::is_safe_rel(good), "{good:?} was refused");
    }
}

/// Files and deletions naming paths outside the folder are dropped before
/// anything touches the disk; the honest ones beside them still land.
#[test]
fn a_bundle_cannot_write_or_delete_outside_the_folder() {
    let fs = RealFs::new();
    let s = side("root");
    let victim = s.outside.join("victim.txt");
    std::fs::write(&victim, b"not yours").unwrap();
    reindex(&s);

    let mut session = greeted(&fs, &s);
    let bundle = Bundle {
        files: vec![
            file("../escape.txt", Some(b"evil")),
            file("a/../../escape2.txt", Some(b"evil")),
            file(".syncapp/trash/planted", Some(b"evil")),
            file("../victim.txt", None),
            file("honest.txt", Some(b"fine")),
        ],
    };
    session.handle(Frame::Bundle(bundle)).unwrap();

    assert!(
        !s.outside.join("escape.txt").exists(),
        "a write escaped the folder"
    );
    assert!(
        !s.outside.join("escape2.txt").exists(),
        "a write escaped the folder"
    );
    assert!(
        !s.root.join(".syncapp/trash/planted").exists(),
        "a write reached the trash"
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"not yours",
        "a deletion escaped the folder"
    );
    assert_eq!(std::fs::read(s.root.join("honest.txt")).unwrap(), b"fine");
    assert_eq!(session.stats().refused_incoming, 4);
}

/// The same for a large file's block map: refused before a block is asked for.
#[test]
fn a_block_map_outside_the_folder_is_refused() {
    let fs = RealFs::new();
    let s = side("root");
    reindex(&s);
    let mut session = greeted(&fs, &s);
    let out = session
        .handle(Frame::BlockMap {
            path: "../big.bin".into(),
            blocks: vec![syncapp_core::transfer::BlockHash::from_stored([7u8; 32]); 3],
            hash: syncapp_core::index::ContentHash::from_stored([8u8; 32]),
            version: newer(),
        })
        .unwrap();
    assert!(out.is_empty(), "blocks were asked for: {out:?}");
    assert_eq!(session.stats().refused_incoming, 1);
}

/// Blocks are served only for what the folder offers: a live, indexed file
/// inside it, and nothing its rules keep local.
#[test]
fn blocks_are_served_only_for_files_the_folder_offers() {
    let fs = RealFs::new();
    let s = side("root");
    let big = vec![b'x'; 200 * 1024];
    std::fs::write(s.root.join("shared.bin"), &big).unwrap();
    std::fs::create_dir_all(s.root.join("private")).unwrap();
    std::fs::write(s.root.join("private/key.bin"), &big).unwrap();
    std::fs::write(s.root.join(".syncignore"), "private/\n").unwrap();
    std::fs::write(s.outside.join("secret.bin"), &big).unwrap();
    reindex(&s);
    // Written after the scan: on disk, not in the index.
    std::fs::write(s.root.join("unindexed.bin"), &big).unwrap();

    let mut session = Session::new(&fs, &s.index, FOLDER, &s.root);
    let ask = |session: &mut Session<'_, RealFs>, path: &str| {
        session
            .handle(Frame::WantBlocks {
                path: path.into(),
                indices: vec![0],
            })
            .unwrap()
    };
    assert!(
        matches!(
            ask(&mut session, "shared.bin").as_slice(),
            [Frame::Blocks { .. }]
        ),
        "an offered file was not served"
    );
    for refused in [
        "../secret.bin",
        "private/key.bin",
        "unindexed.bin",
        ".syncapp/x",
    ] {
        // Declined, and in the same words whatever the reason: the answer
        // carries no bytes and does not say whether the file exists.
        assert_eq!(
            ask(&mut session, refused),
            vec![Frame::Unsent {
                paths: vec![refused.to_string()]
            }],
            "{refused} was served"
        );
    }
}

/// Content that arrives before any greeting is nobody's answer to anything.
#[test]
fn content_before_a_greeting_is_not_written() {
    let fs = RealFs::new();
    let s = side("root");
    reindex(&s);
    let mut session = Session::new(&fs, &s.index, FOLDER, &s.root);
    session
        .handle(Frame::Bundle(Bundle {
            files: vec![file("stray.txt", Some(b"late"))],
        }))
        .unwrap();
    assert!(!s.root.join("stray.txt").exists());
    assert_eq!(session.stats().refused_incoming, 1);
}

/// A file larger than the window arrives whole, without either side ever
/// having more of it in flight than the window allows.
///
/// The first version asked for every missing block in one request — for a
/// file missing entirely, the whole file, read into memory on the serving side
/// before a byte was sent — and re-hashed the whole partial on every frame
/// that landed, quadratic in the size of the file.
#[test]
fn a_file_larger_than_the_window_arrives_within_it() {
    let fs = RealFs::new();
    let (a, b) = (side("a"), side("b"));
    let blocks = BLOCKS_IN_FLIGHT + 3;
    let size = blocks * syncapp_core::transfer::BLOCK - 1234;
    let body: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(a.root.join("video.bin"), &body).unwrap();
    reindex(&a);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);

    // `session::run_to_completion`, watching every request b makes.
    let mut to_a = sb.start().unwrap();
    let mut to_b: Vec<Frame> = Vec::new();
    let (mut asked, mut most) = (0usize, 0usize);
    for _ in 0..100_000 {
        let mut next_a = Vec::new();
        let mut next_b = Vec::new();
        for f in to_a.drain(..) {
            if let Frame::WantBlocks { indices, .. } = &f {
                asked += indices.len();
                most = most.max(indices.len());
            }
            next_b.extend(sa.handle(f).unwrap());
        }
        for f in to_b.drain(..) {
            if let Frame::Blocks { blocks, .. } = &f {
                asked = asked.saturating_sub(blocks.len());
            }
            next_a.extend(sb.handle(f).unwrap());
        }
        assert!(asked <= BLOCKS_IN_FLIGHT, "{asked} blocks in flight");
        if next_a.is_empty() && next_b.is_empty() {
            next_a.extend(sb.nudge());
            next_b.extend(sa.nudge());
            if next_a.is_empty() && next_b.is_empty() {
                break;
            }
        }
        to_a = next_a;
        to_b = next_b;
    }

    assert!(
        most <= BLOCKS_IN_FLIGHT,
        "one request asked for {most} blocks"
    );
    assert_eq!(std::fs::read(b.root.join("video.bin")).unwrap(), body);
    assert!(sa.is_done() && sb.is_done(), "the sessions did not finish");
}
