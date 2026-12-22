//! Index behaviour, particularly the two secondary tables that exist because
//! neither platform's change feed is self-describing.

use syncapp_core::index::ContentHash;
use syncapp_core::index::{FileMeta, Index};
use syncapp_core::net::PeerId;

fn meta(id: u64, hash_byte: u8, size: u64) -> FileMeta {
    FileMeta {
        size,
        mtime_ns: 1_700_000_000_000_000_000,
        file_id: id,
        content_hash: ContentHash::from_stored([hash_byte; 32]),
        version: 1,
        generation: 1,
        flags: 0,
    }
}

fn device() -> PeerId {
    PeerId::synthetic(1)
}

fn open() -> (tempfile::TempDir, Index) {
    let dir = tempfile::tempdir().expect("tempdir");
    let index = Index::open_default(&dir.path().join("index.redb")).expect("open");
    (dir, index)
}

#[test]
fn round_trips_a_file() {
    let (_dir, index) = open();
    let m = meta(42, 0xAB, 1234);

    let mut ing = index.ingest().unwrap();
    ing.put(1, "a/b/c.txt", &m).unwrap();
    assert_eq!(ing.staged(), 1);
    ing.commit().unwrap();

    assert_eq!(index.get(1, "a/b/c.txt").unwrap(), Some(m));
    assert_eq!(index.get(1, "a/b/missing.txt").unwrap(), None);
    // Folders are separate key spaces, not a filter applied afterwards.
    assert_eq!(index.get(2, "a/b/c.txt").unwrap(), None);
}

#[test]
fn nothing_is_visible_before_commit() {
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    ing.put(1, "x", &meta(1, 1, 1)).unwrap();
    drop(ing); // an interrupted scan
    assert_eq!(index.get(1, "x").unwrap(), None);
}

/// The USN journal reports a deletion by file reference number and no name, so
/// this lookup is the only way to learn which path it meant.
#[test]
fn finds_a_path_by_file_id() {
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    ing.put(1, "docs/report.pdf", &meta(777, 1, 10)).unwrap();
    ing.commit().unwrap();

    assert_eq!(
        index.path_of(1, 777).unwrap().as_deref(),
        Some("docs/report.pdf")
    );
    assert_eq!(index.path_of(1, 778).unwrap(), None);
}

/// A file that vanishes and reappears with the same content is a rename, and
/// must transfer nothing.
#[test]
fn finds_every_path_with_the_same_content() {
    let (_dir, index) = open();
    let same = meta(1, 0x55, 4096);
    let other = FileMeta { file_id: 2, ..same };

    let mut ing = index.ingest().unwrap();
    ing.put(1, "original.bin", &same).unwrap();
    ing.put(1, "copy.bin", &other).unwrap();
    ing.put(1, "different.bin", &meta(3, 0x66, 4096)).unwrap();
    ing.commit().unwrap();

    let mut hits = index
        .by_hash(&ContentHash::from_stored([0x55; 32]))
        .unwrap();
    hits.sort();
    assert_eq!(
        hits,
        vec![(1, "copy.bin".to_string()), (1, "original.bin".to_string())]
    );
    assert!(
        index
            .by_hash(&ContentHash::from_stored([0x99; 32]))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn removing_clears_the_secondary_tables() {
    let (_dir, index) = open();
    let m = meta(99, 0x33, 512);

    let mut ing = index.ingest().unwrap();
    ing.put(1, "gone.txt", &m).unwrap();
    ing.commit().unwrap();

    let mut ing = index.ingest().unwrap();
    ing.remove(1, "gone.txt").unwrap();
    ing.commit().unwrap();

    assert_eq!(index.get(1, "gone.txt").unwrap(), None);
    // A stale id or hash entry would resurrect a deleted file as a phantom
    // rename source, so these matter as much as the primary row.
    assert_eq!(index.path_of(1, 99).unwrap(), None);
    assert!(
        index
            .by_hash(&ContentHash::from_stored([0x33; 32]))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn prefix_scan_stays_inside_its_subtree() {
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    for (i, p) in ["src/a.rs", "src/b.rs", "src2/c.rs", "tests/d.rs"]
        .iter()
        .enumerate()
    {
        ing.put(1, p, &meta(i as u64 + 1, i as u8, 1)).unwrap();
    }
    ing.put(2, "src/elsewhere.rs", &meta(9, 9, 1)).unwrap();
    ing.commit().unwrap();

    let got: Vec<String> = index
        .scan_prefix(1, "src/")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    // "src2/c.rs" shares the "src" prefix but not "src/", and folder 2 is a
    // different key space entirely.
    assert_eq!(got, vec!["src/a.rs", "src/b.rs"]);

    assert_eq!(index.count(1).unwrap(), 4);
    assert_eq!(index.count(2).unwrap(), 1);
}

/// The scanner rehashes only when this says something moved. Phase 0 measured
/// reading a cold small file at ~190 us against ~0.9 us to stat it, so a false
/// "changed" is 200x more expensive than it looks.
#[test]
fn detects_change_from_stat_alone() {
    let m = meta(5, 1, 1000);
    assert!(m.looks_unchanged(1000, m.mtime_ns, 5));
    assert!(!m.looks_unchanged(1001, m.mtime_ns, 5));
    assert!(!m.looks_unchanged(1000, m.mtime_ns + 1, 5));
    assert!(!m.looks_unchanged(1000, m.mtime_ns, 6));
    // An unknown id on either side is not evidence of a change: FAT32 and
    // network mounts do not always provide one.
    assert!(m.looks_unchanged(1000, m.mtime_ns, 0));
}

/// A live row carrying the tombstone sentinel is damage, not a content hash,
/// and the stat tuple must not be allowed to certify it. Left trusted, the
/// bytes never move again, so nothing rereads them and the row reconciles as
/// zeros against the peer's real hash for ever — 297 files that re-fetched
/// every session between two byte-for-byte identical folders.
#[test]
fn rehashes_a_live_row_whose_hash_is_the_tombstone_sentinel() {
    let damaged = meta(5, 0x00, 1000);
    assert!(
        !damaged.is_deleted(),
        "the row is live, only its hash is wrong"
    );
    assert!(!damaged.looks_unchanged(1000, damaged.mtime_ns, 5));

    // The identical row with any real hash is still trusted: this must not
    // become a reason to reread every file.
    let healthy = meta(5, 0x01, 1000);
    assert!(healthy.looks_unchanged(1000, healthy.mtime_ns, 5));
}

/// Deletions are found by marking, not by remembering every path the walk saw —
/// that set is the 398 MiB this whole design avoids.
#[test]
fn sweeping_removes_only_what_the_scan_missed() {
    let (_dir, index) = open();

    let gen1 = index.next_generation(1).unwrap();
    let mut ing = index.ingest().unwrap();
    for (i, p) in ["keep_a", "gone_b", "keep_c", "gone_d"].iter().enumerate() {
        let m = FileMeta {
            generation: gen1,
            ..meta(i as u64 + 1, i as u8, 1)
        };
        ing.put(1, p, &m).unwrap();
    }
    ing.commit().unwrap();

    // A second scan sees only the survivors and stamps them.
    let gen2 = index.next_generation(1).unwrap();
    assert!(gen2 > gen1, "generations must not repeat across runs");
    let mut ing = index.ingest().unwrap();
    for (i, p) in ["keep_a", "keep_c"].iter().enumerate() {
        let m = FileMeta {
            generation: gen2,
            ..meta(if i == 0 { 1 } else { 3 }, i as u8, 1)
        };
        ing.put(1, p, &m).unwrap();
    }
    ing.commit().unwrap();

    assert_eq!(index.sweep_stale(1, gen2, device()).unwrap(), 2);
    assert!(
        index
            .get(1, "keep_a")
            .unwrap()
            .is_some_and(|m| !m.is_deleted())
    );
    assert!(
        index
            .get(1, "keep_c")
            .unwrap()
            .is_some_and(|m| !m.is_deleted())
    );

    // A tombstone, not an absence. The row has to survive: a peer that removed
    // the row looks exactly like one that never had the file, and the deletion
    // would never travel.
    let gone = index
        .get(1, "gone_b")
        .unwrap()
        .expect("the row was removed");
    assert!(gone.is_deleted());
    // The tombstone remembers what it deleted — that is what lets the deletion
    // beat a stale copy of those exact bytes even when histories diverge — but
    // it *reconciles* as the sentinel, or it would look like the file it
    // replaced.
    assert_eq!(
        gone.content_hash,
        ContentHash::from_stored([1u8; 32]),
        "the deleted hash was not kept"
    );
    assert_eq!(gone.claim(), syncapp_core::index::Claim::Deleted);
    assert!(
        index
            .get(1, "gone_d")
            .unwrap()
            .is_some_and(|m| m.is_deleted())
    );

    // And it carries a history saying who deleted it, or no peer could tell the
    // deletion apart from an old copy of the file.
    assert_eq!(index.version_of(1, "gone_b").unwrap().get(&device()), 1);

    // Live count excludes them, because the deletion guard divides by it.
    assert_eq!(index.count(1).unwrap(), 2);
    assert_eq!(index.count_tombstones(1).unwrap(), 2);

    // Secondary tables have to follow, or a swept file becomes a phantom
    // rename source.
    assert!(index.path_of(1, 2).unwrap().is_none());

    // Nothing left to do the second time — and in particular the tombstones are
    // not re-deleted, which would bump their vectors on every scan and leave
    // them looking freshly deleted forever.
    assert_eq!(index.sweep_stale(1, gen2, device()).unwrap(), 0);
    assert_eq!(index.version_of(1, "gone_b").unwrap().get(&device()), 1);
}

/// Tombstones cannot be kept forever, and dropping one is what lets a long-away
/// peer offer a deleted file back as new. So the ageing has to be deliberate.
#[test]
fn tombstones_age_out() {
    let (_dir, index) = open();
    let gen1 = index.next_generation(1).unwrap();

    let mut ing = index.ingest().unwrap();
    for p in ["a", "b"] {
        let m = FileMeta {
            generation: gen1,
            ..meta(1, 0, 1)
        };
        ing.put(1, p, &m).unwrap();
    }
    ing.commit().unwrap();

    let gen2 = index.next_generation(1).unwrap();
    assert_eq!(index.sweep_stale(1, gen2, device()).unwrap(), 2);
    assert_eq!(index.count_tombstones(1).unwrap(), 2);

    // Nothing is old enough yet.
    let now = syncapp_core::index::now_ns();
    assert_eq!(index.sweep_tombstones(1, now - 1_000_000_000).unwrap(), 0);
    assert_eq!(index.count_tombstones(1).unwrap(), 2);

    // Past the cutoff they go for good, history and all.
    assert_eq!(index.sweep_tombstones(1, now + 1_000_000_000).unwrap(), 2);
    assert_eq!(index.count_tombstones(1).unwrap(), 0);
    assert!(index.get(1, "a").unwrap().is_none());
    assert!(index.version_of(1, "a").unwrap().is_empty());
}

/// The sweep pages through the folder in chunks, so it has to resume correctly
/// across more entries than one chunk holds.
#[test]
fn sweeping_pages_through_a_large_folder() {
    let (_dir, index) = open();
    const N: u64 = 25_000; // more than the 10k chunk

    let gen1 = index.next_generation(1).unwrap();
    let mut ing = index.ingest().unwrap();
    for i in 0..N {
        let m = FileMeta {
            generation: gen1,
            ..meta(i + 1, 0, 1)
        };
        ing.put(1, &format!("f{i:06}"), &m).unwrap();
    }
    ing.commit().unwrap();
    assert_eq!(index.count(1).unwrap(), N);

    // Restamp every fifth file; the rest should go.
    let gen2 = index.next_generation(1).unwrap();
    let mut ing = index.ingest().unwrap();
    let mut kept = 0u64;
    for i in (0..N).step_by(5) {
        let m = FileMeta {
            generation: gen2,
            ..meta(i + 1, 0, 1)
        };
        ing.put(1, &format!("f{i:06}"), &m).unwrap();
        kept += 1;
    }
    ing.commit().unwrap();

    assert_eq!(index.sweep_stale(1, gen2, device()).unwrap(), N - kept);
    assert_eq!(index.count(1).unwrap(), kept);
    assert_eq!(index.count_tombstones(1).unwrap(), N - kept);
}

#[test]
fn survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.redb");
    let m = meta(7, 0x77, 88);
    {
        let index = Index::open_default(&path).unwrap();
        let mut ing = index.ingest().unwrap();
        ing.put(1, "persist.txt", &m).unwrap();
        ing.commit().unwrap();
    }
    let index = Index::open_default(&path).unwrap();
    assert_eq!(index.get(1, "persist.txt").unwrap(), Some(m));
    assert_eq!(index.path_of(1, 7).unwrap().as_deref(), Some("persist.txt"));
}

/// The secondary tables follow an overwrite: an edited file is no longer found
/// under the hash it used to have, and a file that moved keeps its id when
/// the place it left is swept after the place it went to was written — the
/// order a full scan does them in.
#[test]
fn an_overwrite_leaves_no_stale_secondary_rows() {
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    ing.put(1, "a.txt", &meta(0, 0x11, 1)).unwrap();
    ing.put(1, "p.txt", &meta(5, 0x33, 1)).unwrap();
    ing.commit().unwrap();

    let mut ing = index.ingest().unwrap();
    ing.put(1, "a.txt", &meta(0, 0x22, 2)).unwrap();
    ing.put(1, "q.txt", &meta(5, 0x33, 1)).unwrap();
    let vv = ing.get_version(1, "p.txt").unwrap();
    ing.tombstone(1, "p.txt", 1, 1, ContentHash::from_stored([0x33; 32]), &vv)
        .unwrap();
    ing.commit().unwrap();

    assert!(
        index
            .by_hash(&ContentHash::from_stored([0x11; 32]))
            .unwrap()
            .is_empty(),
        "the old hash still names the edited file"
    );
    assert_eq!(
        index
            .by_hash(&ContentHash::from_stored([0x22; 32]))
            .unwrap(),
        vec![(1, "a.txt".to_string())]
    );
    assert_eq!(
        index
            .by_hash(&ContentHash::from_stored([0x33; 32]))
            .unwrap(),
        vec![(1, "q.txt".to_string())]
    );
    assert_eq!(
        index.path_of(1, 5).unwrap().as_deref(),
        Some("q.txt"),
        "sweeping the old place took the moved file's id with it"
    );
}

/// What lies directly in a directory, without reading the subtrees beside it.
///
/// Names that sort around the separator are the trap: `b-c.txt` and `b.txt`
/// come before `b/...` bytewise and `b0` after it, so a skip past `b/` that is
/// off by one either swallows a sibling or loops on the subdirectory.
#[test]
fn children_lists_files_and_steps_over_subdirectories() {
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    let paths = [
        "top.txt",
        "a/b-c.txt",
        "a/b.txt",
        "a/b/deep/1.txt",
        "a/b/deep/2.txt",
        "a/b/x.txt",
        "a/b0",
        "a/c/y.txt",
        "a/z.txt",
        "ab/elsewhere.txt",
    ];
    for (i, p) in paths.iter().enumerate() {
        ing.put(1, p, &meta(i as u64 + 1, i as u8, 1)).unwrap();
    }
    ing.put(2, "a/other-folder.txt", &meta(99, 9, 1)).unwrap();
    ing.commit().unwrap();

    let (files, dirs) = index.children(1, "a").unwrap();
    let names: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, ["a/b-c.txt", "a/b.txt", "a/b0", "a/z.txt"]);
    assert_eq!(dirs, ["b", "c"]);

    let (files, dirs) = index.children(1, "").unwrap();
    let names: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, ["top.txt"]);
    assert_eq!(dirs, ["a", "ab"]);

    let (files, dirs) = index.children(1, "a/b/deep").unwrap();
    assert_eq!(files.len(), 2);
    assert!(dirs.is_empty());
    assert_eq!(index.children(1, "missing").unwrap(), (vec![], vec![]));
}

/// One pass gives what three separate ones do.
#[test]
fn totals_agree_with_the_separate_counts() {
    let (dir, mut index) = open();
    let mut ing = index.ingest().unwrap();
    for i in 0..50u64 {
        ing.put(1, &format!("f{i:02}"), &meta(i + 1, i as u8 + 1, i * 10))
            .unwrap();
    }
    ing.put(2, "elsewhere", &meta(99, 9, 7)).unwrap();
    ing.commit().unwrap();
    // Everything older than generation 2 goes, but for what is vouched for.
    let gone = index
        .sweep_stale_where(1, 2, device(), |p| Ok(p < "f20"))
        .unwrap();
    assert_eq!(gone, 20);

    let t = index.totals(1).unwrap();
    assert_eq!((t.files, t.tombstones), (30, 20));
    assert_eq!(t.files, index.count(1).unwrap());
    assert_eq!(t.bytes, index.total_bytes(1).unwrap());
    assert_eq!(t.tombstones, index.count_tombstones(1).unwrap());

    // A small file is not worth compacting, whatever is in it.
    let file = dir.path().join("index.redb");
    assert_eq!(index.compact_if_bloated(&file).unwrap(), None);
}

/// A sweep that cannot ask about a path concludes nothing about any of them.
#[test]
fn a_sweep_that_cannot_look_buries_nothing() {
    use syncapp_core::index::Error;
    let (_dir, index) = open();
    let mut ing = index.ingest().unwrap();
    for i in 0..5u64 {
        ing.put(1, &format!("f{i}"), &meta(i + 1, 1, 1)).unwrap();
    }
    ing.commit().unwrap();
    let r = index.sweep_stale_where(1, 2, device(), |p| {
        if p == "f3" {
            Err(Error::Unreachable("unplugged".into()))
        } else {
            Ok(true)
        }
    });
    assert!(r.is_err());
    assert_eq!(index.count(1).unwrap(), 5);
}
