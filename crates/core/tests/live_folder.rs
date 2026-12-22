//! A folder somebody is working in while it syncs.
//!
//! Reconciliation describes a moment, and files are asked for after it. On a
//! folder with a browser profile, a log, a `git fetch` on a timer, some file
//! asked for has always moved on by the time it is read — and the side serving
//! it used to say nothing at all about such a file. The side that asked went
//! on waiting for it, never reached the end of the session, and so never
//! applied the deletions that wait for the end: measured live as "сессия
//! зависла без ответа" on every sync, and deletions that never arrived.
//!
//! Every test here changes a file at the worst moment — between the look that
//! decided how to send it and the read that sends it — and asserts the one
//! thing that was missing: both sides finish.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::{self, FileHandle, FileSystem, Meta, RealFs};
use syncapp_core::index::{ContentHash, FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::safety::DeletionGuard;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::Session;
use syncapp_core::wire::Frame;
use syncapp_core::{CONTROL_DIR, walk};

const FOLDER: FolderId = 1;

/// Something that happens to a file.
type Trap = Box<dyn FnOnce() + Send>;

/// The real filesystem, with one thing able to happen to one file at the
/// moment it is read.
struct Live {
    real: RealFs,
    /// Runs once, just before the first read of this path.
    trap: Mutex<Option<(PathBuf, Trap)>>,
    /// Reads of this path fail the way a file another program holds open does.
    locked: Mutex<Option<PathBuf>>,
}

impl Live {
    fn new() -> Self {
        Self {
            real: RealFs::new(),
            trap: Mutex::new(None),
            locked: Mutex::new(None),
        }
    }

    fn before_read(&self, path: PathBuf, act: impl FnOnce() + Send + 'static) {
        *self.trap.lock().unwrap() = Some((path, Box::new(act)));
    }

    fn lock(&self, path: PathBuf) {
        *self.locked.lock().unwrap() = Some(path);
    }

    fn reading(&self, path: &Path) -> fs::Result<()> {
        let sprung = {
            let mut trap = self.trap.lock().unwrap();
            match trap.as_ref() {
                Some((p, _)) if p == path => trap.take(),
                _ => None,
            }
        };
        if let Some((_, act)) = sprung {
            act();
        }
        if self.locked.lock().unwrap().as_deref() == Some(path) {
            return Err(fs::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "held open by another program",
            )));
        }
        Ok(())
    }
}

impl FileSystem for Live {
    fn create(&self, path: &Path) -> fs::Result<FileHandle> {
        self.real.create(path)
    }
    fn write_all(&self, f: &mut FileHandle, buf: &[u8]) -> fs::Result<()> {
        self.real.write_all(f, buf)
    }
    fn flush_file(&self, f: &FileHandle) -> fs::Result<()> {
        self.real.flush_file(f)
    }
    fn barrier(&self, f: &FileHandle) -> fs::Result<()> {
        self.real.barrier(f)
    }
    fn close(&self, f: FileHandle) -> fs::Result<()> {
        self.real.close(f)
    }
    fn rename(&self, from: &Path, to: &Path) -> fs::Result<()> {
        self.real.rename(from, to)
    }
    fn sync_dir(&self, path: &Path) -> fs::Result<()> {
        self.real.sync_dir(path)
    }
    fn remove(&self, path: &Path) -> fs::Result<()> {
        self.real.remove(path)
    }
    fn create_dir(&self, path: &Path) -> fs::Result<()> {
        self.real.create_dir(path)
    }
    fn create_dir_all(&self, path: &Path) -> fs::Result<()> {
        self.real.create_dir_all(path)
    }
    fn read(&self, path: &Path) -> fs::Result<Vec<u8>> {
        self.reading(path)?;
        self.real.read(path)
    }
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> fs::Result<Vec<u8>> {
        self.reading(path)?;
        self.real.read_at(path, offset, len)
    }
    fn write_at(&self, path: &Path, offset: u64, buf: &[u8]) -> fs::Result<()> {
        self.real.write_at(path, offset, buf)
    }
    fn set_len(&self, path: &Path, len: u64) -> fs::Result<()> {
        self.real.set_len(path, len)
    }
    fn metadata(&self, path: &Path) -> fs::Result<Meta> {
        self.real.metadata(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.real.exists(path)
    }
    fn read_dir(&self, path: &Path) -> fs::Result<Vec<PathBuf>> {
        self.real.read_dir(path)
    }
}

struct Peer {
    _dir: tempfile::TempDir,
    root: PathBuf,
    index: Index,
    device: PeerId,
}

fn peer(name: &str) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(name);
    std::fs::create_dir_all(&root).unwrap();
    let index = Index::open_default(&dir.path().join("index.redb")).expect("index");
    Peer {
        _dir: dir,
        root,
        index,
        device: PeerId::synthetic(name.as_bytes()[0]),
    }
}

fn put(root: &Path, files: &[(&str, &[u8])]) {
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(*n, c.to_vec()))
        .collect();
    Applier::flat(&RealFs::new(), root, 64)
        .write_batch(&specs)
        .unwrap();
}

fn reindex(p: &Peer) {
    let rules = syncapp_core::ignore_rules::IgnoreRules::load(&p.root).map(std::sync::Arc::new);
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .rules(rules.clone())
        .scan(walk::walk_with(&p.root, 0, rules), |e| {
            walk::hash_file(&p.root, e)
        })
        .expect("scan");
}

fn session<'a>(fs: &'a Live, p: &'a Peer) -> Session<'a, Live> {
    Session::new(fs, &p.index, FOLDER, &p.root)
        .deletion_guard(DeletionGuard::disabled())
        .device(p.device)
}

/// Runs the two sides until neither has anything to say. `before` sees every
/// frame on its way to `a`, the side whose folder is being worked in.
fn drive(a: &mut Session<'_, Live>, b: &mut Session<'_, Live>, mut before: impl FnMut(&Frame)) {
    let mut to_b = a.start().expect("start");
    let mut to_a: Vec<Frame> = Vec::new();
    for _ in 0..10_000 {
        let (mut next_a, mut next_b) = (Vec::new(), Vec::new());
        for f in to_b.drain(..) {
            next_a.extend(b.handle(f).expect("b handles"));
        }
        for f in to_a.drain(..) {
            before(&f);
            next_b.extend(a.handle(f).expect("a handles"));
        }
        if next_a.is_empty() && next_b.is_empty() {
            next_b.extend(a.nudge());
            next_a.extend(b.nudge());
            if next_a.is_empty() && next_b.is_empty() {
                return;
            }
        }
        to_a = next_a;
        to_b = next_b;
    }
    panic!("the two sides never stopped talking");
}

/// One sync between the two, nothing interfering beyond what `fs` was told.
fn sync(fs: &Live, a: &Peer, b: &Peer) -> (bool, bool) {
    let mut sa = session(fs, a);
    let mut sb = session(fs, b);
    drive(&mut sa, &mut sb, |_| {});
    (sa.is_done(), sb.is_done())
}

fn body(p: &Peer, name: &str) -> Option<Vec<u8>> {
    std::fs::read(walk::full_path(&p.root, name)).ok()
}

fn trashed(p: &Peer) -> usize {
    fn count(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .map(|d| {
                d.flatten()
                    .map(|e| {
                        if e.path().is_dir() {
                            count(&e.path())
                        } else {
                            1
                        }
                    })
                    .sum()
            })
            .unwrap_or(0)
    }
    count(&p.root.join(CONTROL_DIR).join("trash"))
}

/// Three blocks and a bit: large enough to travel as a block map.
fn large(seed: u8) -> Vec<u8> {
    (0..3 * 1024 * 1024 + 4321u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(seed as u32) % 251) as u8)
        .collect()
}

/// The headline. A small file is rewritten between the look and the read, as
/// a log or a browser's session file is all day. What is on the disk travels,
/// labelled as what it is, and nothing is left waiting.
#[test]
fn a_small_file_rewritten_as_it_is_read_still_arrives() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&a.root, &[("notes.txt", b"first"), ("other.txt", b"calm")]);
    reindex(&a);

    let target = walk::full_path(&a.root, "notes.txt");
    let again = target.clone();
    fs.before_read(target, move || {
        std::fs::write(&again, b"second, and longer").unwrap()
    });

    let (a_done, b_done) = sync(&fs, &a, &b);
    assert!(
        a_done && b_done,
        "the session never ended (a {a_done}, b {b_done}): the file that \
         changed was never answered for"
    );
    assert_eq!(
        body(&b, "notes.txt").as_deref(),
        Some(&b"second, and longer"[..]),
        "what was on the disk is what should have travelled"
    );
    assert_eq!(body(&b, "other.txt").as_deref(), Some(&b"calm"[..]));

    // Sent with the history of those bytes, so the pair is settled: the index
    // on the sending side describes what it sent.
    assert_eq!(
        a.index.get(FOLDER, "notes.txt").unwrap().unwrap().content_hash,
        ContentHash::of(b"second, and longer")
    );
    let mut sa = session(&fs, &a);
    let mut sb = session(&fs, &b);
    drive(&mut sa, &mut sb, |_| {});
    assert_eq!(sa.stats().files_received + sb.stats().files_received, 0);
    assert_eq!(sa.stats().conflicts + sb.stats().conflicts, 0);
}

/// The file is gone by the time it is read. That is a deletion, and it is
/// said as one — not left for the peer to work out from silence.
#[test]
fn a_small_file_removed_as_it_is_read_travels_as_a_deletion() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    for p in [&a, &b] {
        put(&p.root, &[("note.txt", b"old"), ("stay.txt", b"here")]);
        reindex(p);
    }
    put(&a.root, &[("note.txt", b"edited on a")]);
    reindex(&a);

    let target = walk::full_path(&a.root, "note.txt");
    let gone = target.clone();
    fs.before_read(target, move || std::fs::remove_file(&gone).unwrap());

    let (a_done, b_done) = sync(&fs, &a, &b);
    assert!(
        a_done && b_done,
        "the session never ended (a {a_done}, b {b_done})"
    );
    assert_eq!(body(&b, "note.txt"), None, "the deletion did not arrive");
    assert_eq!(trashed(&b), 1, "and what it removed is in the trash");
    assert_eq!(body(&b, "stay.txt").as_deref(), Some(&b"here"[..]));
}

/// A large file changes while its block map is being read. The map that was
/// read describes what was read, and that is what is offered.
#[test]
fn a_large_file_rewritten_as_it_is_mapped_still_arrives() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&a.root, &[("big.bin", &large(1))]);
    reindex(&a);

    let target = walk::full_path(&a.root, "big.bin");
    let again = target.clone();
    fs.before_read(target, move || std::fs::write(&again, large(2)).unwrap());

    let (a_done, b_done) = sync(&fs, &a, &b);
    assert!(
        a_done && b_done,
        "the session never ended (a {a_done}, b {b_done})"
    );
    assert_eq!(body(&b, "big.bin"), Some(large(2)));
}

/// A large file disappears after its map was sent and before its blocks were
/// asked for. There is nothing to send — and the peer is told so, because it
/// is holding a window open for those blocks.
///
/// This is also the symptom that was reported: a deletion made on the same
/// machine must still reach the other one in the same sync, which it only
/// does if the session gets to its end.
#[test]
fn a_large_file_gone_before_its_blocks_does_not_hold_up_the_deletions() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    for p in [&a, &b] {
        put(&p.root, &[("old.txt", b"to be deleted"), ("keep.txt", b"k")]);
        reindex(p);
    }
    std::fs::remove_file(walk::full_path(&a.root, "old.txt")).unwrap();
    put(&a.root, &[("busy.bin", &large(3))]);
    reindex(&a);

    let busy = walk::full_path(&a.root, "busy.bin");
    let mut sa = session(&fs, &a);
    let mut sb = session(&fs, &b);
    drive(&mut sa, &mut sb, |f| {
        if matches!(f, Frame::WantBlocks { .. }) && busy.exists() {
            std::fs::remove_file(&busy).unwrap();
        }
    });

    assert!(
        sa.is_done() && sb.is_done(),
        "the session never ended (a {}, b {}): blocks were asked for and \
         nothing came back",
        sa.is_done(),
        sb.is_done()
    );
    assert_eq!(
        body(&b, "old.txt"),
        None,
        "a deletion waits for the end of the session, and the session has to \
         reach it"
    );
    assert_eq!(sb.stats().deletions_applied, 1);
    assert_eq!(body(&b, "busy.bin"), None, "half a file was put in place");
}

/// A file another program holds open cannot be read at all. On Windows that
/// is an error, not an absence — and it used to end the whole session, for
/// every file in it, every time.
#[test]
fn a_file_that_cannot_be_read_costs_only_itself() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    put(
        &a.root,
        &[("held.db", b"somebody's database"), ("free.txt", b"free")],
    );
    reindex(&a);
    fs.lock(walk::full_path(&a.root, "held.db"));

    let (a_done, b_done) = sync(&fs, &a, &b);
    assert!(
        a_done && b_done,
        "the session never ended (a {a_done}, b {b_done})"
    );
    assert_eq!(body(&b, "free.txt").as_deref(), Some(&b"free"[..]));
    assert_eq!(body(&b, "held.db"), None);
}

/// A path the folder's rules now keep at home is still in the index until the
/// next full scan, so the peer can ask for it. It is declined out loud.
#[test]
fn a_path_the_rules_now_keep_here_is_declined_not_ignored() {
    let fs = Live::new();
    let (a, b) = (peer("a"), peer("b"));
    put(
        &a.root,
        &[("profile/cookies.db", b"private"), ("readme.txt", b"hello")],
    );
    reindex(&a);
    // Added after the scan: the row for the profile is still there.
    std::fs::write(a.root.join(".syncignore"), "profile/\n").unwrap();

    let mut sa = session(&fs, &a);
    let mut sb = session(&fs, &b);
    drive(&mut sa, &mut sb, |_| {});

    assert!(
        sa.is_done() && sb.is_done(),
        "the session never ended (a {}, b {})",
        sa.is_done(),
        sb.is_done()
    );
    assert_eq!(body(&b, "readme.txt").as_deref(), Some(&b"hello"[..]));
    assert_eq!(body(&b, "profile/cookies.db"), None);
    // And both sides can say what happened, by name.
    assert_eq!(sa.stats().declined, 1);
    assert_eq!(sb.stats().unsent, 1);
    assert_eq!(sb.stats().unsent_paths, vec!["profile/cookies.db".to_string()]);
}

/// The rule itself, at the level of frames: whatever is asked for, the answer
/// names every path — here one that was never in the folder at all.
#[test]
fn every_path_asked_for_is_answered() {
    let fs = Live::new();
    let a = peer("a");
    put(&a.root, &[("real.txt", b"real")]);
    reindex(&a);

    let mut sa = session(&fs, &a);
    sa.handle(Frame::Hello {
        folder: FOLDER,
        protocol: syncapp_core::wire::VERSION,
        files: 0,
        bytes: 0,
    })
    .unwrap();
    let asked = ["real.txt", "never-was.txt", "../outside.txt"];
    let out = sa
        .handle(Frame::Want {
            paths: asked.iter().map(|s| s.to_string()).collect(),
        })
        .unwrap();

    let mut answered: Vec<String> = Vec::new();
    for f in &out {
        match f {
            Frame::Bundle(b) => answered.extend(b.files.iter().map(|f| f.path.clone())),
            Frame::BlockMap { path, .. } => answered.push(path.clone()),
            Frame::Unsent { paths } => answered.extend(paths.iter().cloned()),
            _ => {}
        }
    }
    answered.sort();
    let mut want: Vec<String> = asked.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(answered, want, "frames: {out:?}");

    // The same for blocks of a file that is not there to give them.
    let out = sa
        .handle(Frame::WantBlocks {
            path: "never-was.txt".into(),
            indices: vec![0, 1],
        })
        .unwrap();
    assert_eq!(
        out,
        vec![Frame::Unsent {
            paths: vec!["never-was.txt".into()]
        }]
    );
}
