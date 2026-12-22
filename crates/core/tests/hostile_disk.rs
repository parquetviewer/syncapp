//! A disk that says no.
//!
//! The engine has to tell three things apart that all look like "I could not
//! get at this file": it is gone, it is there and cannot be reached right
//! now, and it is there under a name the walk does not list. Only the first is
//! a deletion, and a deletion is the one conclusion that travels: recorded
//! here, it removes the file on every other machine. And a file that cannot be
//! written here is one file's problem, not the whole sync's.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use syncapp_core::fs::{self, FileHandle, FileSystem, Meta, RealFs};
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::safety::DeletionGuard;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{Session, SessionStats};
use syncapp_core::walk;
use syncapp_core::watcher::Changes;
use syncapp_core::wire::Frame;

const FOLDER: FolderId = 1;

/// The real filesystem, with some files another program holds open: they can
/// be looked at, and neither read, replaced nor removed.
///
/// And, when asked, a folder that is moved away part-way through.
#[derive(Default)]
struct Held {
    real: RealFs,
    open: Mutex<BTreeSet<PathBuf>>,
    leaving: Mutex<Option<Leaving>>,
}

/// `root` becomes `away` once `after` more operations have been asked for.
struct Leaving {
    after: usize,
    root: PathBuf,
    away: PathBuf,
}

impl Held {
    fn hold(&self, p: PathBuf) {
        self.open.lock().unwrap().insert(p);
    }
    fn release(&self) {
        self.open.lock().unwrap().clear();
    }
    fn leave_after(&self, after: usize, root: &Path, away: &Path) {
        *self.leaving.lock().unwrap() = Some(Leaving {
            after,
            root: root.into(),
            away: away.into(),
        });
    }
    /// Counts one operation. Windows does not move a folder with a file open
    /// in it, so a move that fails is tried again at the next.
    fn step(&self) {
        let mut l = self.leaving.lock().unwrap();
        if let Some(w) = l.as_mut() {
            if w.after > 0 {
                w.after -= 1;
            } else if std::fs::rename(&w.root, &w.away).is_ok() {
                *l = None;
            }
        }
    }
    fn check(&self, p: &Path) -> fs::Result<()> {
        if self.open.lock().unwrap().contains(p) {
            return Err(fs::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "held open by another program",
            )));
        }
        Ok(())
    }
}

impl FileSystem for Held {
    fn create(&self, path: &Path) -> fs::Result<FileHandle> {
        self.step();
        self.check(path)?;
        self.real.create(path)
    }
    fn write_all(&self, f: &mut FileHandle, buf: &[u8]) -> fs::Result<()> {
        self.step();
        self.real.write_all(f, buf)
    }
    fn flush_file(&self, f: &FileHandle) -> fs::Result<()> {
        self.step();
        self.real.flush_file(f)
    }
    fn barrier(&self, f: &FileHandle) -> fs::Result<()> {
        self.step();
        self.real.barrier(f)
    }
    fn close(&self, f: FileHandle) -> fs::Result<()> {
        self.step();
        self.real.close(f)
    }
    fn rename(&self, from: &Path, to: &Path) -> fs::Result<()> {
        self.step();
        self.check(from)?;
        self.check(to)?;
        self.real.rename(from, to)
    }
    fn sync_dir(&self, path: &Path) -> fs::Result<()> {
        self.step();
        self.real.sync_dir(path)
    }
    fn remove(&self, path: &Path) -> fs::Result<()> {
        self.step();
        self.check(path)?;
        self.real.remove(path)
    }
    fn create_dir(&self, path: &Path) -> fs::Result<()> {
        self.step();
        self.real.create_dir(path)
    }
    fn create_dir_all(&self, path: &Path) -> fs::Result<()> {
        self.step();
        self.real.create_dir_all(path)
    }
    fn read(&self, path: &Path) -> fs::Result<Vec<u8>> {
        self.step();
        self.check(path)?;
        self.real.read(path)
    }
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> fs::Result<Vec<u8>> {
        self.step();
        self.check(path)?;
        self.real.read_at(path, offset, len)
    }
    fn write_at(&self, path: &Path, offset: u64, buf: &[u8]) -> fs::Result<()> {
        self.step();
        self.check(path)?;
        self.real.write_at(path, offset, buf)
    }
    fn set_len(&self, path: &Path, len: u64) -> fs::Result<()> {
        self.step();
        self.real.set_len(path, len)
    }
    fn metadata(&self, path: &Path) -> fs::Result<Meta> {
        self.step();
        self.real.metadata(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.step();
        self.real.exists(path)
    }
    fn read_dir(&self, path: &Path) -> fs::Result<Vec<PathBuf>> {
        self.step();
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

fn put(p: &Peer, rel: &str, body: &[u8]) {
    let full = p.root.join(rel);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, body).unwrap();
}

/// A full scan, the way the daemon runs one.
fn scan(p: &Peer) -> syncapp_core::scanner::ScanStats {
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .scan_folder(&p.root)
        .expect("scan")
}

/// One poll of the change feed naming these paths.
fn feed(p: &Peer, paths: &[&str]) {
    let mut c = Changes::default();
    c.paths.extend(paths.iter().map(|s| s.to_string()));
    c.apply(&p.index, FOLDER, &p.root, p.device).expect("apply");
}

fn live(p: &Peer) -> Vec<String> {
    let mut v = Vec::new();
    p.index
        .for_each(FOLDER, |path, m| {
            if !m.is_deleted() {
                v.push(path.to_string());
            }
            Ok(())
        })
        .unwrap();
    v
}

fn on_disk(p: &Peer) -> Vec<String> {
    let mut v: Vec<String> = walk::walk(&p.root, 0).map(|e| e.path).collect();
    v.sort();
    v
}

fn body(p: &Peer, rel: &str) -> Vec<u8> {
    std::fs::read(p.root.join(rel)).unwrap_or_default()
}

/// One sync, `fa` under `a` and `fb` under `b`. An error on either side is an
/// error here: nothing in these tests is allowed to end a session.
fn sync_on(
    fa: &Held,
    a: &Peer,
    fb: &Held,
    b: &Peer,
) -> Result<(SessionStats, SessionStats), String> {
    let mut sa = Session::new(fa, &a.index, FOLDER, &a.root)
        .deletion_guard(DeletionGuard::disabled())
        .device(a.device);
    let mut sb = Session::new(fb, &b.index, FOLDER, &b.root)
        .deletion_guard(DeletionGuard::disabled())
        .device(b.device);
    let mut to_b = sa.start().map_err(|e| e.to_string())?;
    let mut to_a: Vec<Frame> = Vec::new();
    for _ in 0..10_000 {
        let (mut na, mut nb) = (Vec::new(), Vec::new());
        for f in to_b.drain(..) {
            na.extend(sb.handle(f).map_err(|e| format!("b: {e}"))?);
        }
        for f in to_a.drain(..) {
            nb.extend(sa.handle(f).map_err(|e| format!("a: {e}"))?);
        }
        if na.is_empty() && nb.is_empty() {
            nb.extend(sa.nudge());
            na.extend(sb.nudge());
            if na.is_empty() && nb.is_empty() {
                break;
            }
        }
        to_a = na;
        to_b = nb;
    }
    if !(sa.is_done() && sb.is_done()) {
        return Err("the session never finished".into());
    }
    Ok((sa.stats(), sb.stats()))
}

fn sync(a: &Peer, b: &Peer) {
    let f = Held::default();
    sync_on(&f, a, &f, b).expect("sync");
}

fn large(seed: u8) -> Vec<u8> {
    (0..400_000u32).map(|i| (i % 251) as u8 ^ seed).collect()
}

// ---------------------------------------------------------------------------
// Absent, or merely out of reach
// ---------------------------------------------------------------------------

/// The root is not there: an unplugged drive, a share that went away. Every
/// file in the folder is out of reach and not one of them has been deleted.
#[test]
fn a_folder_that_vanished_whole_is_not_a_folder_that_was_emptied() {
    let a = peer("a");
    put(&a, "one.txt", b"1");
    put(&a, "sub/two.txt", b"2");
    scan(&a);
    let away = a._dir.path().join("elsewhere");
    std::fs::rename(&a.root, &away).unwrap();
    // Whether it reports an error or nothing at all is its own business.
    let _ = Scanner::new(&a.index, FOLDER)
        .device(a.device)
        .scan_folder(&a.root);
    assert_eq!(
        live(&a),
        ["one.txt", "sub/two.txt"],
        "the scan buried the folder"
    );
    let mut c = Changes::default();
    c.paths
        .extend(["one.txt".to_string(), "sub/two.txt".to_string()]);
    c.dirs.insert(String::new());
    let _ = c.apply(&a.index, FOLDER, &a.root, a.device);
    assert_eq!(
        live(&a),
        ["one.txt", "sub/two.txt"],
        "the feed buried the folder"
    );
    // Plugged back in, and nothing has happened.
    std::fs::rename(&away, &a.root).unwrap();
    assert_eq!(scan(&a).deleted, 0);
}

/// Two folders with work waiting to go both ways, and what both should hold
/// once it has.
fn work_both_ways() -> (Peer, Peer, Vec<String>) {
    let (a, b) = (peer("a"), peer("b"));
    for n in ["edited.txt", "gone.txt", "same.txt", "deep/er/kept.txt"] {
        put(&a, n, n.as_bytes());
    }
    put(&a, "big.bin", &large(1));
    scan(&a);
    sync(&a, &b);
    put(&a, "edited.txt", b"edited on a");
    put(&a, "big.bin", &large(2));
    put(&a, "new.txt", b"new on a");
    put(&a, "fresh/dir/new.txt", b"new on a, in a new directory");
    std::fs::remove_file(a.root.join("gone.txt")).unwrap();
    scan(&a);
    put(&b, "mine.txt", b"new on b");
    put(&b, "same.txt", b"edited on b");
    scan(&b);
    let mut want: Vec<String> = [
        "big.bin",
        "deep/er/kept.txt",
        "edited.txt",
        "fresh/dir/new.txt",
        "mine.txt",
        "new.txt",
        "same.txt",
    ]
    .map(String::from)
    .to_vec();
    want.sort();
    (a, b, want)
}

/// A sync that reaches a folder which is not there. Seen on a pair of test
/// daemons: the files that arrived were put into a brand-new folder of the
/// same name, and the next scan would have found it nearly empty and deleted
/// the rest everywhere.
#[test]
fn a_sync_does_not_build_a_missing_folder_anew() {
    for starts in ["a", "b"] {
        let (a, b, want) = work_both_ways();
        let before = (on_disk(&a), live(&b));
        let away = b._dir.path().join("elsewhere");
        std::fs::rename(&b.root, &away).unwrap();

        let f = Held::default();
        let got = if starts == "a" {
            sync_on(&f, &a, &f, &b)
        } else {
            sync_on(&f, &b, &f, &a)
        };
        assert!(got.is_err(), "{starts}: said it was done");
        assert!(!b.root.exists(), "{starts}: made the folder again");
        assert_eq!(live(&b), before.1, "{starts}: took files for deleted");
        assert_eq!(on_disk(&a), before.0, "{starts}: a lost files");

        std::fs::rename(&away, &b.root).unwrap();
        assert_eq!(scan(&b).deleted, 0, "{starts}");
        sync(&a, &b);
        assert_eq!(on_disk(&a), want, "{starts}");
        assert_eq!(on_disk(&b), want, "{starts}");
    }
}

/// The same, with the folder going away at every step of the sync in turn.
#[test]
fn a_folder_that_leaves_in_the_middle_of_a_sync_loses_nothing() {
    // Every step is a sync of its own, so they are shared out.
    const HANDS: usize = 4;
    let left: usize = std::thread::scope(|s| {
        let hands: Vec<_> = (0..HANDS)
            .map(|h| {
                s.spawn(move || {
                    (h..)
                        .step_by(HANDS)
                        .take_while(|after| leaves_at(*after))
                        .count()
                })
            })
            .collect();
        hands.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert!(left > 20, "only {left} steps were tried");
}

/// One sync with b's folder moved away after `after` operations, and the one
/// that follows its return. False when the first was over before that.
fn leaves_at(after: usize) -> bool {
    let (a, b, want) = work_both_ways();
    let away = b._dir.path().join("elsewhere");
    let (fa, fb) = (Held::default(), Held::default());
    fb.leave_after(after, &b.root, &away);
    let _ = sync_on(&fa, &a, &fb, &b);
    if !away.exists() {
        return false;
    }
    assert!(!b.root.exists(), "step {after}: made the folder again");

    std::fs::rename(&away, &b.root).unwrap();
    // The one a deleted may have gone already. No other.
    let had = live(&b);
    scan(&b);
    let has = live(&b);
    let lost: Vec<_> = had
        .iter()
        .filter(|p| !has.contains(p) && *p != "gone.txt")
        .collect();
    assert!(lost.is_empty(), "step {after}: taken for deleted: {lost:?}");
    sync(&a, &b);
    assert_eq!(on_disk(&a), want, "step {after}: a");
    assert_eq!(on_disk(&b), want, "step {after}: b");
    for (n, v) in [
        ("edited.txt", &b"edited on a"[..]),
        ("same.txt", b"edited on b"),
        ("mine.txt", b"new on b"),
        ("big.bin", &large(2)),
    ] {
        assert_eq!(body(&a, n), v, "step {after}: {n} on a");
        assert_eq!(body(&b, n), v, "step {after}: {n} on b");
    }
    true
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// `Notes.txt` renamed to `notes.txt`. To the index two paths; to Windows and
/// macOS one file — so the deletion of the old name must not take the file.
#[test]
fn renaming_a_file_in_case_only_does_not_delete_it() {
    let (a, b) = (peer("a"), peer("b"));
    put(&a, "docs/Notes.txt", b"the only copy");
    scan(&a);
    sync(&a, &b);
    assert_eq!(body(&b, "docs/Notes.txt"), b"the only copy");

    std::fs::rename(a.root.join("docs/Notes.txt"), a.root.join("docs/notes.txt")).unwrap();
    scan(&a);
    sync(&a, &b);
    scan(&b);
    sync(&a, &b);
    scan(&a);
    sync(&a, &b);
    assert_eq!(body(&a, "docs/notes.txt"), b"the only copy", "a lost it");
    assert_eq!(body(&b, "docs/notes.txt"), b"the only copy", "b lost it");
    assert_eq!(live(&a), live(&b), "the two indexes disagree");
    assert_eq!(live(&a).len(), 1, "one file, one row: {:?}", live(&a));
}

/// The same for a directory: every file in it has a new path at once.
#[test]
fn renaming_a_directory_in_case_only_does_not_delete_what_is_in_it() {
    let (a, b) = (peer("a"), peer("b"));
    for i in 0..40 {
        put(&a, &format!("Docs/Sub/{i}.txt"), format!("n{i}").as_bytes());
    }
    put(&a, "Docs/big.bin", &large(3));
    scan(&a);
    sync(&a, &b);
    std::fs::rename(a.root.join("Docs"), a.root.join("docs")).unwrap();
    scan(&a);
    for _ in 0..2 {
        sync(&a, &b);
        scan(&b);
        scan(&a);
    }
    assert_eq!(on_disk(&a).len(), 41);
    assert_eq!(
        on_disk(&b),
        on_disk(&a),
        "b lost some, or kept the old name"
    );
    assert_eq!(live(&a), on_disk(&a));
    assert_eq!(live(&b), on_disk(&b));
}

/// Renamed there in case only while this side edited it under the old name.
/// Both pieces of work exist afterwards, one of them set aside.
#[test]
fn an_edit_under_the_old_spelling_is_not_written_over_in_silence() {
    let (a, b) = (peer("a"), peer("b"));
    put(&a, "Notes.txt", b"v1");
    scan(&a);
    sync(&a, &b);
    std::fs::rename(a.root.join("Notes.txt"), a.root.join("notes.txt")).unwrap();
    scan(&a);
    put(&b, "Notes.txt", b"hours of work on b");
    scan(&b);
    for _ in 0..3 {
        sync(&a, &b);
        scan(&a);
        scan(&b);
    }
    let kept = |p: &Peer| {
        let mut all: Vec<Vec<u8>> = on_disk(p).iter().map(|f| body(p, f)).collect();
        for d in ["trash", "conflicts"] {
            if let Ok(rd) = std::fs::read_dir(p.root.join(".syncapp").join(d)) {
                all.extend(rd.map(|e| std::fs::read(e.unwrap().path()).unwrap()));
            }
        }
        all
    };
    assert!(
        kept(&b).iter().any(|c| c == b"hours of work on b"),
        "the edit is nowhere on b"
    );
    assert_eq!(live(&a), on_disk(&a));
    assert_eq!(on_disk(&b), on_disk(&a));
}

/// The change feed names both spellings, and a case-insensitive disk answers
/// for both.
#[test]
fn the_feed_does_not_count_one_file_under_two_spellings() {
    let a = peer("a");
    put(&a, "Notes.txt", b"x");
    scan(&a);
    std::fs::rename(a.root.join("Notes.txt"), a.root.join("notes.txt")).unwrap();
    feed(&a, &["Notes.txt", "notes.txt"]);
    assert_eq!(live(&a), ["notes.txt"]);
}

/// A user's own `report.txt.tmp` beside `report.txt`. Receiving the second
/// must not pass through the first.
#[test]
fn receiving_a_file_leaves_its_tmp_neighbour_alone() {
    let (a, b) = (peer("a"), peer("b"));
    put(&a, "report.txt", b"new");
    put(&a, "video.bin", &large(1));
    put(&b, "report.txt.tmp", b"mine, small");
    put(&b, "video.bin.tmp", b"mine, big");
    scan(&a);
    scan(&b);
    sync(&a, &b);
    assert_eq!(body(&b, "report.txt"), b"new");
    assert_eq!(body(&b, "video.bin"), large(1));
    assert_eq!(body(&b, "report.txt.tmp"), b"mine, small");
    assert_eq!(body(&b, "video.bin.tmp"), b"mine, big");
}

/// A name as long as the disk allows leaves no room for a suffix.
#[test]
fn a_file_with_the_longest_name_arrives() {
    let (a, b) = (peer("a"), peer("b"));
    let long = "n".repeat(253);
    let long_big = "b".repeat(253);
    // Windows also caps the whole path unless it is asked nicely; if this
    // machine cannot hold the file at all there is nothing to test.
    if std::fs::write(a.root.join(&long), b"x").is_err() {
        return;
    }
    std::fs::write(a.root.join(&long_big), large(2)).unwrap();
    scan(&a);
    sync(&a, &b);
    let mut want = vec![long_big, long];
    want.sort();
    assert_eq!(on_disk(&b), want);
}

// ---------------------------------------------------------------------------
// Files that cannot be written here
// ---------------------------------------------------------------------------

/// One file open in another program on the receiving side, everything else
/// ready to go: an edit to it, a large one, a deletion of it.
#[test]
fn a_file_held_open_here_costs_only_itself() {
    for (what, held) in [
        ("small", "busy.txt"),
        ("large", "busy.bin"),
        ("deletion", "gone.txt"),
    ] {
        let (a, b) = (peer("a"), peer("b"));
        put(&a, "busy.txt", b"v1");
        put(&a, "busy.bin", &large(1));
        put(&a, "gone.txt", b"to be deleted");
        put(&a, "also-gone.txt", b"to be deleted too");
        put(&a, "zz-gone.txt", b"and this");
        scan(&a);
        sync(&a, &b);

        put(&a, "busy.txt", b"v2, longer");
        put(&a, "busy.bin", &large(9));
        put(&a, "news.txt", b"new");
        put(&a, "zz-news.txt", b"new too");
        for g in ["gone.txt", "also-gone.txt", "zz-gone.txt"] {
            std::fs::remove_file(a.root.join(g)).unwrap();
        }
        scan(&a);

        let (fa, fb) = (Held::default(), Held::default());
        fb.hold(b.root.join(held));
        let got = sync_on(&fa, &a, &fb, &b);
        assert!(got.is_ok(), "{what}: {}", got.unwrap_err());

        // Everything but the held file is as a has it.
        let mut want = on_disk(&a);
        if held == "gone.txt" {
            want.push("gone.txt".into());
            want.sort();
        }
        assert_eq!(on_disk(&b), want, "{what}");
        assert_eq!(body(&b, "news.txt"), b"new", "{what}");
        if held != "busy.txt" {
            assert_eq!(body(&b, "busy.txt"), b"v2, longer", "{what}");
        } else {
            assert_eq!(body(&b, "busy.txt"), b"v1", "{what}");
        }
        if held != "busy.bin" {
            assert_eq!(body(&b, "busy.bin"), large(9), "{what}");
        }

        // Said, by name, and with nothing left lying about: no temporaries,
        // no copy in the trash of a file that was not deleted.
        let (_, stats) = got.unwrap();
        assert_eq!(stats.blocked, 1, "{what}");
        assert_eq!(stats.blocked_paths, [held], "{what}");
        let trash = std::fs::read_dir(b.root.join(".syncapp/trash"))
            .unwrap()
            .count();
        assert_eq!(trash, if held == "gone.txt" { 2 } else { 3 }, "{what}");
        for e in std::fs::read_dir(&b.root).unwrap() {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!n.starts_with(".syncapp-tmp-"), "{what}: left {n}");
        }

        // Closed, and the next sync brings it — as a's edit, not as a quarrel.
        fb.release();
        let (_, sb) = sync_on(&fa, &a, &fb, &b).expect(what);
        assert_eq!(on_disk(&b), on_disk(&a), "{what}: after release");
        assert_eq!(body(&b, "busy.txt"), b"v2, longer", "{what}: after release");
        assert_eq!(body(&b, "busy.bin"), large(9), "{what}: after release");
        assert_eq!(sb.conflicts, 0, "{what}: the retry was read as a conflict");
    }
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn link(target: &str, at: &Path) -> bool {
    std::os::unix::fs::symlink(target, at).is_ok()
}
#[cfg(windows)]
fn link(target: &str, at: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, at).is_ok()
}

/// A link to a file, which the walk does not list and the feed reads through.
/// The two took turns: the hourly scan buried the row, the next sync found a
/// file standing there and dug it up. Measured live as 94 files "deleted" and
/// revived every hour for eleven days.
#[test]
fn a_link_the_feed_took_for_a_file_is_not_buried_by_the_next_scan() {
    let a = peer("a");
    put(&a, "real.txt", b"content");
    if !link("real.txt", &a.root.join("link.txt")) {
        eprintln!("this account may not create links; skipped");
        return;
    }
    scan(&a);
    feed(&a, &["link.txt"]);
    assert_eq!(live(&a), ["link.txt", "real.txt"]);
    for _ in 0..3 {
        let st = scan(&a);
        assert_eq!(st.deleted, 0, "the scan buried a file that is there");
    }
    assert_eq!(live(&a), ["link.txt", "real.txt"]);
    // Gone for real is still gone.
    std::fs::remove_file(a.root.join("link.txt")).unwrap();
    assert_eq!(scan(&a).deleted, 1);
    assert_eq!(live(&a), ["real.txt"]);
}

/// The same through a linked *directory*, which the walk does not enter and
/// the feed reads through. On Windows a junction, which anyone may create.
#[test]
fn a_file_behind_a_linked_directory_is_not_buried_by_the_next_scan() {
    let a = peer("a");
    put(&a, "real/x.txt", b"content");
    let (link, target) = (a.root.join("linked"), a.root.join("real"));
    #[cfg(windows)]
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &link).is_ok();
    assert!(made, "could not make the link");
    scan(&a);
    feed(&a, &["linked/x.txt"]);
    assert_eq!(live(&a), ["linked/x.txt", "real/x.txt"]);
    for _ in 0..3 {
        assert_eq!(scan(&a).deleted, 0, "the scan buried a file that is there");
    }
    // An edit made through it is still noticed.
    put(&a, "real/x.txt", b"content, edited");
    assert_eq!(scan(&a).edited, 2);
    std::fs::remove_dir(&link)
        .or_else(|_| std::fs::remove_file(&link))
        .unwrap();
    assert_eq!(scan(&a).deleted, 1);
    assert_eq!(live(&a), ["real/x.txt"]);
}

/// A temporary of the engine's own is no part of the folder: not indexed from
/// a walk, not from the feed, not taken from a peer.
#[test]
fn the_engines_temporaries_are_not_files() {
    let a = peer("a");
    let t = format!("sub/{}", walk::temp_name("sub/x"));
    put(&a, &t, b"half of something");
    scan(&a);
    feed(&a, &[&t]);
    assert!(live(&a).is_empty());
    assert!(!walk::is_safe_rel(&t));
    // Fresh, so it may be in use. An old one is swept up.
    assert!(a.root.join(&t).exists());
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    std::fs::File::options()
        .write(true)
        .open(a.root.join(&t))
        .unwrap()
        .set_modified(old)
        .unwrap();
    scan(&a);
    assert!(!a.root.join(&t).exists());
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/// One line that is not a pattern switched off every other line in the file,
/// and with no rules at all everything syncs.
#[test]
fn one_bad_line_does_not_switch_the_other_rules_off() {
    use syncapp_core::ignore_rules::IgnoreRules;
    let a = peer("a");
    put(
        &a,
        ".syncignore",
        b"\xef\xbb\xbftarget/\na[z-a]\n{oops\n*.log\n",
    );
    let r = IgnoreRules::try_load(&a.root).unwrap().expect("rules");
    assert!(
        r.matches("target/x"),
        "the first line, behind a byte-order mark"
    );
    assert!(r.matches("deep/er.log"));
    assert!(!r.matches("src/main.rs"));
}

/// Rules that exist and cannot be read are not the absence of rules.
#[test]
fn rules_that_cannot_be_read_stop_the_scan_instead_of_opening_the_gates() {
    let a = peer("a");
    put(&a, "kept.txt", b"x");
    scan(&a);
    // A directory of that name: there, and not readable as a file, on every
    // platform and whoever runs the test.
    std::fs::create_dir(a.root.join(".syncignore")).unwrap();
    put(&a, "secret/.env", b"y");
    let mut c = Changes::default();
    c.paths.insert("secret/.env".into());
    assert!(c.apply(&a.index, FOLDER, &a.root, a.device).is_err());
    assert_eq!(live(&a), ["kept.txt"]);
    let fs = Held::default();
    let mut s = Session::new(&fs, &a.index, FOLDER, &a.root).device(a.device);
    assert!(s.handle(Frame::Done).is_err());
}
