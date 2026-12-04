//! Scanner decision logic, against synthetic entries.
//!
//! No real filesystem here on purpose: what needs testing is when the scanner
//! chooses to read a file, what it does when one disappears underneath it, and
//! whether deletions are noticed. All three are independent of how the walk
//! found the entry.

use std::sync::Mutex;

use syncapp_core::index::{Claim, ContentHash, Index, Intent};
use syncapp_core::net::PeerId;
use syncapp_core::scanner::{ScanEntry, Scanner};
use syncapp_core::versions::VersionVector;

fn open() -> (tempfile::TempDir, Index) {
    let dir = tempfile::tempdir().expect("tempdir");
    let index = Index::open_default(&dir.path().join("index.redb")).expect("open");
    (dir, index)
}

fn entry(path: &str, size: u64, mtime: i64) -> ScanEntry {
    ScanEntry {
        path: path.to_string(),
        size,
        mtime_ns: mtime,
        file_id: 0,
    }
}

/// Records which files the scanner actually asked to hash.
///
/// A `Mutex` rather than a `RefCell` because the scanner hashes a chunk in
/// parallel — which also means `asked()` has no guaranteed order and gets
/// sorted before comparison.
struct Hasher {
    asked: Mutex<Vec<String>>,
    fail: Option<(String, std::io::ErrorKind)>,
}

impl Hasher {
    fn new() -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            fail: None,
        }
    }

    fn failing(path: &str, kind: std::io::ErrorKind) -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            fail: Some((path.to_string(), kind)),
        }
    }

    fn hash(&self, e: &ScanEntry) -> std::io::Result<ContentHash> {
        self.asked.lock().unwrap().push(e.path.clone());
        if let Some((p, kind)) = &self.fail
            && *p == e.path
        {
            return Err(std::io::Error::new(*kind, "injected"));
        }
        let mut h = [0u8; 32];
        h[0..8].copy_from_slice(&e.size.to_le_bytes());
        Ok(ContentHash::from_stored(h))
    }

    fn asked(&self) -> Vec<String> {
        let mut v = self.asked.lock().unwrap().clone();
        v.sort();
        v
    }
}

#[test]
fn first_scan_hashes_everything() {
    let (_d, index) = open();
    let h = Hasher::new();
    let st = Scanner::new(&index, 1)
        .scan(vec![entry("a", 10, 1), entry("b", 20, 2)], |e| h.hash(e))
        .unwrap();

    assert_eq!(st.seen, 2);
    assert_eq!(st.hashed, 2);
    assert_eq!(st.unchanged, 0);
    assert_eq!(st.bytes_hashed, 30);
    assert_eq!(h.asked(), vec!["a", "b"]);
}

/// The whole scanner design rests on this: Phase 0 measured a cold small-file
/// read at ~190 us against ~0.9 us to stat it, so rehashing without evidence is
/// 200x more expensive than it looks.
#[test]
fn second_scan_reads_nothing_when_stat_is_unchanged() {
    let (_d, index) = open();
    let files = vec![entry("a", 10, 1), entry("b", 20, 2)];

    let h1 = Hasher::new();
    Scanner::new(&index, 1)
        .scan(files.clone(), |e| h1.hash(e))
        .unwrap();

    let h2 = Hasher::new();
    let st = Scanner::new(&index, 1).scan(files, |e| h2.hash(e)).unwrap();

    assert_eq!(st.unchanged, 2);
    assert_eq!(st.hashed, 0);
    assert!(h2.asked().is_empty(), "no file should have been opened");
    assert_eq!(st.deleted, 0);
}

#[test]
fn rehashes_only_the_file_whose_stat_moved() {
    let (_d, index) = open();
    let h1 = Hasher::new();
    Scanner::new(&index, 1)
        .scan(vec![entry("a", 10, 1), entry("b", 20, 2)], |e| h1.hash(e))
        .unwrap();

    let h2 = Hasher::new();
    let st = Scanner::new(&index, 1)
        .scan(
            vec![entry("a", 10, 1), entry("b", 21, 2)], // b grew
            |e| h2.hash(e),
        )
        .unwrap();

    assert_eq!(st.unchanged, 1);
    assert_eq!(st.hashed, 1);
    assert_eq!(h2.asked(), vec!["b"]);
    // A changed file's version advances; an untouched one's does not.
    assert_eq!(index.get(1, "b").unwrap().unwrap().version, 2);
    assert_eq!(index.get(1, "a").unwrap().unwrap().version, 1);
}

/// ~0.25% of what a walk lists is gone before the hasher opens it (§3). A
/// scanner that treats that as an error cries wolf on every pass over a live
/// folder.
#[test]
fn a_file_that_vanishes_mid_scan_is_not_an_error() {
    let (_d, index) = open();
    let h = Hasher::failing("b", std::io::ErrorKind::NotFound);
    let st = Scanner::new(&index, 1)
        .scan(
            vec![entry("a", 10, 1), entry("b", 20, 2), entry("c", 30, 3)],
            |e| h.hash(e),
        )
        .unwrap();

    assert_eq!(st.seen, 3);
    assert_eq!(st.hashed, 2);
    assert_eq!(st.vanished, 1);
    assert_eq!(st.errors, 0);
    assert!(index.get(1, "b").unwrap().is_none());
    assert!((st.vanished_ratio() - 1.0 / 3.0).abs() < 1e-9);
}

/// An unreadable file is not a deleted one. Dropping its entry would make the
/// next scan treat it as new, and a permissions problem would look like churn
/// forever.
#[test]
fn an_unreadable_file_keeps_its_entry() {
    let (_d, index) = open();
    let h1 = Hasher::new();
    Scanner::new(&index, 1)
        .scan(vec![entry("a", 10, 1)], |e| h1.hash(e))
        .unwrap();

    let h2 = Hasher::failing("a", std::io::ErrorKind::PermissionDenied);
    let st = Scanner::new(&index, 1)
        .scan(vec![entry("a", 11, 9)], |e| h2.hash(e)) // stat moved, so it tries
        .unwrap();

    assert_eq!(st.errors, 1);
    assert_eq!(st.vanished, 0);
    assert_eq!(st.deleted, 0, "an error must not delete the entry");
    let kept = index.get(1, "a").unwrap().unwrap();
    assert_eq!(kept.size, 10, "the old, known-good metadata is retained");
}

#[test]
fn files_absent_from_a_scan_are_deleted() {
    let (_d, index) = open();
    let h1 = Hasher::new();
    Scanner::new(&index, 1)
        .scan(
            vec![entry("a", 1, 1), entry("b", 2, 2), entry("c", 3, 3)],
            |e| h1.hash(e),
        )
        .unwrap();
    assert_eq!(index.count(1).unwrap(), 3);

    let h2 = Hasher::new();
    let st = Scanner::new(&index, 1)
        .scan(vec![entry("a", 1, 1)], |e| h2.hash(e))
        .unwrap();

    assert_eq!(st.deleted, 2);
    assert_eq!(index.count(1).unwrap(), 1);
    assert!(index.get(1, "a").unwrap().is_some());
}

/// Commit boundaries must not change the outcome — only how much work an
/// interruption throws away.
#[test]
fn batching_does_not_change_the_result() {
    let files: Vec<ScanEntry> = (0..50)
        .map(|i| entry(&format!("f{i:03}"), i, i as i64))
        .collect();

    let mut counts = Vec::new();
    for batch in [1usize, 7, 1000] {
        let (_d, index) = open();
        let h = Hasher::new();
        let st = Scanner::new(&index, 1)
            .batch(batch)
            .scan(files.clone(), |e| h.hash(e))
            .unwrap();
        assert_eq!(st.hashed, 50);
        counts.push(index.count(1).unwrap());
    }
    assert_eq!(counts, vec![50, 50, 50]);
}

/// What [`Hasher`] answers for a file of this size, so a test can declare the
/// hash a receive was about to write.
fn hash_of(size: u64) -> ContentHash {
    let mut h = [0u8; 32];
    h[0..8].copy_from_slice(&size.to_le_bytes());
    ContentHash::from_stored(h)
}

fn declare(index: &Index, path: &str, hash: ContentHash, version: &VersionVector, deletion: bool) {
    let mut ing = index.ingest().expect("ingest");
    ing.put_intents_many(
        1,
        &[(
            path,
            Intent {
                claim: if deletion {
                    Claim::Deleted
                } else {
                    Claim::Live(hash)
                },
                version: version.clone(),
                at_ns: 1,
            },
        )],
    )
    .expect("put intent");
    ing.commit().expect("commit");
}

fn history(n: u64, device: PeerId) -> VersionVector {
    let mut vv = VersionVector::new();
    for _ in 0..n {
        vv.bump(device);
    }
    vv
}

/// A receive that died between the bytes landing and the hash being recorded is
/// finished, not mistaken for local work.
///
/// This is the incident of 2026-09-14 reduced to one file. The index still
/// describes the old content while the disk holds the peer's new content, and
/// the obvious reading — "the hash moved, so somebody edited it here" — invents
/// a counter for work nobody did. Nothing rewrites it afterwards and
/// reconciliation cannot see it, because reconciliation compares `(path, hash)`
/// and the bytes agree. It waits for the peer's next real edit, which then reads
/// as concurrent, and the conflict is settled by the larger hash: a coin flip
/// that can hand the older file back.
#[test]
fn an_interrupted_receive_is_not_a_local_edit() {
    let (_d, index) = open();
    let (me, peer) = (PeerId::synthetic(1), PeerId::synthetic(2));
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();

    // Declared, then killed: new bytes on disk, old hash in the index.
    declare(&index, "notes.txt", hash_of(20), &history(1, peer), false);

    let st = Scanner::new(&index, 1)
        .device(me)
        .apply_changes(vec![entry("notes.txt", 20, 2)], &[], |e| h.hash(e))
        .expect("apply_changes");

    assert_eq!(st.adopted, 1, "the declared receive was not recognised");
    assert_eq!(st.edited, 0, "a received file was recorded as a local edit");

    let vv = index.version_of(1, "notes.txt").unwrap();
    assert_eq!(vv.get(&me), 0, "the receiver invented a local counter");
    assert_eq!(vv.get(&peer), 1, "the peer's history was not adopted");
    assert_eq!(
        index.get(1, "notes.txt").unwrap().unwrap().content_hash,
        hash_of(20),
        "the bytes actually on disk were not recorded"
    );
}

/// The suppression is keyed on the bytes, so it cannot hide an edit: a declared
/// receive that never landed leaves the local edit that did land untouched.
#[test]
fn an_intent_that_never_landed_does_not_swallow_a_real_edit() {
    let (_d, index) = open();
    let (me, peer) = (PeerId::synthetic(1), PeerId::synthetic(2));
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();

    // The peer was going to send something else entirely.
    declare(&index, "notes.txt", hash_of(99), &history(1, peer), false);

    let st = Scanner::new(&index, 1)
        .device(me)
        .apply_changes(vec![entry("notes.txt", 20, 2)], &[], |e| h.hash(e))
        .expect("apply_changes");

    assert_eq!(st.adopted, 0, "bytes nobody declared were adopted anyway");
    assert_eq!(st.edited, 1, "a real local edit was not recorded");
    assert_eq!(index.version_of(1, "notes.txt").unwrap().get(&me), 1);
}

/// An intent is spent once it is honoured: a second scan of the same file is an
/// ordinary one, so a later genuine edit still bumps.
#[test]
fn an_intent_is_consumed() {
    let (_d, index) = open();
    let (me, peer) = (PeerId::synthetic(1), PeerId::synthetic(2));
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();
    declare(&index, "notes.txt", hash_of(20), &history(1, peer), false);
    Scanner::new(&index, 1)
        .device(me)
        .apply_changes(vec![entry("notes.txt", 20, 2)], &[], |e| h.hash(e))
        .expect("first");

    // A real edit afterwards, with the intent already spent.
    let st = Scanner::new(&index, 1)
        .device(me)
        .apply_changes(vec![entry("notes.txt", 30, 3)], &[], |e| h.hash(e))
        .expect("second");

    assert_eq!(st.adopted, 0, "a spent intent was honoured twice");
    assert_eq!(st.edited, 1, "the edit after the receive was swallowed");
    assert_eq!(index.version_of(1, "notes.txt").unwrap().get(&me), 1);
}

/// The guard against the worst outcome available here: an adopted row must keep
/// the current scan generation, or the stale sweep tombstones a live file.
#[test]
fn adopting_an_intent_keeps_the_scan_generation() {
    let (_d, index) = open();
    let (me, peer) = (PeerId::synthetic(1), PeerId::synthetic(2));
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();
    declare(&index, "notes.txt", hash_of(20), &history(1, peer), false);

    // A full scan, which is the pass that sweeps what it did not see.
    let st = Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 20, 2)], |e| h.hash(e))
        .expect("scan");

    assert_eq!(st.adopted, 1);
    assert_eq!(index.count_tombstones(1).unwrap(), 0, "the sweep buried it");
    assert!(!index.get(1, "notes.txt").unwrap().unwrap().is_deleted());
}

/// An intent is never a claim about content. One whose bytes never arrived
/// leaves no row behind, so the index still cannot over-claim after a crash.
#[test]
fn an_intent_alone_never_creates_a_row() {
    let (_d, index) = open();
    let peer = PeerId::synthetic(2);
    let h = Hasher::new();

    declare(
        &index,
        "never-arrived.txt",
        hash_of(20),
        &history(1, peer),
        false,
    );
    Scanner::new(&index, 1)
        .device(PeerId::synthetic(1))
        .scan(Vec::new(), |e| h.hash(e))
        .expect("scan");

    assert_eq!(index.get(1, "never-arrived.txt").unwrap(), None);
    assert_eq!(index.count(1).unwrap(), 0);
}

/// The same rule on the way out: a deletion this daemon carried out on a peer's
/// instruction, and did not live to record, is not a local decision.
#[test]
fn an_interrupted_deletion_is_not_a_local_deletion() {
    let (_d, index) = open();
    let (me, peer) = (PeerId::synthetic(1), PeerId::synthetic(2));
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();
    declare(&index, "notes.txt", hash_of(0), &history(3, peer), true);

    let st = Scanner::new(&index, 1)
        .device(me)
        .apply_changes(Vec::new(), &["notes.txt".to_string()], |e| h.hash(e))
        .expect("apply_changes");

    assert_eq!(st.deleted, 1);
    let vv = index.version_of(1, "notes.txt").unwrap();
    assert_eq!(
        vv.get(&me),
        0,
        "the deletion was recorded as this side's own"
    );
    assert_eq!(vv.get(&peer), 3, "the peer's history was not carried over");
}

/// A revival with no intent behind it is still local work, whatever its bytes —
/// the case that cost ten thousand files once and must not be loosened here.
#[test]
fn a_local_revival_over_a_tombstone_still_bumps() {
    let (_d, index) = open();
    let me = PeerId::synthetic(1);
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .device(me)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();
    Scanner::new(&index, 1)
        .device(me)
        .apply_changes(Vec::new(), &["notes.txt".to_string()], |e| h.hash(e))
        .expect("delete");

    let st = Scanner::new(&index, 1)
        .device(me)
        .apply_changes(vec![entry("notes.txt", 10, 4)], &[], |e| h.hash(e))
        .expect("revive");

    assert_eq!(st.adopted, 0);
    assert_eq!(st.edited, 1, "a revival stopped counting as an edit");
    assert_eq!(index.version_of(1, "notes.txt").unwrap().get(&me), 2);
}

/// The change feed reports every write the daemon itself makes, including the
/// ones into its own control directory: the trash, partial transfers, and the
/// quarantine holding conflict losers. A full scan prunes that directory before
/// descending into it; this path is handed paths and has to say no itself.
///
/// Letting them in is not untidy, it is the failure the quarantine exists to
/// prevent — a losing copy becomes an ordinary file and syncs to the peer.
/// Measured on a live pair as 1 446 such entries, five of them conflict copies
/// that had already crossed the wire.
#[test]
fn the_change_feed_cannot_index_the_control_directory() {
    let (_d, index) = open();
    let h = Hasher::new();

    Scanner::new(&index, 1)
        .apply_changes(
            vec![
                entry("notes.txt", 10, 1),
                entry(".syncapp/conflicts/notes.txt.abcdef", 20, 2),
                entry(".syncapp/partial/0011223344", 30, 3),
                entry(".syncapp/trash/1234.notes.txt", 40, 4),
            ],
            &[],
            |e| h.hash(e),
        )
        .expect("apply_changes");

    let indexed: Vec<String> = index
        .scan_prefix(1, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(
        indexed,
        vec!["notes.txt".to_string()],
        "the control directory reached the index through the change feed"
    );
    // Not merely dropped at the end: never read either, which on the trash is
    // the difference between ignoring a file and hashing every deleted one.
    assert_eq!(h.asked(), vec!["notes.txt".to_string()]);
}

/// A deletion reported inside the control directory is not a deletion of
/// anything the folder holds, and must not become a tombstone — a tombstone
/// travels, and the peer would apply it to its own quarantine.
#[test]
fn a_deletion_inside_the_control_directory_is_not_propagated() {
    let (_d, index) = open();
    let h = Hasher::new();
    Scanner::new(&index, 1)
        .scan(vec![entry("notes.txt", 10, 1)], |e| h.hash(e))
        .unwrap();

    let st = Scanner::new(&index, 1)
        .apply_changes(
            Vec::new(),
            &[
                ".syncapp/trash/1234.notes.txt".to_string(),
                ".syncapp/conflicts/notes.txt.abcdef".to_string(),
            ],
            |e| h.hash(e),
        )
        .expect("apply_changes");

    assert_eq!(st.deleted, 0);
    assert_eq!(index.count_tombstones(1).unwrap(), 0);
}

/// Rows that should never have existed are removed outright rather than
/// tombstoned. A tombstone *announces* a deletion, and announcing one for a
/// path the folder never legitimately held makes the peer delete its own copy
/// of something it was right to keep.
#[test]
fn forgetting_a_prefix_leaves_no_tombstone_behind() {
    let (_d, index) = open();
    let h = Hasher::new();
    // Straight through `scan`, which applies no control-directory rule — the
    // shape the index was actually left in before the feed learned to skip it.
    Scanner::new(&index, 1)
        .scan(
            vec![
                entry("keep.txt", 10, 1),
                entry(".syncapp/trash/x", 20, 2),
                entry(".syncapp/conflicts/y", 30, 3),
            ],
            |e| h.hash(e),
        )
        .unwrap();
    assert_eq!(index.scan_prefix(1, "").unwrap().len(), 3);

    assert_eq!(index.forget_prefix(1, ".syncapp/").unwrap(), 2);

    let left: Vec<String> = index
        .scan_prefix(1, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(left, vec!["keep.txt".to_string()]);
    assert_eq!(index.count_tombstones(1).unwrap(), 0);
    // Removing rows twice is what a daemon does on every start.
    assert_eq!(index.forget_prefix(1, ".syncapp/").unwrap(), 0);
}

/// Machine-generated caches never enter the index — through either door.
///
/// The full scan and the change feed are separate paths, and a filter on one
/// of them alone is how the control directory once leaked through: pruned by
/// the walk, indexed by the feed. `.pyc` inside `__pycache__` gets the same
/// two-door treatment, because a cache that reaches the index syncs, and a
/// synced cache is rewritten by the next run of the code — the pair can never
/// again agree.
#[test]
fn cached_bytecode_enters_by_neither_door() {
    let (_d, index) = open();
    let h = Hasher::new();
    // Door one: the full scan.
    Scanner::new(&index, 1)
        .scan(
            vec![
                entry("keep.py", 10, 1),
                entry("pkg/__pycache__/mod.cpython-312.pyc", 20, 2),
            ],
            |e| h.hash(e),
        )
        .unwrap();
    // Door two: the change feed.
    Scanner::new(&index, 1)
        .apply_changes(
            vec![entry("pkg/__pycache__/other.cpython-312.pyc", 30, 3)],
            &[],
            |e| h.hash(e),
        )
        .unwrap();

    let indexed: Vec<String> = index
        .scan_prefix(1, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(indexed, vec!["keep.py".to_string()]);
    // Never even read: on a large cache directory that is the difference
    // between a name check and hashing every file in it.
    assert_eq!(h.asked(), vec!["keep.py".to_string()]);
}

/// Rows an older build left behind are removed outright, wherever they sit.
///
/// `forget_prefix` repairs one directory; caches are scattered through the
/// tree. Same rule though: no tombstones, because a tombstone announces a
/// deletion and the peer would delete a cache it was right to keep.
#[test]
fn forgetting_matching_rows_reaches_scattered_paths() {
    let (_d, index) = open();
    let h = Hasher::new();
    Scanner::new(&index, 1)
        .scan(
            vec![
                entry("keep.py", 10, 1),
                entry("a/__pycache__/x.cpython-312.pyc", 20, 2),
                entry("b/deep/__pycache__/y.cpython-314.pyc", 30, 3),
            ],
            |e| h.hash(e),
        )
        .unwrap();
    // scan() filters these now, so plant them the way an old build did.
    let mut ing = index.ingest().unwrap();
    for (p, sz) in [
        ("a/__pycache__/x.cpython-312.pyc", 20u64),
        ("b/deep/__pycache__/y.cpython-314.pyc", 30),
    ] {
        ing.put(
            1,
            p,
            &syncapp_core::index::FileMeta {
                size: sz,
                mtime_ns: 1,
                file_id: 0,
                content_hash: ContentHash::from_stored([9u8; 32]),
                version: 1,
                generation: 1,
                flags: 0,
            },
        )
        .unwrap();
    }
    ing.commit().unwrap();
    assert_eq!(index.scan_prefix(1, "").unwrap().len(), 3);

    let gone = index
        .forget_matching(1, syncapp_core::versions::is_regenerable)
        .unwrap();
    assert_eq!(gone, 2);
    let left: Vec<String> = index
        .scan_prefix(1, "")
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(left, vec!["keep.py".to_string()]);
    assert_eq!(
        index.count_tombstones(1).unwrap(),
        0,
        "a forget must not announce"
    );
    // Every start runs this; the second pass has nothing to do.
    assert_eq!(
        index
            .forget_matching(1, syncapp_core::versions::is_regenerable)
            .unwrap(),
        0
    );
}
