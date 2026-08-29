//! Warm-start behaviour, against a scripted change feed.
//!
//! The platform watchers are tested by running them (see the `watch_demo`
//! example); what needs testing here is what happens to the index when a feed
//! reports something, including the cases that are hard to provoke for real —
//! an id the index has never seen, or a journal that wrapped.

use std::sync::Mutex;

use syncapp_core::index::{Hash, Index};
use syncapp_core::scanner::{ScanEntry, Scanner};
use syncapp_core::watcher::mem::MemWatcher;
use syncapp_core::watcher::{Changes, Watcher};

fn open() -> (tempfile::TempDir, Index) {
    let dir = tempfile::tempdir().expect("tempdir");
    let index = Index::open_default(&dir.path().join("index.redb")).expect("open");
    (dir, index)
}

fn entry(path: &str, size: u64, mtime: i64, id: u64) -> ScanEntry {
    ScanEntry {
        path: path.to_string(),
        size,
        mtime_ns: mtime,
        file_id: id,
    }
}

struct Hasher(Mutex<Vec<String>>);

impl Hasher {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }
    fn hash(&self, e: &ScanEntry) -> std::io::Result<Hash> {
        self.0.lock().unwrap().push(e.path.clone());
        let mut h = [0u8; 32];
        h[0..8].copy_from_slice(&e.size.to_le_bytes());
        h[8..16].copy_from_slice(&e.mtime_ns.to_le_bytes());
        Ok(h)
    }
    fn asked(&self) -> Vec<String> {
        let mut v = self.0.lock().unwrap().clone();
        v.sort();
        v
    }
}

/// Populates the index with a full scan, the way a first run would.
fn seed(index: &Index, files: &[ScanEntry]) {
    let h = Hasher::new();
    Scanner::new(index, 1)
        .scan(files.to_vec(), |e| h.hash(e))
        .expect("seed scan");
}

#[test]
fn an_incremental_update_touches_only_what_changed() {
    let (_d, index) = open();
    let files = vec![
        entry("a", 10, 1, 101),
        entry("b", 20, 2, 102),
        entry("c", 30, 3, 103),
    ];
    seed(&index, &files);

    // "b" grew. Only b is handed to the scanner.
    let h = Hasher::new();
    let st = Scanner::new(&index, 1)
        .apply_changes(vec![entry("b", 25, 9, 102)], &[], |e| h.hash(e))
        .expect("apply");

    assert_eq!(st.hashed, 1);
    assert_eq!(h.asked(), vec!["b"]);
    assert_eq!(index.get(1, "b").unwrap().unwrap().size, 25);
    // Untouched entries must survive: an incremental pass does not sweep, and
    // must not bump the generation either, or the next sweep would empty the
    // folder.
    assert_eq!(index.count(1).unwrap(), 3);
    assert_eq!(index.get(1, "a").unwrap().unwrap().size, 10);
}

/// A path the watcher reports gone becomes a tombstone, not an absence.
///
/// The secondary rows still have to go — a swept file that stayed in `byid`
/// would be a phantom rename source — but the primary row survives, because a
/// peer that removed it entirely is indistinguishable from one that never had
/// the file, and the deletion would never reach anybody.
#[test]
fn a_gone_path_becomes_a_tombstone_and_loses_its_secondary_rows() {
    let (_d, index) = open();
    seed(&index, &[entry("a", 10, 1, 101), entry("b", 20, 2, 102)]);

    let h = Hasher::new();
    let device = syncapp_core::net::PeerId::synthetic(9);
    let st = Scanner::new(&index, 1)
        .device(device)
        .apply_changes(vec![], &["b".to_string()], |e| h.hash(e))
        .expect("apply");

    assert_eq!(st.deleted, 1);
    assert_eq!(index.count(1).unwrap(), 1, "the live count still holds b");
    assert_eq!(index.count_tombstones(1).unwrap(), 1);

    let gone = index.get(1, "b").unwrap().expect("the row was removed");
    assert!(gone.is_deleted());
    // And it says who deleted it, or no peer could act on it.
    assert_eq!(index.version_of(1, "b").unwrap().get(&device), 1);

    assert!(index.path_of(1, 102).unwrap().is_none());
}

/// A deletion arrives from the Windows journal as a file id and nothing else —
/// the file is gone, so it cannot be asked its name. The index is the only
/// record of what that id was.
#[test]
fn a_deleted_file_is_identified_through_the_index() {
    let (_d, index) = open();
    seed(&index, &[entry("docs/report.pdf", 10, 1, 777)]);

    let mut changes = Changes::default();
    changes.ids.insert(777);

    let unresolved = changes.resolve_ids(&index, 1).expect("resolve");
    assert_eq!(unresolved, 0);
    assert!(changes.ids.is_empty());
    assert!(changes.paths.contains("docs/report.pdf"));
}

/// An id the index has never seen is a file created and deleted between two
/// polls. There is nothing to do about it, and dropping it is correct rather
/// than merely convenient.
#[test]
fn an_unknown_id_is_dropped() {
    let (_d, index) = open();
    seed(&index, &[entry("a", 10, 1, 101)]);

    let mut changes = Changes::default();
    changes.ids.insert(999);
    let unresolved = changes.resolve_ids(&index, 1).expect("resolve");

    assert_eq!(unresolved, 1);
    assert!(changes.paths.is_empty());
}

#[test]
fn a_rescan_request_discards_the_detail() {
    let mut c = Changes::default();
    c.paths.insert("a".into());
    c.ids.insert(1);
    c.records = 5;

    c.require_rescan();
    assert!(c.needs_rescan);
    // Once the whole root has to be walked, individual paths are noise.
    assert!(c.paths.is_empty());
    assert!(c.ids.is_empty());
    assert_eq!(c.records, 5, "the raw count stays, for diagnostics");
}

#[test]
fn merging_a_rescan_poisons_the_batch() {
    let mut a = Changes::default();
    a.paths.insert("x".into());

    let b = Changes {
        needs_rescan: true,
        ..Default::default()
    };

    a.merge(b);
    assert!(a.needs_rescan);
    assert!(a.paths.is_empty());

    // And it stays poisoned: a later quiet poll must not clear it.
    let mut quiet = Changes::default();
    quiet.paths.insert("y".into());
    a.merge(quiet);
    assert!(a.needs_rescan);
    assert!(a.paths.is_empty());
}

#[test]
fn the_watcher_position_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index.redb");
    {
        let index = Index::open_default(&path).unwrap();
        assert_eq!(index.watch_position(1).unwrap(), None);
        index.set_watch_position(1, b"journal:12345").unwrap();
    }
    let index = Index::open_default(&path).unwrap();
    assert_eq!(
        index.watch_position(1).unwrap().as_deref(),
        Some(b"journal:12345".as_slice())
    );
}

#[test]
fn a_scripted_feed_drives_polls_in_order() {
    let mut w = MemWatcher::new();
    w.push_paths(["a", "b"]).push_rescan().push_paths(["c"]);

    let first = w.poll().unwrap();
    assert_eq!(first.len(), 2);
    assert!(!first.needs_rescan);

    assert!(w.poll().unwrap().needs_rescan);

    let third = w.poll().unwrap();
    assert!(third.paths.contains("c"));

    // Drained: a quiet poll is empty, not an error.
    assert!(w.poll().unwrap().is_empty());
}
