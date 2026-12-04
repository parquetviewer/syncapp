//! Warm-start behaviour, against a scripted change feed.
//!
//! The platform watchers are tested by running them (see the `watch_demo`
//! example); what needs testing here is what happens to the index when a feed
//! reports something, including the cases that are hard to provoke for real —
//! an id the index has never seen, or a journal that wrapped.

use std::sync::Mutex;

use syncapp_core::index::{ContentHash, Index};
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
    fn hash(&self, e: &ScanEntry) -> std::io::Result<ContentHash> {
        self.0.lock().unwrap().push(e.path.clone());
        let mut h = [0u8; 32];
        h[0..8].copy_from_slice(&e.size.to_le_bytes());
        h[8..16].copy_from_slice(&e.mtime_ns.to_le_bytes());
        Ok(ContentHash::from_stored(h))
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

// ---------------------------------------------------------------------------
// The incremental path against real folders
// ---------------------------------------------------------------------------
//
// What a feed reports for a rename or a move, applied to a folder where it
// really happened. Both platform watchers used to skip directory events, so a
// moved directory never reached the index under its new name and stayed live
// under its old one; the journal also never looked at the directory a renamed
// file had left. Measured on the Windows watcher: a directory moved and two
// files renamed left the index claiming 37 files over a disk holding 35, and
// the folder check called two equally stale indexes the same.

mod real {
    use std::path::Path;

    use syncapp_core::index::Index;
    use syncapp_core::net::PeerId;
    use syncapp_core::scanner::Scanner;
    use syncapp_core::walk;
    use syncapp_core::watcher::Changes;

    const FOLDER: u64 = 1;

    fn device() -> PeerId {
        PeerId::synthetic(7)
    }

    fn folder() -> (tempfile::TempDir, std::path::PathBuf, Index) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for (p, body) in [
            ("chat/photos/1.jpg", "p1"),
            ("chat/photos/2.jpg", "p2"),
            ("chat/files/a.pdf", "fa"),
            ("docs/a.txt", "doc a"),
            ("docs/keep.txt", "keep"),
            ("top.txt", "top"),
        ] {
            let full = walk::full_path(&root, p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        let index = Index::open_default(&dir.path().join("index.redb")).unwrap();
        Scanner::new(&index, FOLDER)
            .device(device())
            .scan(walk::walk(&root, 0), |e| walk::hash_file(&root, e))
            .unwrap();
        (dir, root, index)
    }

    fn live(index: &Index) -> Vec<String> {
        let mut v: Vec<String> = index
            .scan_prefix(FOLDER, "")
            .unwrap()
            .into_iter()
            .filter(|(_, m)| !m.is_deleted())
            .map(|(p, _)| p)
            .collect();
        v.sort();
        v
    }

    fn on_disk(root: &Path) -> Vec<String> {
        let mut v: Vec<String> = walk::walk(root, 0).map(|e| e.path).collect();
        v.retain(|p| p != ".syncignore");
        v.sort();
        v
    }

    fn apply(changes: Changes, index: &Index, root: &Path) {
        changes.apply(index, FOLDER, root, device()).unwrap();
    }

    /// The journal's shape of a renamed file: the file under its new name, and
    /// the directory it was in, marked dirty because that is where the old
    /// name has to be found missing.
    #[test]
    fn a_renamed_file_leaves_no_live_row_under_its_old_name() {
        let (_d, root, index) = folder();
        std::fs::rename(root.join("docs/a.txt"), root.join("docs/b.txt")).unwrap();

        let mut c = Changes::default();
        c.paths.insert("docs/b.txt".into());
        c.dirs.insert("docs".into());
        apply(c, &index, &root);

        assert_eq!(live(&index), on_disk(&root));
        assert!(
            index
                .get(FOLDER, "docs/a.txt")
                .unwrap()
                .unwrap()
                .is_deleted()
        );
    }

    /// The journal's shape of a moved directory: one record for the directory,
    /// resolving to where it is now, and none for anything inside it.
    #[test]
    fn a_directory_moved_as_the_journal_reports_it_is_reindexed_where_it_went() {
        let (_d, root, index) = folder();
        std::fs::create_dir_all(root.join("old")).unwrap();
        std::fs::rename(root.join("chat"), root.join("old").join("chat")).unwrap();

        let mut c = Changes::default();
        c.trees.insert("old/chat".into());
        c.dirs.insert(String::new());
        c.dirs.insert("old".into());
        apply(c, &index, &root);

        assert_eq!(live(&index), on_disk(&root));
        let old = index.get(FOLDER, "chat/photos/1.jpg").unwrap().unwrap();
        assert!(old.is_deleted());
        let new = index.get(FOLDER, "old/chat/photos/1.jpg").unwrap().unwrap();
        assert!(!new.is_deleted());
    }

    /// FSEvents' shape of the same move: one event per name of the directory,
    /// the old one no longer there.
    #[test]
    fn a_directory_moved_as_fsevents_reports_it_is_reindexed_where_it_went() {
        let (_d, root, index) = folder();
        std::fs::rename(root.join("chat"), root.join("talk")).unwrap();

        let mut c = Changes::default();
        c.trees.insert("chat".into());
        c.trees.insert("talk".into());
        apply(c, &index, &root);

        assert_eq!(live(&index), on_disk(&root));
        assert_eq!(index.count_tombstones(FOLDER).unwrap(), 3);
    }

    /// A tree moved somewhere the folder's rules ignore leaves the folder, as
    /// far as syncing goes: the old paths are deletions and the new ones are
    /// not indexed, which is what a full scan concludes too.
    #[test]
    fn a_directory_moved_into_an_ignored_place_is_not_walked() {
        let (_d, root, index) = folder();
        std::fs::write(root.join(".syncignore"), "parked/\n").unwrap();
        std::fs::create_dir_all(root.join("parked")).unwrap();
        std::fs::rename(root.join("chat"), root.join("parked").join("chat")).unwrap();

        let mut c = Changes::default();
        c.trees.insert("parked/chat".into());
        c.dirs.insert(String::new());
        apply(c, &index, &root);

        let now = live(&index);
        assert!(now.iter().all(|p| !p.starts_with("parked/")), "{now:?}");
        assert!(now.iter().all(|p| !p.starts_with("chat/")), "{now:?}");
    }

    /// A deletion at the root is found through the root's own children, now
    /// listed without reading every subtree beside them.
    #[test]
    fn a_file_deleted_at_the_root_is_found_through_the_dirty_root() {
        let (_d, root, index) = folder();
        std::fs::remove_file(root.join("top.txt")).unwrap();

        let mut c = Changes::default();
        c.dirs.insert(String::new());
        apply(c, &index, &root);

        assert_eq!(live(&index), on_disk(&root));
        assert!(index.get(FOLDER, "top.txt").unwrap().unwrap().is_deleted());
    }
}
