//! Range-based reconciliation.
//!
//! The claim being tested is not "it finds the differences" — that is easy and
//! a full exchange would do it. It is that the cost tracks the *differences*
//! rather than the corpus, which is the entire reason for the algorithm.

use syncapp_core::index::{FileMeta, FolderId, Index};
use syncapp_core::recon::{Fingerprint, LIST_THRESHOLD, Range, reconcile};

const A: FolderId = 1;
const B: FolderId = 2;

fn open() -> (tempfile::TempDir, Index) {
    let dir = tempfile::tempdir().expect("tempdir");
    let index = Index::open_default(&dir.path().join("index.redb")).expect("open");
    (dir, index)
}

fn meta(seed: u64) -> FileMeta {
    let mut content_hash = [0u8; 32];
    content_hash[0..8].copy_from_slice(&seed.to_le_bytes());
    FileMeta {
        size: seed,
        mtime_ns: seed as i64,
        file_id: seed,
        content_hash: syncapp_core::index::ContentHash::from_stored(content_hash),
        version: 1,
        generation: 1,
        flags: 0,
    }
}

/// Fills a folder with `n` files whose content is derived from their index, so
/// two folders built the same way are identical.
fn fill(index: &Index, folder: FolderId, n: u64) {
    let mut ing = index.ingest().unwrap();
    for i in 0..n {
        ing.put(folder, &path_of(i), &meta(i)).unwrap();
    }
    ing.commit().unwrap();
}

fn path_of(i: u64) -> String {
    format!("dir{:03}/file{:06}.dat", i / 1000, i)
}

fn put(index: &Index, folder: FolderId, path: &str, seed: u64) {
    let mut ing = index.ingest().unwrap();
    ing.put(folder, path, &meta(seed)).unwrap();
    ing.commit().unwrap();
}

fn remove(index: &Index, folder: FolderId, path: &str) {
    let mut ing = index.ingest().unwrap();
    ing.remove(folder, path).unwrap();
    ing.commit().unwrap();
}

// ---------------------------------------------------------------------------
// The fingerprint
// ---------------------------------------------------------------------------

/// Two peers walk their own storage and nothing guarantees the same order, so
/// the summary has to be order-independent or the whole scheme collapses.
#[test]
fn the_fingerprint_does_not_care_about_order() {
    let items = [("a", 1u64), ("b", 2), ("c", 3), ("d", 4)];

    let mut forward = Fingerprint::ZERO;
    for (p, s) in items {
        forward.add(Fingerprint::of(p, &meta(s).claim()));
    }
    let mut backward = Fingerprint::ZERO;
    for (p, s) in items.iter().rev() {
        backward.add(Fingerprint::of(p, &meta(*s).claim()));
    }
    assert_eq!(forward, backward);
}

/// XOR is the usual shortcut and it is weaker: an item present twice cancels
/// itself out, so a duplicating bug produces a fingerprint that says all is
/// well. Addition has no such blind spot.
#[test]
fn a_duplicate_entry_changes_the_fingerprint() {
    let one = Fingerprint::of("a", &meta(1).claim());
    let mut twice = Fingerprint::ZERO;
    twice.add(one);
    twice.add(one);
    assert_ne!(twice, Fingerprint::ZERO, "the duplicate cancelled itself");
    assert_ne!(twice, one);
}

#[test]
fn content_and_path_both_matter() {
    let a = Fingerprint::of("same/path", &meta(1).claim());
    let b = Fingerprint::of("same/path", &meta(2).claim());
    let c = Fingerprint::of("other/path", &meta(1).claim());
    assert_ne!(a, b, "different content produced the same fingerprint");
    assert_ne!(a, c, "different path produced the same fingerprint");
}

// ---------------------------------------------------------------------------
// Reconciliation
// ---------------------------------------------------------------------------

/// The common case after a first sync, and the one that has to be nearly free.
#[test]
fn identical_folders_settle_immediately() {
    let (_d, index) = open();
    fill(&index, A, 5_000);
    fill(&index, B, 5_000);

    let (div, a_stats, b_stats) = reconcile(&index, A, &index, B).unwrap();

    assert!(div.is_empty(), "found differences where there are none");
    assert_eq!(
        b_stats.ranges_agreed, 1,
        "the whole space should match at once"
    );
    assert_eq!(a_stats.items_sent, 0);
    assert_eq!(b_stats.items_sent, 0);
    assert!(
        a_stats.messages + b_stats.messages <= 3,
        "5000 identical files cost {} messages",
        a_stats.messages + b_stats.messages
    );
}

#[test]
fn both_empty_is_not_a_difference() {
    let (_d, index) = open();
    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();
    assert!(div.is_empty());
}

#[test]
fn a_file_only_the_peer_has_is_found() {
    let (_d, index) = open();
    fill(&index, A, 200);
    fill(&index, B, 200);
    put(&index, B, "zzz/extra.dat", 9999);

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    assert_eq!(div.theirs.len(), 1);
    assert!(div.theirs.contains_key("zzz/extra.dat"));
    assert!(div.ours.is_empty());
}

#[test]
fn a_file_only_we_have_is_found() {
    let (_d, index) = open();
    fill(&index, A, 200);
    fill(&index, B, 200);
    put(&index, A, "zzz/ours.dat", 8888);

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    assert_eq!(div.ours.len(), 1);
    assert!(div.ours.contains("zzz/ours.dat"));
    assert!(div.theirs.is_empty());
}

#[test]
fn the_same_path_with_different_content_is_found_from_both_sides() {
    let (_d, index) = open();
    fill(&index, A, 200);
    fill(&index, B, 200);
    // Same name, different bytes.
    put(&index, B, &path_of(37), 123_456);

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    let p = path_of(37);
    assert!(div.theirs.contains_key(&p), "the peer's version was missed");
    assert!(div.ours.contains(&p), "our version was missed");
    assert_eq!(div.len(), 2);
}

#[test]
fn a_deletion_shows_up_as_ours_only() {
    let (_d, index) = open();
    fill(&index, A, 200);
    fill(&index, B, 200);
    remove(&index, B, &path_of(50));

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    assert!(div.ours.contains(&path_of(50)));
    assert!(div.theirs.is_empty());
}

/// The point of the whole algorithm.
#[test]
fn cost_tracks_the_differences_not_the_corpus() {
    fn run(n: u64) -> (u64, u64) {
        let (_d, index) = open();
        fill(&index, A, n);
        fill(&index, B, n);
        // Exactly one difference, wherever the corpus size puts it.
        put(&index, B, "zzz/one_difference.dat", 42);

        let (div, a, b) = reconcile(&index, A, &index, B).unwrap();
        assert_eq!(div.len(), 1, "at n={n}");
        (a.messages + b.messages, a.items_sent + b.items_sent)
    }

    let (small_msgs, small_items) = run(100);
    let (large_msgs, large_items) = run(20_000);

    // A difference has to be listed by somebody, or it was found by accident.
    assert!(
        small_items > 0,
        "the small corpus settled without listing anything"
    );
    assert!(
        large_items > 0,
        "the large corpus settled without listing anything"
    );

    // A 200x larger corpus with the same single difference must not cost
    // anything like 200x the traffic.
    assert!(
        large_msgs < small_msgs * 4,
        "200x the files cost {small_msgs} -> {large_msgs} messages"
    );
    assert!(
        large_items < 500,
        "listing {large_items} items to find one difference is a full exchange \
         by another name"
    );
}

/// A folder with fewer entries than the listing threshold should be settled by
/// listing rather than by splitting.
#[test]
fn a_tiny_folder_is_listed_outright() {
    let (_d, index) = open();
    fill(&index, A, LIST_THRESHOLD / 2);
    fill(&index, B, LIST_THRESHOLD / 2);
    put(&index, B, "zzz/extra.dat", 1);

    let (div, a, b) = reconcile(&index, A, &index, B).unwrap();
    assert_eq!(div.len(), 1);
    assert!(
        a.items_sent + b.items_sent > 0,
        "a tiny range should have been listed"
    );
    assert!(a.messages + b.messages <= 4);
}

#[test]
fn many_scattered_differences_are_all_found() {
    let (_d, index) = open();
    fill(&index, A, 2_000);
    fill(&index, B, 2_000);

    // Spread across the key space so several ranges disagree at once.
    let changed: Vec<u64> = (0..2_000).step_by(97).collect();
    for i in &changed {
        put(&index, B, &path_of(*i), 500_000 + *i);
    }

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    for i in &changed {
        let p = path_of(*i);
        assert!(div.theirs.contains_key(&p), "missed {p} from the peer");
        assert!(div.ours.contains(&p), "missed our own {p}");
    }
    assert_eq!(div.theirs.len(), changed.len());
}

#[test]
fn one_side_empty_finds_everything() {
    let (_d, index) = open();
    fill(&index, B, 150);

    let (div, _, _) = reconcile(&index, A, &index, B).unwrap();

    assert_eq!(div.theirs.len(), 150);
    assert!(div.ours.is_empty());
}

/// Scoping a sync to a subfolder is handing reconciliation a smaller range, so
/// the range has to be exactly right: everything under the directory and
/// nothing else, including the neighbours whose names merely start the same way.
#[test]
fn a_prefix_range_covers_the_directory_and_stops_there() {
    let r = Range::under("notes");
    assert!(r.contains("notes/.env"));
    assert!(r.contains("notes/a/b/c.txt"));
    assert!(r.contains("notes/~last"), "high bytes are still under it");
    // The directory entry itself is not a file, and a sibling that shares the
    // first letters is a different directory.
    assert!(!r.contains("notes"));
    assert!(!r.contains("notes2/x"));
    assert!(!r.contains("notes-old/x"));
    assert!(!r.contains("note/x"));
    assert!(!r.contains("zzz"));

    // Written either way, and with or without slashes, it means the same thing.
    assert_eq!(Range::under("notes"), Range::under("/notes/"));
    // Nested, and the empty prefix is the whole folder.
    assert!(Range::under("a/b").contains("a/b/c"));
    assert!(!Range::under("a/b").contains("a/bb/c"));
    assert_eq!(Range::under(""), Range::all());
    assert_eq!(Range::under("/"), Range::all());
}
