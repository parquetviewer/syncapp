//! Version vectors and conflict resolution.
//!
//! The algebra is small enough to get exactly right, and getting it wrong means
//! silently keeping the wrong file — the failure mode that destroys trust in a
//! sync tool faster than any crash.

use syncapp_core::index::{Claim, ContentHash};
use syncapp_core::net::PeerId;
use syncapp_core::versions::{Order, Resolution, Side, VersionVector, quarantine_path, resolve};

fn dev(n: u8) -> PeerId {
    PeerId::synthetic(n)
}

fn hash(n: u8) -> Claim {
    Claim::Live(content(n))
}

fn content(n: u8) -> ContentHash {
    ContentHash::from_stored([n; 32])
}

// ---------------------------------------------------------------------------
// The algebra
// ---------------------------------------------------------------------------

#[test]
fn an_empty_vector_equals_another() {
    assert_eq!(
        VersionVector::new().compare(&VersionVector::new()),
        Order::Equal
    );
}

#[test]
fn one_edit_makes_a_vector_newer() {
    let a = VersionVector::first(dev(1));
    let b = VersionVector::new();
    assert_eq!(a.compare(&b), Order::Newer);
    assert_eq!(b.compare(&a), Order::Older);
}

/// A device missing from a vector is a zero, not an unknown. Treating it as
/// unknown would make every first contact look like a conflict.
#[test]
fn a_missing_device_counts_as_zero() {
    let mut a = VersionVector::new();
    a.set(dev(1), 3);
    let mut b = VersionVector::new();
    b.set(dev(1), 3);
    b.set(dev(2), 0);
    assert_eq!(a.compare(&b), Order::Equal);
}

/// Two devices editing without hearing from each other. No clock resolves this,
/// which is the entire reason vectors exist.
#[test]
fn independent_edits_are_concurrent() {
    let a = VersionVector::first(dev(1));
    let b = VersionVector::first(dev(2));
    assert_eq!(a.compare(&b), Order::Concurrent);
    assert_eq!(b.compare(&a), Order::Concurrent);
}

#[test]
fn seeing_the_others_edit_restores_an_order() {
    let mut a = VersionVector::first(dev(1));
    let b = VersionVector::first(dev(2));
    assert_eq!(a.compare(&b), Order::Concurrent);

    // A learns about B's edit and then makes another of its own.
    a.merge(&b);
    a.bump(dev(1));
    assert_eq!(a.compare(&b), Order::Newer);
}

#[test]
fn merging_takes_the_per_device_maximum() {
    let mut a = VersionVector::new();
    a.set(dev(1), 5);
    a.set(dev(2), 1);
    let mut b = VersionVector::new();
    b.set(dev(1), 2);
    b.set(dev(3), 9);

    a.merge(&b);
    assert_eq!(a.get(&dev(1)), 5, "merge went backwards");
    assert_eq!(a.get(&dev(2)), 1);
    assert_eq!(a.get(&dev(3)), 9);
}

/// Vectors otherwise grow forever with every device that ever touched a folder.
#[test]
fn collapsing_drops_what_everyone_has_seen() {
    let mut v = VersionVector::new();
    v.set(dev(1), 5);
    v.set(dev(2), 3);
    v.set(dev(3), 7);

    // Every peer has seen device 1 up to 5 and device 2 up to 3.
    let mut common = VersionVector::new();
    common.set(dev(1), 5);
    common.set(dev(2), 3);
    common.set(dev(3), 4);

    v.collapse(&common);
    assert_eq!(v.get(&dev(1)), 0, "fully agreed history was kept");
    assert_eq!(v.get(&dev(2)), 0);
    assert_eq!(v.get(&dev(3)), 7, "unagreed history was dropped");
}

#[test]
fn a_vector_survives_encoding() {
    let mut v = VersionVector::new();
    v.set(dev(1), 42);
    v.set(dev(7), u64::MAX);
    let round = VersionVector::decode(&v.encode()).expect("decode failed");
    assert_eq!(round, v);

    assert_eq!(
        VersionVector::decode(&VersionVector::new().encode()),
        Some(VersionVector::new())
    );
    assert!(VersionVector::decode(&[]).is_none());
    assert!(
        VersionVector::decode(&[9, 0, 1, 2]).is_none(),
        "a truncated vector decoded"
    );
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

#[test]
fn identical_versions_need_nothing() {
    let v = VersionVector::first(dev(1));
    assert_eq!(
        resolve((&v, &hash(1)), (&v, &hash(1))),
        Resolution::Unchanged
    );
}

/// The case that otherwise produces endless spurious conflicts: a file touched
/// on two devices, ending up with the same bytes.
#[test]
fn the_same_bytes_are_never_a_conflict() {
    let a = VersionVector::first(dev(1));
    let b = VersionVector::first(dev(2));
    assert_eq!(a.compare(&b), Order::Concurrent);

    match resolve((&a, &hash(9)), (&b, &hash(9))) {
        Resolution::SameContent(merged) => {
            assert_eq!(merged.get(&dev(1)), 1);
            assert_eq!(merged.get(&dev(2)), 1);
        }
        other => panic!("identical content resolved as {other:?}"),
    }
}

#[test]
fn a_strictly_newer_version_wins_without_a_conflict() {
    let mut ours = VersionVector::first(dev(1));
    let theirs = ours.clone();
    ours.bump(dev(1));

    assert_eq!(
        resolve((&ours, &hash(1)), (&theirs, &hash(2))),
        Resolution::KeepOurs
    );
    assert_eq!(
        resolve((&theirs, &hash(2)), (&ours, &hash(1))),
        Resolution::TakeTheirs
    );
}

#[test]
fn concurrent_edits_with_different_bytes_are_a_conflict() {
    let ours = VersionVector::first(dev(1));
    let theirs = VersionVector::first(dev(2));

    match resolve((&ours, &hash(1)), (&theirs, &hash(2))) {
        Resolution::Conflict { merged, .. } => {
            assert_eq!(merged.get(&dev(1)), 1);
            assert_eq!(merged.get(&dev(2)), 1);
        }
        other => panic!("a real conflict resolved as {other:?}"),
    }
}

/// A rule based on modification time would have three machines choosing three
/// different winners. Arbitrary but unanimous beats sensible but inconsistent.
#[test]
fn every_device_picks_the_same_winner() {
    let ours = VersionVector::first(dev(1));
    let theirs = VersionVector::first(dev(2));

    let from_our_side = resolve((&ours, &hash(1)), (&theirs, &hash(2)));
    let from_their_side = resolve((&theirs, &hash(2)), (&ours, &hash(1)));

    let winner_hash = |r: &Resolution, ours: u8, theirs: u8| match r {
        Resolution::Conflict { winner, .. } => match winner {
            Side::Ours => ours,
            Side::Theirs => theirs,
        },
        other => panic!("expected a conflict, got {other:?}"),
    };

    assert_eq!(
        winner_hash(&from_our_side, 1, 2),
        winner_hash(&from_their_side, 2, 1),
        "the two devices disagreed about which version wins"
    );
}

/// Identical histories with different bytes means something was lost. Picking
/// silently would be the worst possible answer.
#[test]
fn equal_histories_with_different_bytes_still_conflict() {
    let v = VersionVector::first(dev(1));
    assert!(matches!(
        resolve((&v, &hash(1)), (&v, &hash(2))),
        Resolution::Conflict { .. }
    ));
}

/// The whole point: a conflict copy inside the synced folder would itself sync,
/// and then the copies conflict with each other.
#[test]
fn the_loser_is_quarantined_outside_the_folder() {
    let root = std::path::Path::new("/sync/photos");
    let p = quarantine_path(root, "trips/2024/beach.jpg", &content(0xAB));

    assert!(p.starts_with(root.join(".syncapp").join("conflicts")));
    let name = p.file_name().unwrap().to_string_lossy().into_owned();
    // Flattened, so a conflict never recreates the directory tree it came from,
    // and tagged by content so two conflicts over one path do not collide.
    assert!(name.starts_with("trips_2024_beach.jpg"));
    assert!(name.contains("abab"));

    let other = quarantine_path(root, "trips/2024/beach.jpg", &content(0xCD));
    assert_ne!(p, other, "two different versions shared a quarantine slot");
}
