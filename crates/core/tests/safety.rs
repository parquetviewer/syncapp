//! The brake, the net, and the door.
//!
//! None of this is about correctness in the usual sense — a sync that deletes
//! everything both peers agree is deleted is *correct*. These are the
//! mechanisms that stand between correct and catastrophic.

use std::time::Duration;

use syncapp_core::fs::{FileSystem, RealFs};
use syncapp_core::identity::Identity;
use syncapp_core::net::quic::{PeerPolicy, QuicNode};
use syncapp_core::net::{Message, Transport};
use syncapp_core::safety::{DeletionGuard, Trash, Verdict};

fn scratch() -> (tempfile::TempDir, RealFs) {
    (tempfile::tempdir().expect("tempdir"), RealFs::new())
}

fn write(fs: &RealFs, path: &std::path::Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs.create_dir_all(p).unwrap();
    }
    let mut h = fs.create(path).unwrap();
    fs.write_all(&mut h, bytes).unwrap();
    fs.close(h).unwrap();
}

// ---------------------------------------------------------------------------
// The brake
// ---------------------------------------------------------------------------

#[test]
fn ordinary_deletions_pass() {
    let g = DeletionGuard::default();
    assert_eq!(g.check(0, 1000), Verdict::Proceed);
    assert_eq!(g.check(1, 1000), Verdict::Proceed);
    assert_eq!(g.check(40, 1000), Verdict::Proceed);
    // The case the first defaults got wrong: deleting one directory of a few
    // hundred files is ordinary life, not an accident.
    assert_eq!(g.check(500, 22_000), Verdict::Proceed);
}

/// The story Phase 0 described: a folder disappears on one device and the mesh
/// dutifully carries it everywhere.
#[test]
fn a_folder_being_wiped_is_held() {
    let g = DeletionGuard::default();
    assert!(g.check(5000, 5000).is_held(), "a full wipe went through");
    assert!(g.check(500, 600).is_held());
}

#[test]
fn either_limit_is_enough_on_its_own() {
    let g = DeletionGuard::default();
    // Under half of a huge folder, but a large number in absolute terms.
    assert!(
        g.check(10_000, 1_000_000).is_held(),
        "the count limit did nothing"
    );
    // A small number, but most of a small folder.
    assert!(
        g.check(12, 20).is_held(),
        "the proportion limit did nothing"
    );
}

/// A folder with nothing in it has no proportion to exceed, and dividing by
/// zero to find out would be worse than not asking.
#[test]
fn an_empty_folder_falls_back_to_the_count() {
    let g = DeletionGuard::default();
    assert_eq!(g.check(1, 0), Verdict::Proceed);
    assert!(g.check(20_000, 0).is_held());
}

#[test]
fn the_brake_can_be_released_deliberately() {
    let g = DeletionGuard::disabled();
    assert_eq!(g.check(1_000_000, 1_000_000), Verdict::Proceed);
}

#[test]
fn a_hold_says_why() {
    match DeletionGuard::default().check(5000, 5000) {
        Verdict::Hold { reason } => {
            assert!(
                reason.contains("5000"),
                "the reason omitted the count: {reason}"
            );
        }
        other => panic!("expected a hold, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The net
// ---------------------------------------------------------------------------

#[test]
fn a_deleted_file_is_recoverable() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    write(&fs, &root.join("notes.txt"), b"the only copy");

    let trash = Trash::new(&root);
    assert!(trash.put(&fs, &root, "notes.txt").unwrap());

    // Gone from the folder.
    assert!(!fs.exists(&root.join("notes.txt")));

    // Present in the trash, with its contents.
    let entries = fs.read_dir(trash.dir()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(fs.read(&entries[0]).unwrap(), b"the only copy");
}

/// The trash lives under `.syncapp/`, outside anything that syncs. A trash
/// folder that propagated would carry the deletions it exists to undo.
#[test]
fn the_trash_is_outside_the_synced_tree() {
    let root = std::path::Path::new("/sync/photos");
    let trash = Trash::new(root);
    assert!(trash.dir().starts_with(root.join(".syncapp")));
}

/// Two deletions of the same path over a folder's life must both be
/// recoverable: restoring the wrong one of two versions is barely better than
/// restoring neither.
#[test]
fn deleting_the_same_path_twice_keeps_both() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    let trash = Trash::new(&root);

    write(&fs, &root.join("f.txt"), b"first version");
    trash.put(&fs, &root, "f.txt").unwrap();
    std::thread::sleep(Duration::from_millis(5));
    write(&fs, &root.join("f.txt"), b"second version");
    trash.put(&fs, &root, "f.txt").unwrap();

    let entries = fs.read_dir(trash.dir()).unwrap();
    assert_eq!(entries.len(), 2, "the second deletion overwrote the first");
    let mut bodies: Vec<Vec<u8>> = entries.iter().map(|p| fs.read(p).unwrap()).collect();
    bodies.sort();
    assert_eq!(
        bodies,
        vec![b"first version".to_vec(), b"second version".to_vec()]
    );
}

#[test]
fn trashing_something_already_gone_is_not_an_error() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    fs.create_dir_all(&root).unwrap();
    let trash = Trash::new(&root);
    assert!(!trash.put(&fs, &root, "never_existed.txt").unwrap());
}

#[test]
fn a_nested_path_flattens_into_the_trash() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    write(&fs, &root.join("a").join("b").join("deep.txt"), b"nested");

    let trash = Trash::new(&root);
    trash.put(&fs, &root, "a/b/deep.txt").unwrap();

    let entries = fs.read_dir(trash.dir()).unwrap();
    assert_eq!(entries.len(), 1);
    let name = entries[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(name.contains("a_b_deep.txt"), "unexpected name {name}");
}

#[test]
fn the_sweep_drops_what_is_past_retention() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    // Retention of zero makes everything already expired.
    let trash = Trash::new(&root).with_limits(Duration::ZERO, u64::MAX);

    write(&fs, &root.join("old.txt"), b"stale");
    trash.put(&fs, &root, "old.txt").unwrap();
    assert_eq!(trash.stats(&fs).unwrap().entries, 1);

    std::thread::sleep(Duration::from_millis(5));
    let swept = trash.sweep(&fs).unwrap();
    assert_eq!(swept.expired, 1);
    assert_eq!(trash.stats(&fs).unwrap().entries, 0);
}

#[test]
fn the_sweep_enforces_the_size_cap_oldest_first() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    // Generous retention, tiny cap: only the size rule should bite.
    let trash = Trash::new(&root).with_limits(Duration::from_secs(3600), 250);

    for i in 0..4 {
        write(&fs, &root.join(format!("f{i}.bin")), &[b'x'; 100]);
        trash.put(&fs, &root, &format!("f{i}.bin")).unwrap();
        std::thread::sleep(Duration::from_millis(3));
    }
    assert_eq!(trash.stats(&fs).unwrap().bytes, 400);

    let swept = trash.sweep(&fs).unwrap();
    assert!(
        swept.over_cap >= 2,
        "the cap freed only {} entries",
        swept.over_cap
    );
    assert!(trash.stats(&fs).unwrap().bytes <= 250);

    // What survived is the newest, which is what someone reaching for the trash
    // is most likely to want.
    let left = fs.read_dir(trash.dir()).unwrap();
    let names: Vec<String> = left
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n.contains("f3.bin")),
        "the newest was swept"
    );
}

/// Git marks its objects read-only, and a file moved to the trash keeps the
/// mark. It goes in, and it comes out again when its time is up.
#[test]
fn a_read_only_file_is_trashed_and_swept_like_any_other() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    let trash = Trash::new(&root).with_limits(Duration::ZERO, u64::MAX);
    for n in ["a.obj", "b.txt"] {
        write(&fs, &root.join(n), b"bytes");
    }
    let mut perm = std::fs::metadata(root.join("a.obj")).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(root.join("a.obj"), perm).unwrap();

    assert!(trash.put(&fs, &root, "a.obj").unwrap());
    assert!(trash.put(&fs, &root, "b.txt").unwrap());
    assert!(!root.join("a.obj").exists());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(trash.sweep(&fs).unwrap().expired, 2);
    assert_eq!(trash.stats(&fs).unwrap().entries, 0);
}

/// Moved, not copied: the date on it is the one it had, and a directory of the
/// name is not a file to be thrown away.
#[test]
fn trashing_moves_the_file_itself() {
    let (dir, fs) = scratch();
    let root = dir.path().join("folder");
    let trash = Trash::new(&root);
    write(&fs, &root.join("f"), b"x");
    let then = std::time::SystemTime::now() - Duration::from_secs(86_400 * 400);
    std::fs::File::options()
        .write(true)
        .open(root.join("f"))
        .unwrap()
        .set_modified(then)
        .unwrap();
    assert!(trash.put(&fs, &root, "f").unwrap());
    let kept = fs.read_dir(trash.dir()).unwrap();
    let age = std::fs::metadata(&kept[0]).unwrap().modified().unwrap();
    assert!(age.elapsed().unwrap() > Duration::from_secs(86_400 * 399));

    std::fs::create_dir(root.join("d")).unwrap();
    assert!(!trash.put(&fs, &root, "d").unwrap());
    assert!(root.join("d").is_dir());
}

#[test]
fn sweeping_an_untouched_trash_is_harmless() {
    let (dir, fs) = scratch();
    let trash = Trash::new(&dir.path().join("folder"));
    assert_eq!(trash.sweep(&fs).unwrap().expired, 0);
    assert_eq!(trash.stats(&fs).unwrap().entries, 0);
}

// ---------------------------------------------------------------------------
// The door
// ---------------------------------------------------------------------------

#[test]
fn a_node_is_closed_until_a_peer_is_paired() {
    let p = PeerPolicy::closed();
    let stranger = Identity::generate().id();
    assert!(!p.permits(&stranger));

    p.allow(stranger);
    assert!(p.permits(&stranger));
    assert_eq!(p.allowed_peers(), vec![stranger]);

    p.deny(stranger);
    assert!(!p.permits(&stranger));
}

#[test]
fn an_open_node_permits_anyone() {
    let p = PeerPolicy::open();
    assert!(p.permits(&Identity::generate().id()));
    assert!(p.is_open());
}

/// The gap this closes: TLS proves who a peer is, and says nothing about
/// whether we wanted to hear from them. Without the check, anything on the LAN
/// could open a connection to a node serving a folder.
#[test]
fn an_unpaired_peer_is_refused() {
    use std::time::Instant;

    let server_id = Identity::generate();
    let client_id = Identity::generate();

    // Closed, which is the default.
    let server = QuicNode::bind(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
    let client = QuicNode::bind_with_policy(
        &client_id,
        "127.0.0.1:0".parse().unwrap(),
        PeerPolicy::open(),
    )
    .unwrap();

    client.add_peer(server.local_id(), server.local_addr());
    client
        .send(&server.local_id(), Message::new(b"let me in".to_vec()))
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        assert!(
            server.try_recv().unwrap().is_none(),
            "an unpaired peer got a message through"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_paired_peer_gets_through() {
    use std::time::Instant;

    let server_id = Identity::generate();
    let client_id = Identity::generate();

    let server = QuicNode::bind(&server_id, "127.0.0.1:0".parse().unwrap()).unwrap();
    let client = QuicNode::bind_with_policy(
        &client_id,
        "127.0.0.1:0".parse().unwrap(),
        PeerPolicy::open(),
    )
    .unwrap();

    // The same setup as the refusal test, with one line different.
    server.allow(client.local_id());

    client.add_peer(server.local_id(), server.local_addr());
    client
        .send(&server.local_id(), Message::new(b"hello".to_vec()))
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = None;
    while Instant::now() < deadline && got.is_none() {
        got = server.try_recv().unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    let (from, msg) = got.expect("a paired peer was refused");
    assert_eq!(from, client.local_id());
    assert_eq!(msg.payload, b"hello");
}
