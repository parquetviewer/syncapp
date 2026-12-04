//! What a held batch would remove, as the person asked to approve it sees it.
//!
//! The case that motivated it, reproduced: a folder moved into a subfolder on
//! one machine reaches the other as eleven thousand deletions of the old
//! paths, the guard holds them, and the panel used to offer a count and a
//! button. These tests hold the report to the two answers that make the
//! button safe to press: where the batch is, and whether any of it exists
//! nowhere else.

use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::RealFs;
use syncapp_core::held::{HeldReport, Side, Standing};
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::scanner::Scanner;
use syncapp_core::walk;

const FOLDER: FolderId = 1;

fn index_of(root: &Path, at: &Path) -> Index {
    let index = Index::open_default(&at.join("index.redb")).expect("index");
    Scanner::new(&index, FOLDER)
        .device(PeerId::synthetic(b'a'))
        .scan(walk::walk(root, 0), |e| walk::hash_file(root, e))
        .expect("scan");
    index
}

fn put(root: &Path, files: &[(String, Vec<u8>)]) {
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(n.clone(), c.clone()))
        .collect();
    Applier::flat(&RealFs::new(), root, 64)
        .write_batch(&specs)
        .unwrap();
}

/// The holding side after a move: the old directory is still here, the new
/// one has arrived beside it, and the peer wants the old one gone.
#[test]
fn a_moved_directory_is_reported_as_whole_and_nothing_lost() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let mut files = Vec::new();
    for i in 0..40 {
        let sub = if i % 2 == 0 { "photos" } else { "files" };
        let body = format!("chat body {i}").into_bytes();
        files.push((format!("ex/chat/{sub}/{i}.jpg"), body.clone()));
        files.push((format!("ex/old/chat/{sub}/{i}.jpg"), body));
    }
    files.push(("ex/other.txt".to_string(), b"stays".to_vec()));
    put(&root, &files);
    let index = index_of(&root, dir.path());

    let batch: Vec<String> = files
        .iter()
        .map(|(n, _)| n.clone())
        .filter(|n| n.starts_with("ex/chat/"))
        .collect();
    let r = HeldReport::build(&index, FOLDER, &batch, Side::Holding).unwrap();

    assert_eq!(r.total, 40);
    assert_eq!(r.examined, 40);
    assert_eq!(r.copied, 40, "every file has its copy under old/");
    assert_eq!(r.only, 0);
    assert!(r.nothing_lost());
    assert_eq!(r.common, "ex/chat", "the batch is the moved directory");
    assert_eq!(r.common_live, 40, "and all of it");
    assert_eq!(r.common_moved_to.as_deref(), Some("ex/old/chat"));

    assert_eq!(r.groups.len(), 2, "{:?}", r.groups);
    for g in &r.groups {
        assert_eq!(g.files, 20);
        assert_eq!(g.live, 20, "{} is wholly in the batch", g.dir);
        let leaf = g.dir.rsplit('/').next().unwrap();
        assert_eq!(
            g.moved_to.as_deref(),
            Some(format!("ex/old/chat/{leaf}").as_str())
        );
    }
    for f in &r.files {
        let Standing::CopyAt(q) = &f.standing else {
            panic!("{} has no copy: {:?}", f.path, f.standing);
        };
        assert_eq!(*q, f.path.replacen("ex/chat/", "ex/old/chat/", 1));
    }
}

/// A batch where some files exist nowhere else: those are listed first, and
/// counted, because they are what a person must not wave through blind.
#[test]
fn the_only_copies_are_counted_and_listed_first() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).unwrap();

    let files = vec![
        ("a/kept.txt".to_string(), b"dup".to_vec()),
        ("b/kept.txt".to_string(), b"dup".to_vec()),
        ("a/unique-1.txt".to_string(), b"only here 1".to_vec()),
        ("a/unique-2.txt".to_string(), b"only here 22".to_vec()),
        ("a/empty.txt".to_string(), Vec::new()),
        // A copy inside the batch is no copy: it goes too.
        ("a/twin-1.txt".to_string(), b"twins".to_vec()),
        ("a/twin-2.txt".to_string(), b"twins".to_vec()),
        ("c/stays.txt".to_string(), b"unrelated".to_vec()),
    ];
    put(&root, &files);
    let index = index_of(&root, dir.path());

    let mut batch: Vec<String> = files
        .iter()
        .map(|(n, _)| n.clone())
        .filter(|n| n.starts_with("a/"))
        .collect();
    // Something the index does not know: a path already gone.
    batch.push("a/never-there.txt".to_string());
    batch.sort();
    let r = HeldReport::build(&index, FOLDER, &batch, Side::Holding).unwrap();

    assert_eq!(r.total, 7);
    assert_eq!(r.copied, 1, "only kept.txt has a copy outside the batch");
    assert_eq!(r.empty, 1);
    assert_eq!(r.only, 4, "two uniques and two twins that go together");
    assert_eq!(r.unknown, 1);
    assert_eq!(
        r.only_bytes,
        (b"only here 1".len() + b"only here 22".len() + 2 * b"twins".len()) as u64
    );
    assert!(!r.nothing_lost());
    assert_eq!(r.common, "a");
    assert_eq!(r.groups.len(), 1);
    assert!(r.groups[0].direct, "the files lie directly in a/");
    assert_eq!(
        r.groups[0].live, 6,
        "a/ holds six live files, all in the batch"
    );

    let order: Vec<&Standing> = r.files.iter().map(|f| &f.standing).collect();
    assert!(
        matches!(
            order[..4],
            [
                Standing::Only,
                Standing::Only,
                Standing::Only,
                Standing::Only
            ]
        ),
        "the only copies come first: {order:?}"
    );
    assert_eq!(*order[4], Standing::Unknown);
    assert_eq!(
        r.files
            .iter()
            .find(|f| f.path == "a/kept.txt")
            .unwrap()
            .standing,
        Standing::CopyAt("b/kept.txt".to_string())
    );
}

/// A batch spread over the whole folder says so: the common directory is the
/// root, and the groups are what lies in it.
#[test]
fn a_wipe_is_reported_against_the_whole_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let mut files = Vec::new();
    for top in ["docs", "photos", "music"] {
        for i in 0..5 {
            files.push((format!("{top}/{i}.bin"), format!("{top} {i}").into_bytes()));
        }
    }
    files.push(("readme.txt".to_string(), b"top".to_vec()));
    put(&root, &files);
    let index = index_of(&root, dir.path());

    let mut batch: Vec<String> = files.iter().map(|(n, _)| n.clone()).collect();
    batch.sort();
    let r = HeldReport::build(&index, FOLDER, &batch, Side::Holding).unwrap();

    assert_eq!(r.common, "", "the batch spans the whole folder");
    assert_eq!(r.common_live, 16, "and is all of it");
    assert_eq!(r.only, 16, "nothing survives a wipe");
    assert_eq!(r.groups.len(), 4, "{:?}", r.groups);
    assert_eq!(
        r.groups[3].dir, "",
        "the root's own files sort last, being fewest"
    );
    assert!(r.groups[3].direct);
    assert!(r.groups.iter().all(|g| g.live == g.files));
}

/// The machine that made the deletions reads the same batch off its
/// tombstones: each remembers the bytes it removed, and a move shows as
/// those bytes alive under the new name.
#[test]
fn the_deleting_side_sees_its_move_through_its_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let mut files = Vec::new();
    for i in 0..10 {
        files.push((format!("chat/{i}.txt"), format!("msg {i}").into_bytes()));
    }
    files.push(("gone.txt".to_string(), b"deleted for real".to_vec()));
    put(&root, &files);
    let index = index_of(&root, dir.path());

    // Move chat/ under old/, and delete gone.txt outright.
    std::fs::create_dir_all(root.join("old")).unwrap();
    std::fs::rename(root.join("chat"), root.join("old").join("chat")).unwrap();
    std::fs::remove_file(root.join("gone.txt")).unwrap();
    Scanner::new(&index, FOLDER)
        .device(PeerId::synthetic(b'a'))
        .scan(walk::walk(&root, 0), |e| walk::hash_file(&root, e))
        .unwrap();

    let mut batch: Vec<String> = (0..10).map(|i| format!("chat/{i}.txt")).collect();
    batch.push("gone.txt".to_string());
    batch.sort();
    let r = HeldReport::build(&index, FOLDER, &batch, Side::Deleting).unwrap();

    assert_eq!(r.copied, 10, "the moved files are alive under old/");
    assert_eq!(r.only, 1, "gone.txt was really deleted");
    assert_eq!(r.files[0].path, "gone.txt");
    let chat = r.groups.iter().find(|g| g.dir == "chat").unwrap();
    assert_eq!(chat.live, 0, "chat/ is gone from the machine that moved it");
    assert_eq!(chat.moved_to.as_deref(), Some("old/chat"));
    let f = r.files.iter().find(|f| f.path == "chat/3.txt").unwrap();
    assert_eq!(f.standing, Standing::CopyAt("old/chat/3.txt".to_string()));
    assert_eq!(
        f.size,
        b"msg 3".len() as u64,
        "a tombstone keeps no size; the copy's is used"
    );
}
