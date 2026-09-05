//! `.syncignore`: ignored means invisible, never deleted.
//!
//! The dangerous moments this file pins down:
//!
//! 1. Turning a rule on over a live folder. Every matching path is already
//!    indexed; the wrong implementation tombstones them on the next sweep and
//!    the "ignore" deletes the very files it was meant to protect — on every
//!    peer.
//! 2. A peer that has not adopted the rules yet. It still offers the paths,
//!    still tombstones them, still asks for them; none of that may move a
//!    byte on the side that has the rules.

use std::path::Path;
use std::sync::Arc;

use syncapp_core::fs::RealFs;
use syncapp_core::ignore_rules::IgnoreRules;
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{Session, run_to_completion};
use syncapp_core::walk;

const FOLDER: FolderId = 1;

struct Peer {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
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

fn write(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, body).unwrap();
}

/// Scan the way the daemon does now: rules loaded from the folder itself.
fn reindex(p: &Peer) {
    let rules = IgnoreRules::load(&p.root).map(Arc::new);
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .rules(rules.clone())
        .scan(walk::walk_with(&p.root, 0, rules), |e| {
            walk::hash_file(&p.root, e)
        })
        .expect("scan");
}

fn sync(a: &Peer, b: &Peer) {
    let fs = RealFs;
    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sa, &mut sb, 100_000).expect("session");
}

fn indexed(p: &Peer, rel: &str) -> bool {
    p.index
        .get(FOLDER, rel)
        .unwrap()
        .is_some_and(|m| !m.is_deleted())
}

#[test]
fn rules_match_the_gitignore_way() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), ".syncignore", ".git/\n__pycache__/\n*.session\n");
    let rules = IgnoreRules::load(dir.path()).expect("rules");

    assert!(rules.matches(".git/HEAD"));
    assert!(rules.matches("sergey/.git/refs/heads/main"));
    assert!(rules.matches("deep/nested/__pycache__/mod.pyc"));
    assert!(rules.matches("admin/bot.session"));
    assert!(!rules.matches("sergey/main.py"));
    assert!(!rules.matches("git/notes.txt")); // `.git/`, not `git/`
    // The rules file is immune to itself, whatever the rules say.
    write(dir.path(), ".syncignore", "*\n");
    let all = IgnoreRules::load(dir.path()).expect("rules");
    assert!(all.matches("anything.txt"));
    assert!(!all.matches(".syncignore"));
}

#[test]
fn absent_file_means_no_rules() {
    let dir = tempfile::tempdir().unwrap();
    assert!(IgnoreRules::load(dir.path()).is_none());
}

#[test]
fn ignored_paths_never_enter_the_index() {
    let p = peer("a");
    write(&p.root, ".syncignore", ".git/\n");
    write(&p.root, "src/main.py", "print(1)");
    write(&p.root, ".git/HEAD", "ref: refs/heads/main");
    reindex(&p);

    assert!(indexed(&p, "src/main.py"));
    assert!(indexed(&p, ".syncignore"), "the rules file itself must sync");
    assert!(!indexed(&p, ".git/HEAD"));
}

#[test]
fn enabling_a_rule_forgets_instead_of_deleting() {
    // Two peers already converged on a folder that includes a .git tree.
    let (a, b) = (peer("a"), peer("b"));
    for p in [&a, &b] {
        write(&p.root, "code.py", "x = 1");
        write(&p.root, ".git/refs/heads/main", "09d24a0");
        reindex(p);
    }
    let tombs_before = a.index.count_tombstones(FOLDER).unwrap();

    // The rule lands on A and syncs to B like any other file.
    write(&a.root, ".syncignore", ".git/\n");
    reindex(&a);
    sync(&a, &b);
    reindex(&b);

    for (name, p) in [("a", &a), ("b", &b)] {
        // Forgotten from the index...
        assert!(!indexed(p, ".git/refs/heads/main"), "still indexed on {name}");
        // ...but no deletion was minted for it...
        assert_eq!(
            p.index.count_tombstones(FOLDER).unwrap(),
            tombs_before,
            "a tombstone appeared on {name}: the ignore deleted something"
        );
        // ...and the bytes never left the disk.
        let body = std::fs::read_to_string(p.root.join(".git/refs/heads/main"))
            .unwrap_or_else(|_| panic!(".git file gone from disk on {name}"));
        assert_eq!(body, "09d24a0");
    }
    // The rules file itself converged.
    assert!(b.root.join(".syncignore").is_file());
}

#[test]
fn peer_without_rules_cannot_push_ignored_paths() {
    // B never adopted the rules and holds a .git tree in its index.
    let (a, b) = (peer("a"), peer("b"));
    write(&b.root, ".git/config", "[core]");
    reindex(&b);
    write(&a.root, ".syncignore", ".git/\n");
    reindex(&a);

    sync(&a, &b);

    assert!(
        !a.root.join(".git/config").exists(),
        "the peer's .git crossed despite the rules"
    );
    assert!(!indexed(&a, ".git/config"));
}

#[test]
fn peer_deletion_of_ignored_path_is_not_applied() {
    // Both sides hold .git/x from the days before the rule. B deletes its
    // copy; A has just written the rule but not rescanned — the index entry
    // is still live, which is exactly when a deletion would have landed.
    let (a, b) = (peer("a"), peer("b"));
    for p in [&a, &b] {
        write(&p.root, ".git/x", "precious");
        reindex(p);
    }
    sync(&a, &b);

    std::fs::remove_file(b.root.join(".git/x")).unwrap();
    reindex(&b); // mints the tombstone on B
    write(&a.root, ".syncignore", ".git/\n");

    sync(&a, &b);

    let body = std::fs::read_to_string(a.root.join(".git/x"))
        .expect("a peer's deletion reached into an ignored path");
    assert_eq!(body, "precious");
}
