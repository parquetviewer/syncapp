//! Deletions and conflicts — the two things the engine used to refuse to do.
//!
//! Until now two peers converged to the *union* of what they held. That is
//! right for files that differ by absence and wrong for everything else: a
//! deleted file came straight back from the peer that had not heard, and two
//! people editing the same file ended with one edit silently overwriting the
//! other, or neither, depending on who spoke first.
//!
//! Both needed the same missing piece. Without a history, "this peer deleted
//! the file" and "this peer has not received it yet" are the same observation,
//! and so are "this is the newer version" and "this is a different version".
//!
//! # What is actually being asserted
//!
//! That nothing is lost. Not that the tool picks the version a human would have
//! picked — it cannot know that — but that whichever version loses is still on
//! disk somewhere afterwards, and that both machines end up agreeing on which
//! one won.

use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::{FileSystem, RealFs};
use syncapp_core::index::{FolderId, Index, Intent};
use syncapp_core::net::PeerId;
use syncapp_core::safety::DeletionGuard;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{Session, SessionStats, run_to_completion};
use syncapp_core::{CONTROL_DIR, walk};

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

fn put(fs: &RealFs, root: &Path, files: &[(&str, &[u8])]) {
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(*n, c.to_vec()))
        .collect();
    Applier::flat(fs, root, 64).write_batch(&specs).unwrap();
}

fn remove(root: &Path, name: &str) {
    std::fs::remove_file(walk::full_path(root, name)).expect("remove");
}

fn reindex(p: &Peer) {
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .scan(walk::walk(&p.root, 0), |e| walk::hash_file(&p.root, e))
        .expect("scan");
}

fn names(root: &Path) -> Vec<String> {
    let mut v: Vec<String> = walk::walk(root, 0).map(|e| e.path).collect();
    v.sort();
    v
}

fn sync(a: &Peer, b: &Peer, fs: &RealFs) -> (SessionStats, SessionStats) {
    sync_with(a, b, fs, DeletionGuard::default())
}

fn sync_with(
    a: &Peer,
    b: &Peer,
    fs: &RealFs,
    guard: DeletionGuard,
) -> (SessionStats, SessionStats) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root).deletion_guard(guard);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root).deletion_guard(guard);
    run_to_completion(&mut sa, &mut sb, 100_000).expect("session");
    (sa.stats(), sb.stats())
}

/// Files set aside in the control directory, with what they contain.
fn quarantined(root: &Path) -> Vec<Vec<u8>> {
    let dir = root.join(CONTROL_DIR).join("conflicts");
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            out.push(std::fs::read(e.path()).unwrap());
        }
    }
    out.sort();
    out
}

fn trashed(root: &Path) -> usize {
    std::fs::read_dir(root.join(CONTROL_DIR).join("trash"))
        .map(|d| d.flatten().count())
        .unwrap_or(0)
}

/// A folder big enough that deleting one or two files is not, proportionally, a
/// folder being wiped. The guard holds at 5%, and rightly.
fn corpus(n: usize) -> Vec<(String, Vec<u8>)> {
    (0..n)
        .map(|i| (format!("f{i:03}.txt"), format!("body {i}").into_bytes()))
        .collect()
}

fn refs(files: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect()
}

// ---------------------------------------------------------------------------
// Deletions
// ---------------------------------------------------------------------------

/// The headline: a deletion on one machine reaches the other, and stays gone.
#[test]
fn a_deletion_propagates_and_does_not_come_back() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);
    reindex(&b);
    assert_eq!(names(&b.root).len(), 60, "the first sync did not converge");

    // a deletes two files.
    remove(&a.root, "f000.txt");
    remove(&a.root, "f001.txt");
    reindex(&a);
    assert_eq!(a.index.count_tombstones(FOLDER).unwrap(), 2);

    let (sa, sb) = sync(&a, &b, &fs);
    reindex(&b);

    assert_eq!(sb.deletions_applied, 2, "the deletion did not reach b");
    assert_eq!(sb.deletions_held, 0, "{:?}", sb.deletions_held);
    assert_eq!(names(&b.root).len(), 58);
    assert!(!b.root.join("f000.txt").exists());

    // And a did not fetch back the files it just deleted, which is what would
    // happen if a deletion were merely an absence.
    assert_eq!(sa.files_received, 0, "a re-fetched what it deleted");
    assert_eq!(names(&a.root).len(), 58);

    // A third session has nothing to say.
    reindex(&a);
    let (sa, sb) = sync(&a, &b, &fs);
    assert_eq!(sa.files_received, 0);
    assert_eq!(sb.files_received, 0);
    assert_eq!(names(&a.root).len(), 58);
    assert_eq!(names(&b.root).len(), 58);
}

/// The reason tombstones exist at all, stated as a test.
///
/// A peer that has not yet received a file looks exactly like a peer that
/// deleted it — unless deletions are recorded. If this ever fails, the failure
/// mode is a fresh peer wiping its partner's folder.
#[test]
fn a_file_not_yet_received_is_not_a_deletion() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &refs(&corpus(60)));
    reindex(&a);
    reindex(&b); // b is empty and knows nothing

    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sa.deletions_applied, 0, "an empty peer deleted a's folder");
    assert_eq!(sb.deletions_applied, 0);
    assert_eq!(names(&a.root).len(), 60);
    assert_eq!(names(&b.root).len(), 60);
}

/// A deleted file is recoverable. The trash is on by default, which is the
/// whole point of having one.
#[test]
fn a_propagated_deletion_leaves_the_file_in_the_trash() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    remove(&a.root, "f007.txt");
    reindex(&a);
    sync(&a, &b, &fs);

    assert_eq!(trashed(&b.root), 1, "the deletion left nothing recoverable");
    assert_eq!(
        trashed(&a.root),
        0,
        "a deleted it itself; nothing to recover"
    );
}

/// A folder emptied on one machine is the accident the brake exists for. It
/// must not become an emptied folder everywhere.
#[test]
fn a_folder_wiped_on_one_peer_is_held_rather_than_propagated() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);
    assert_eq!(names(&b.root).len(), 60);

    // Everything on a disappears — a wrong path, an unmounted disk, a mistake.
    for (name, _) in &files {
        remove(&a.root, name);
    }
    reindex(&a);
    assert_eq!(a.index.count_tombstones(FOLDER).unwrap(), 60);

    let (_, sb) = sync(&a, &b, &fs);

    assert!(sb.deletions_held > 0, "the wipe was applied");
    assert_eq!(sb.deletions_applied, 0);
    assert_eq!(names(&b.root).len(), 60, "b lost files to a's accident");
    assert_eq!(trashed(&b.root), 0, "nothing should have been touched");

    // Nothing was recorded either, so the next session sees the same thing and
    // holds it again rather than quietly forgetting it happened.
    reindex(&b);
    let (_, sb) = sync(&a, &b, &fs);
    assert!(
        sb.deletions_held > 0,
        "the second session let the wipe through"
    );
    assert_eq!(names(&b.root).len(), 60);
}

/// The side whose deletions were refused is told so, in the guard's words.
///
/// The hold happens on the machine whose files would go, and the person who
/// pressed the button is at the other one. Measured live: "папки различаются"
/// after every sync on the machine being watched, and the reason in a log on
/// the machine that was not.
#[test]
fn a_held_batch_is_announced_to_the_peer_whose_deletions_they_were() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    let (sa, _) = sync(&a, &b, &fs);
    assert!(
        sa.peer_held.is_none(),
        "nothing was held, nothing to announce"
    );
    reindex(&b);

    for (name, _) in &files {
        remove(&a.root, name);
    }
    reindex(&a);
    let (sa, sb) = sync(&a, &b, &fs);

    assert!(sb.deletions_held > 0);
    let note = sa
        .peer_held
        .expect("a was never told its deletions were held");
    assert_eq!(
        note.deletions, sb.deletions_held,
        "the count announced is the count held"
    );
    assert!(
        note.reason.contains("at or above the limit"),
        "the guard's own reason should cross: {}",
        note.reason
    );
}

/// A wipe is judged whole, before any of it is applied — not slice by slice.
///
/// The guard used to check a running total: everything before the batch that
/// crossed the line was applied, that batch and the rest were held, and the
/// next session started its count from zero and applied the next slice. A
/// folder of any size emptied itself in ten-thousand-file steps, one sync at
/// a time. Measured live as 9 403 deletions applied and 7 000 held in one
/// sync, then the 7 000 applied without a question in the next.
#[test]
fn a_wipe_wider_than_one_wave_is_held_whole() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(1_300);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);
    assert_eq!(
        names(&b.root).len(),
        1_300,
        "the first sync did not converge"
    );

    // More deletions than one fetch wave carries, against a brake set just
    // above a wave: the first wave alone is under the limit, the whole is not.
    for (name, _) in files.iter().take(1_100) {
        remove(&a.root, name);
    }
    reindex(&a);
    let guard = DeletionGuard::new(1_050, 1.1);
    let (_, sb) = sync_with(&a, &b, &fs, guard);

    assert_eq!(
        sb.deletions_applied, 0,
        "the first wave of a held wipe was applied"
    );
    assert_eq!(sb.deletions_held, 1_100, "the whole wipe should be held");
    assert_eq!(names(&b.root).len(), 1_300);

    // And the next session does not start counting from zero.
    reindex(&b);
    let (_, sb) = sync_with(&a, &b, &fs, guard);
    assert_eq!(
        sb.deletions_applied, 0,
        "the second session let a slice through"
    );
    assert_eq!(names(&b.root).len(), 1_300);
}

/// Runs one session pair where b carries an approval of `approved`.
fn sync_approved(
    a: &Peer,
    b: &Peer,
    fs: &RealFs,
    guard: DeletionGuard,
    approved: &[&str],
) -> (SessionStats, SessionStats) {
    use std::sync::Arc;
    use syncapp_core::safety::DeletionSet;

    let set = Arc::new(DeletionSet::new(approved.iter().copied()));
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root).deletion_guard(guard);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root)
        .deletion_guard(guard)
        .approved_deletions(set);
    run_to_completion(&mut sa, &mut sb, 100_000).expect("session");
    (sa.stats(), sb.stats())
}

/// Deletions a person approved by name go through; what else the peer wants
/// deleted is judged against what the folder holds *after* the approved
/// batch has gone.
///
/// Judged against the folder before, approving half of it would make the
/// other half look like a modest share: here twelve of forty is 30%, under
/// the brake, while twelve of the twenty that remain is 60%, over it.
#[test]
fn approved_deletions_go_through_and_the_rest_is_judged_against_what_remains() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(40);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);
    assert_eq!(names(&b.root).len(), 40);

    for (name, _) in &files[..32] {
        remove(&a.root, name);
    }
    reindex(&a);
    let approved: Vec<&str> = files[..20].iter().map(|(n, _)| n.as_str()).collect();
    let guard = DeletionGuard::new(1_000, 0.5);
    let (_, sb) = sync_approved(&a, &b, &fs, guard, &approved);

    assert_eq!(
        sb.deletions_applied, 20,
        "the approved batch was not applied"
    );
    assert_eq!(
        sb.deletions_held, 12,
        "the unapproved twelve should be held"
    );
    assert_eq!(names(&b.root).len(), 20);
    assert!(b.root.join("f025.txt").exists(), "an unapproved file went");
    assert!(!b.root.join("f005.txt").exists());
    assert_eq!(
        trashed(&b.root),
        20,
        "the approved deletions skipped the trash"
    );
}

/// What lies outside an approval and would not have tripped the brake on its
/// own is ordinary traffic, applied with the approved batch.
#[test]
fn ordinary_deletions_beside_an_approved_batch_are_applied() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(40);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    for (name, _) in &files[..22] {
        remove(&a.root, name);
    }
    reindex(&a);
    let approved: Vec<&str> = files[..20].iter().map(|(n, _)| n.as_str()).collect();
    let guard = DeletionGuard::new(1_000, 0.5);
    let (_, sb) = sync_approved(&a, &b, &fs, guard, &approved);

    assert_eq!(sb.deletions_applied, 22);
    assert_eq!(sb.deletions_held, 0);
    assert_eq!(names(&b.root).len(), 18);
}

/// A tombstone for a path this side never held removes nothing, so it is not
/// a deletion the guard has to judge.
///
/// Measured live: a `node_modules` reinstalled on one machine between two
/// syncs left 11 132 tombstones for files the other had never received. The
/// guard counted each as a deletion, held 11 147 where fifteen files would
/// actually have gone, and held them again on every sync, because a held
/// batch records nothing and the same tombstones came back each time.
#[test]
fn tombstones_for_files_never_received_do_not_trip_the_guard() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(40);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    // Twenty files come and go on a before b ever hears of them...
    let churn: Vec<(String, Vec<u8>)> = (0..20)
        .map(|i| {
            (
                format!("nm/pkg{i}/index.js"),
                format!("pkg {i}").into_bytes(),
            )
        })
        .collect();
    put(&fs, &a.root, &refs(&churn));
    reindex(&a);
    for (name, _) in &churn {
        remove(&a.root, name);
    }
    // ...and two files b does have are deleted for real.
    remove(&a.root, "f000.txt");
    remove(&a.root, "f001.txt");
    reindex(&a);
    assert_eq!(a.index.count_tombstones(FOLDER).unwrap(), 22);

    let guard = DeletionGuard::new(5, 1.1);
    let (_, sb) = sync_with(&a, &b, &fs, guard);

    assert_eq!(
        sb.deletions_held, 0,
        "nothing here was going to be removed but two files"
    );
    assert_eq!(
        sb.deletions_applied, 2,
        "only files that went to the trash count"
    );
    assert!(!b.root.join("f000.txt").exists());
    assert_eq!(names(&b.root).len(), 38);
    assert_eq!(trashed(&b.root), 2);

    // Recorded, so the same tombstones are not offered again.
    reindex(&b);
    let (_, sb) = sync_with(&a, &b, &fs, guard);
    assert_eq!(sb.wanted, 0, "the tombstones came back: {sb:?}");
    assert_eq!(sb.deletions_held, 0);
}

/// Re-creating a deleted file is an ordinary edit, not a fight with the
/// tombstone.
#[test]
fn a_file_recreated_after_a_deletion_travels_again() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    remove(&a.root, "f000.txt");
    reindex(&a);
    sync(&a, &b, &fs);
    reindex(&b);
    assert!(!b.root.join("f000.txt").exists());

    // Back it comes, with different content.
    put(&fs, &a.root, &[("f000.txt", b"written again")]);
    reindex(&a);
    sync(&a, &b, &fs);
    reindex(&b);

    assert_eq!(
        fs.read(&b.root.join("f000.txt")).unwrap(),
        b"written again",
        "the re-created file did not reach b"
    );
}

/// Back with the *same* bytes — a restore from a backup, an undo.
///
/// The tombstone remembers the bytes it removed so a peer can honour the
/// deletion against exactly those bytes. A revival that did not outrank the
/// tombstone was honoured right back into the trash: the scanner keyed the
/// version bump on the content, the tombstone's remembered content matched,
/// and the restored file kept the tombstone's history. Measured live as ten
/// thousand files re-created on one machine and that machine agreeing to
/// delete them all again on the other's echo of its own deletion — stopped
/// only by the guard.
#[test]
fn a_file_recreated_with_the_same_bytes_travels_again() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    remove(&a.root, "f000.txt");
    reindex(&a);
    sync(&a, &b, &fs);
    reindex(&b);
    assert!(!b.root.join("f000.txt").exists());

    // Back it comes, byte for byte what it was.
    put(&fs, &a.root, &[("f000.txt", b"body 0")]);
    reindex(&a);
    let (sa, sb) = sync(&a, &b, &fs);
    reindex(&b);

    assert!(
        a.root.join("f000.txt").exists(),
        "a deleted the file it had just restored"
    );
    assert_eq!(
        sa.deletions_applied, 0,
        "a honoured b's echo of its own deletion"
    );
    assert_eq!(sb.files_received, 1, "b did not take the restored file");
    assert_eq!(
        fs.read(&b.root.join("f000.txt")).unwrap(),
        b"body 0",
        "the restored file did not reach b"
    );
}

// ---------------------------------------------------------------------------
// Conflicts
// ---------------------------------------------------------------------------

/// One peer edits, the other has not. That is an ordering, not a conflict, and
/// reporting it as one would make the tool cry wolf on every ordinary change.
#[test]
fn a_plain_edit_is_not_a_conflict() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes.txt", b"first")]);
    put(&fs, &b.root, &[("notes.txt", b"first")]);
    reindex(&a);
    reindex(&b);

    put(&fs, &b.root, &[("notes.txt", b"second")]);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sa.conflicts, 0, "an edit was reported as a conflict");
    assert_eq!(sb.conflicts, 0);
    assert_eq!(fs.read(&a.root.join("notes.txt")).unwrap(), b"second");
    assert_eq!(quarantined(&a.root).len(), 0);
}

/// Two people edit the same file while apart. No clock resolves this, so what
/// matters is that both machines pick the *same* winner and the loser survives.
#[test]
fn concurrent_edits_conflict_and_neither_version_is_lost() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes.txt", b"shared")]);
    put(&fs, &b.root, &[("notes.txt", b"shared")]);
    reindex(&a);
    reindex(&b);

    put(&fs, &a.root, &[("notes.txt", b"a's version")]);
    put(&fs, &b.root, &[("notes.txt", b"b's version")]);
    reindex(&a);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sa.conflicts, 1, "a concurrent edit went unnoticed");
    assert_eq!(sb.conflicts, 1);

    // Both machines agree on the winner. Which one it is is arbitrary — decided
    // by content hash — but it has to be arbitrary in the *same* direction, or
    // the two folders never converge.
    let on_a = fs.read(&a.root.join("notes.txt")).unwrap();
    let on_b = fs.read(&b.root.join("notes.txt")).unwrap();
    assert_eq!(on_a, on_b, "the two machines picked different winners");
    assert!(on_a == b"a's version" || on_a == b"b's version");

    // The loser is on disk, outside the folder, on the machine that held it.
    let loser: &[u8] = if on_a == b"a's version" {
        b"b's version"
    } else {
        b"a's version"
    };
    let (winner_root, loser_root) = if on_a == b"a's version" {
        (&a.root, &b.root)
    } else {
        (&b.root, &a.root)
    };
    assert_eq!(
        quarantined(loser_root),
        vec![loser.to_vec()],
        "the losing version was lost"
    );
    // The winner's machine kept its file and had nothing to set aside — and it
    // did not fetch the losing copy just to throw it away.
    assert_eq!(quarantined(winner_root).len(), 0);

    // Quarantine is outside the synced tree. A conflict copy written inside it
    // would sync, so every device would get one, and those would then conflict.
    assert_eq!(names(loser_root), vec!["notes.txt".to_string()]);
}

/// The same race on a file too big to bundle, which travels as a block map.
///
/// The winner is the larger content hash, and both sides have to compare the
/// same two numbers. A block map used to be judged by a hash *of its block
/// hashes*, a different number from the content hash the other side compares,
/// so each machine was weighing its own content against something the other
/// never looked at. In about half of all races they disagreed: either both kept
/// their own — each merged the other's history, and the pair re-ran the same
/// conflict every session, for ever — or both took the other's. Measured live
/// as one 68 KB `sql.py` reported «различается» for four hours, both panels
/// claiming to have kept their version, until a later edit on one side won by
/// history alone. Several pairs, because any one of them picks a direction by
/// chance.
#[test]
fn concurrent_edits_of_a_large_file_agree_on_the_winner() {
    let fs = RealFs::new();
    // Past BUNDLE_MAX (64 KiB), so it goes by block map; the last pair spans
    // more than one block.
    let body = |tag: &str, seed: usize, len: usize| -> Vec<u8> {
        format!("{tag}{seed}.")
            .into_bytes()
            .into_iter()
            .cycle()
            .take(len)
            .collect()
    };
    for seed in 0..12 {
        let len = if seed == 11 { 1_500_000 } else { 100_000 };
        let (a, b) = (peer("a"), peer("b"));
        let shared = body("shared", seed, len);
        put(&fs, &a.root, &[("big.py", &shared)]);
        put(&fs, &b.root, &[("big.py", &shared)]);
        reindex(&a);
        reindex(&b);

        let (mine, theirs) = (body("a", seed, len), body("b", seed, len));
        put(&fs, &a.root, &[("big.py", &mine)]);
        put(&fs, &b.root, &[("big.py", &theirs)]);
        reindex(&a);
        reindex(&b);

        let (sa, sb) = sync(&a, &b, &fs);
        assert_eq!((sa.conflicts, sb.conflicts), (1, 1), "pair {seed}");
        let on_a = fs.read(&a.root.join("big.py")).unwrap();
        let on_b = fs.read(&b.root.join("big.py")).unwrap();
        assert!(
            on_a == on_b,
            "pair {seed}: the two machines picked different winners"
        );
        let (loser, loser_root, winner_root) = if on_a == mine {
            (&theirs, &b.root, &a.root)
        } else {
            (&mine, &a.root, &b.root)
        };
        assert_eq!(quarantined(loser_root), vec![loser.clone()], "pair {seed}");
        assert!(quarantined(winner_root).is_empty(), "pair {seed}");

        // And it stays settled.
        reindex(&a);
        reindex(&b);
        let (sa, sb) = sync(&a, &b, &fs);
        assert_eq!(
            (sa.conflicts, sb.conflicts),
            (0, 0),
            "pair {seed}: rediscovered"
        );
    }
}

/// A third session must not rediscover the same conflict. The merged history is
/// what stops it, and forgetting to record it produces a folder that conflicts
/// with itself forever.
#[test]
fn a_resolved_conflict_stays_resolved() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes.txt", b"shared")]);
    put(&fs, &b.root, &[("notes.txt", b"shared")]);
    reindex(&a);
    reindex(&b);
    put(&fs, &a.root, &[("notes.txt", b"a's version")]);
    put(&fs, &b.root, &[("notes.txt", b"b's version")]);
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);

    reindex(&a);
    reindex(&b);
    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sa.conflicts, 0, "the conflict was rediscovered");
    assert_eq!(sb.conflicts, 0);
    assert_eq!(sa.files_received, 0);
    assert_eq!(sb.files_received, 0);
    assert_eq!(
        fs.read(&a.root.join("notes.txt")).unwrap(),
        fs.read(&b.root.join("notes.txt")).unwrap()
    );
}

/// One peer deletes a file while another edits it, neither knowing. Keeping the
/// edit is the safe direction: a file that comes back can be deleted again, and
/// a file deleted by a race is gone.
#[test]
fn a_deletion_concurrent_with_an_edit_keeps_the_edit() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let mut files = corpus(60);
    files.push(("notes.txt".to_string(), b"shared".to_vec()));
    put(&fs, &a.root, &refs(&files));
    put(&fs, &b.root, &refs(&files));
    reindex(&a);
    reindex(&b);

    remove(&a.root, "notes.txt");
    reindex(&a);
    put(&fs, &b.root, &[("notes.txt", b"still being worked on")]);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    // A deletion racing an edit resolves silently in the edit's favour — it is
    // not reported as a conflict. One wipe-and-recopy otherwise reads as
    // "22 560 conflicts" on a 22k folder and buries the real ones.
    assert_eq!(sa.conflicts, 0, "a revival was counted as a conflict");
    assert_eq!(sb.conflicts, 0);

    assert_eq!(
        fs.read(&b.root.join("notes.txt")).unwrap(),
        b"still being worked on",
        "the edit was deleted out from under its author"
    );
    assert_eq!(
        fs.read(&a.root.join("notes.txt")).unwrap(),
        b"still being worked on",
        "the deleting peer did not take the surviving edit back"
    );
}

/// A deletion must beat a stale copy of the exact bytes it removed, even when
/// the version vectors have diverged.
///
/// Diverged histories are not hypothetical: interrupted sessions, wipes and
/// re-copies left a real pair where both sides held identical content under
/// concurrent vectors — invisible to reconciliation, since fingerprints compare
/// content. Every deletion then arrived as a "conflict", content won the
/// tiebreak by design, and the deleted file resurrected on the deleting side.
/// Observed live as "deletions do not work": templates, logs, .git — all
/// deleted, all immortal.
///
/// The tombstone now remembers the hash it removed. "I deleted exactly the
/// bytes you hold" is decidable without trusting either history.
#[test]
fn a_deletion_beats_a_stale_copy_even_with_a_divergent_history() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let mut files = corpus(60);
    files.push(("doc.txt".to_string(), b"shared".to_vec()));
    put(&fs, &a.root, &refs(&files));
    put(&fs, &b.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);

    // Both sides "edit" the file to the same bytes independently: identical
    // content, concurrent histories. Reconciliation cannot see it — the
    // fingerprints agree — so the divergence just sits there, exactly like the
    // poisoned pair in the field.
    put(&fs, &a.root, &[("doc.txt", b"same result")]);
    put(&fs, &b.root, &[("doc.txt", b"same result")]);
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);

    // a deletes. Its tombstone's vector is concurrent with b's copy.
    remove(&a.root, "doc.txt");
    reindex(&a);
    let (sa, sb) = sync(&a, &b, &fs);

    assert!(
        !b.root.join("doc.txt").exists(),
        "the deletion lost to a stale copy with a divergent history"
    );
    assert_eq!(sb.deletions_applied, 1);
    assert_eq!(trashed(&b.root), 1, "the deleted copy is not recoverable");
    assert!(
        !a.root.join("doc.txt").exists(),
        "the deleted file resurrected on the deleting side"
    );
    assert_eq!(sa.files_received, 0, "a fetched back what it deleted");
    assert_eq!(
        sa.conflicts + sb.conflicts,
        0,
        "a plain deletion read as a conflict"
    );

    // And it stays settled.
    reindex(&a);
    reindex(&b);
    let (sa2, sb2) = sync(&a, &b, &fs);
    assert_eq!(sa2.files_received + sb2.files_received, 0);
    assert_eq!(sb2.deletions_applied, 0);
}

/// Two peers independently creating different files at the same path is a
/// conflict, even though neither edited anything. Nobody can say which came
/// first, and picking silently would throw one of them away.
#[test]
fn two_peers_inventing_the_same_path_conflict() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("readme.md", b"a wrote this")]);
    put(&fs, &b.root, &[("readme.md", b"b wrote this")]);
    reindex(&a);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sa.conflicts, 1);
    assert_eq!(sb.conflicts, 1);
    let on_a = fs.read(&a.root.join("readme.md")).unwrap();
    assert_eq!(on_a, fs.read(&b.root.join("readme.md")).unwrap());

    // Whichever lost, its bytes are still somewhere.
    let mut kept = quarantined(&a.root);
    kept.extend(quarantined(&b.root));
    assert_eq!(kept.len(), 1, "the losing version was lost");
    assert_ne!(kept[0], on_a);
}

/// The same file renamed differently on two peers.
///
/// There is no first-class rename in the engine: a rename is a creation plus a
/// deletion, because that is all either platform's change feed reliably says.
/// So two differing renames converge to **both new names** — same bytes under
/// each — and the old name stays deleted. Not the resolution a human would
/// pick, but the honest one: nothing is lost, both machines agree, and deleting
/// either copy syncs normally. This test pins that behaviour down so a change
/// to it is a decision rather than an accident.
#[test]
fn differing_renames_converge_to_both_names_without_loss() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let mut files = corpus(60);
    files.push(("draft.txt".to_string(), b"the contents".to_vec()));
    put(&fs, &a.root, &refs(&files));
    put(&fs, &b.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&a);
    reindex(&b);

    // Each peer renames it, differently.
    std::fs::rename(
        walk::full_path(&a.root, "draft.txt"),
        walk::full_path(&a.root, "final.txt"),
    )
    .unwrap();
    std::fs::rename(
        walk::full_path(&b.root, "draft.txt"),
        walk::full_path(&b.root, "release.txt"),
    )
    .unwrap();
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);

    for root in [&a.root, &b.root] {
        assert!(!root.join("draft.txt").exists(), "the old name came back");
        assert_eq!(
            fs.read(&root.join("final.txt")).unwrap(),
            b"the contents",
            "a's rename went missing"
        );
        assert_eq!(
            fs.read(&root.join("release.txt")).unwrap(),
            b"the contents",
            "b's rename went missing"
        );
    }
    assert_eq!(names(&a.root), names(&b.root));
}

/// The same file arriving on both sides is not a disagreement, whatever the
/// histories say. Without this, every peer that received a file independently
/// would conflict with every other one forever.
#[test]
fn identical_content_is_never_a_conflict() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("same.txt", b"identical")]);
    put(&fs, &b.root, &[("same.txt", b"identical")]);
    reindex(&a);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);
    assert_eq!(sa.conflicts, 0);
    assert_eq!(sb.conflicts, 0);
    assert_eq!(sa.files_received, 0, "identical files were transferred");
    assert_eq!(quarantined(&a.root).len(), 0);
    assert_eq!(quarantined(&b.root).len(), 0);
}

// ---------------------------------------------------------------------------
// A folder that is a source: served, never written to.
// ---------------------------------------------------------------------------

/// Runs a session where `a` is send-only and `b` is ordinary.
fn sync_send_only(a: &Peer, b: &Peer, fs: &RealFs) -> (SessionStats, SessionStats) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root).send_only();
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sa, &mut sb, 100_000).expect("session");
    (sa.stats(), sb.stats())
}

/// The peer still gets everything; the source gets nothing back.
///
/// The point of the mode: publish a working directory without making it a
/// destination. Reconciliation runs as usual, so the peer learns what is here
/// and fetches it — only the return direction is closed.
#[test]
fn a_send_only_folder_is_served_but_never_written_to() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("mine.txt", b"from the source")]);
    put(&fs, &b.root, &[("theirs.txt", b"from the peer")]);
    reindex(&a);
    reindex(&b);

    let (sa, _) = sync_send_only(&a, &b, &fs);

    assert_eq!(
        names(&b.root),
        vec!["mine.txt".to_string(), "theirs.txt".to_string()],
        "the peer did not receive the source's file"
    );
    assert_eq!(
        names(&a.root),
        vec!["mine.txt".to_string()],
        "the source folder gained a file, which is the one thing it must not do"
    );
    assert_eq!(sa.files_received, 0, "the source received files");
    assert_eq!(sa.bytes_received, 0, "the source received bytes");
}

/// The case this mode exists for: a deletion on the peer must not reach back.
///
/// A file removed on the other machine is exactly how a working directory would
/// lose data it can never get back — and the deletion guard would not stop it,
/// because one file is nowhere near a mass deletion.
#[test]
fn a_deletion_on_the_peer_cannot_delete_from_a_send_only_folder() {
    let fs = RealFs::new();

    // A deletion only reaches a peer when the deleting side's history dominates
    // — which happens when that side owned the file and handed it over. So the
    // setup is: `owner` publishes a file, the other side takes it, and then
    // `owner` deletes it. That is the deletion this mode has to refuse.
    let staged = |receiver_is_send_only: bool| {
        let (owner, receiver) = (peer("owner"), peer("receiver"));
        // Four files, one deleted: the deletion guard holds anything past half
        // a folder, and deleting the only file in a folder is all of it.
        put(
            &fs,
            &owner.root,
            &[
                ("precious.txt", b"the only copy"),
                ("keep1.txt", b"one"),
                ("keep2.txt", b"two"),
                ("keep3.txt", b"three"),
            ],
        );
        reindex(&owner);
        reindex(&receiver);
        sync(&owner, &receiver, &fs);
        reindex(&receiver);
        assert_eq!(names(&receiver.root).len(), 4);

        remove(&owner.root, "precious.txt");
        reindex(&owner);
        assert_eq!(owner.index.count_tombstones(FOLDER).unwrap(), 1);

        let mut so = Session::new(&fs, &owner.index, FOLDER, &owner.root);
        let mut sr = Session::new(&fs, &receiver.index, FOLDER, &receiver.root);
        if receiver_is_send_only {
            sr = sr.send_only();
        }
        run_to_completion(&mut so, &mut sr, 100_000).expect("session");
        (names(&receiver.root), sr.stats())
    };

    // The control: without the flag this deletion lands, so the assertion below
    // is about `send_only` and not about a deletion that never travels.
    let (left, control) = staged(false);
    assert!(
        !left.contains(&"precious.txt".to_string()),
        "control: an ordinary folder should have lost the file, so this test \
         would prove nothing — it now holds {left:?}"
    );
    assert_eq!(control.deletions_applied, 1, "control: nothing was deleted");

    let (left, stats) = staged(true);
    assert!(
        left.contains(&"precious.txt".to_string()),
        "a deletion from the peer removed a file from a send-only folder"
    );
    assert_eq!(left.len(), 4, "the send-only folder changed: {left:?}");
    assert_eq!(
        stats.deletions_applied, 0,
        "the send-only folder applied a deletion"
    );
}

/// The second layer: content arriving unasked is dropped, not applied.
///
/// The first layer is that a send-only session never asks for anything, so a
/// well-behaved peer sends nothing. That is a fact about the protocol. This is
/// the fact about the disk — a `Bundle` handed straight to the session, as an
/// older peer or a stray frame would, changes nothing and is counted.
#[test]
fn content_arriving_unasked_at_a_send_only_folder_is_refused() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &b.root, &[("intruder.txt", b"should never land")]);
    reindex(&a);
    reindex(&b);

    // Take the bundle b would send for its file, by asking it directly.
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    let mut sa_probe = Session::new(&fs, &a.index, FOLDER, &a.root);
    run_to_completion(&mut sa_probe, &mut sb, 100_000).expect("probe session");
    assert_eq!(
        names(&a.root),
        vec!["intruder.txt".to_string()],
        "the probe should show an ordinary folder does accept it"
    );

    // Now the same exchange against a send-only folder.
    let c = peer("c");
    reindex(&c);
    let mut sc = Session::new(&fs, &c.index, FOLDER, &c.root).send_only();
    let mut sb2 = Session::new(&fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sc, &mut sb2, 100_000).expect("send-only session");

    assert!(
        names(&c.root).is_empty(),
        "a file landed in a send-only folder: {:?}",
        names(&c.root)
    );
    assert_eq!(sc.stats().files_received, 0);
}

/// The count says something happened; only the path says what.
///
/// "Конфликтов 8" on a panel sends a human hunting through their own folder for
/// eight files that might be anywhere, and "nothing is lost" is not a promise
/// anyone can check without being told where the losing copy went.
#[test]
fn a_conflict_records_the_path_and_where_the_loser_went() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes/plan.txt", b"shared")]);
    put(&fs, &b.root, &[("notes/plan.txt", b"shared")]);
    reindex(&a);
    reindex(&b);

    put(&fs, &a.root, &[("notes/plan.txt", b"a's version")]);
    put(&fs, &b.root, &[("notes/plan.txt", b"b's version")]);
    reindex(&a);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    for s in [&sa, &sb] {
        assert_eq!(
            s.conflict_paths.len(),
            1,
            "the conflict was counted but not named"
        );
        assert_eq!(s.conflict_paths[0].path, "notes/plan.txt");
    }
    // Both sides run the same rule, so exactly one of them kept its own copy.
    assert_ne!(
        sa.conflict_paths[0].we_kept, sb.conflict_paths[0].we_kept,
        "both machines think they won, which means they disagree about the file"
    );

    let a_won = sa.conflict_paths[0].we_kept;
    let (winner, loser) = if a_won { (&sa, &sb) } else { (&sb, &sa) };
    let loser_root = if a_won { &b.root } else { &a.root };

    assert_eq!(
        winner.conflict_paths[0].set_aside, None,
        "the winning side has nothing of its own to set aside — the loser is on the peer"
    );

    // The path the panel prints has to be the file that is actually on disk,
    // or "nothing is lost" is a claim the human cannot check.
    let told = loser.conflict_paths[0]
        .set_aside
        .clone()
        .expect("the losing side was not told where its copy went");
    let kept = fs
        .read(&loser_root.join(&told))
        .unwrap_or_else(|e| panic!("panel points at {told}, which is not there: {e}"));
    let lost: &[u8] = if a_won {
        b"b's version"
    } else {
        b"a's version"
    };
    assert_eq!(
        kept, lost,
        "the quarantined file is not the version that lost"
    );
}

/// A running daemon does not rescan to notice an edit — the watcher names one
/// path and the scanner re-reads just that. The history has to move all the
/// same, or a local edit is offered with a stale version and the peer's older
/// copy silently wins.
#[test]
fn concurrent_edits_seen_by_the_change_feed_still_conflict() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes/plan.txt", b"shared")]);
    put(&fs, &b.root, &[("notes/plan.txt", b"shared")]);
    reindex(&a);
    reindex(&b);

    put(&fs, &a.root, &[("notes/plan.txt", b"a's version")]);
    put(&fs, &b.root, &[("notes/plan.txt", b"b's version")]);
    feed(&a, "notes/plan.txt");
    feed(&b, "notes/plan.txt");

    let (sa, sb) = sync(&a, &b, &fs);
    assert_eq!(
        sa.conflicts, 1,
        "an edit seen by the change feed did not conflict"
    );
    assert_eq!(sb.conflicts, 1);
}

/// The incident of 2026-09-14, end to end.
///
/// Pressing the sync button used to `taskkill /F` the resident daemon, so a
/// receive in flight died between the bytes landing and the index recording
/// them. The receiving side then described the peer's file as its own work.
/// Nothing could notice: reconciliation compares `(path, hash)` and the bytes
/// agreed. It waited for the sender's next real edit, which read as concurrent,
/// and the conflict was decided by the larger hash — recency-blind, and on the
/// day it handed two of four files back to the stale copy.
///
/// Without the intent this fails: `sa.conflicts` and `sb.conflicts` are 1 and a
/// copy is set aside for a file only one machine ever edited.
#[test]
fn an_interrupted_receive_does_not_conflict_on_the_next_sync() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes/plan.txt", b"shared")]);
    put(&fs, &b.root, &[("notes/plan.txt", b"shared")]);
    reindex(&a);
    reindex(&b);

    // A edits, and records it the ordinary way.
    put(&fs, &a.root, &[("notes/plan.txt", b"a's newer version")]);
    feed(&a, "notes/plan.txt");

    // B receives those bytes and dies before recording them. What the session
    // declared before writing is taken from A, because that is exactly what it
    // would have sent.
    let hash = a
        .index
        .get(FOLDER, "notes/plan.txt")
        .unwrap()
        .unwrap()
        .content_hash;
    let version = a.index.version_of(FOLDER, "notes/plan.txt").unwrap();
    let mut ing = b.index.ingest().unwrap();
    ing.put_intents_many(
        FOLDER,
        &[(
            "notes/plan.txt",
            Intent {
                claim: syncapp_core::index::Claim::Live(hash),
                version,
                at_ns: 1,
            },
        )],
    )
    .unwrap();
    ing.commit().unwrap();
    put(&fs, &b.root, &[("notes/plan.txt", b"a's newer version")]);

    // The replay after the restart: the watcher names the daemon's own writes.
    feed(&b, "notes/plan.txt");

    let (sa, sb) = sync(&a, &b, &fs);
    assert_eq!(
        (sa.conflicts, sb.conflicts),
        (0, 0),
        "an interrupted receive came back as a conflict"
    );
    assert!(
        quarantined(&b.root).is_empty(),
        "a file only one machine ever edited was set aside"
    );
    assert_eq!(
        std::fs::read(b.root.join("notes").join("plan.txt")).unwrap(),
        b"a's newer version".to_vec()
    );
}

/// What the daemon does: the watcher named a path, the scanner re-reads it.
fn feed(p: &Peer, path: &str) {
    let entry = walk::stat_entry(&p.root, path).expect("stat");
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .apply_changes(vec![entry], &[], |e| walk::hash_file(&p.root, e))
        .expect("apply_changes");
}

/// The whole point of quarantining outside the folder, checked against the way
/// it actually broke.
///
/// A losing copy goes to `.syncapp/conflicts` so that it is not a file the
/// folder holds. But the daemon does not rescan to notice a change — the
/// watcher names a path and the scanner re-reads it — and the watcher names the
/// daemon's own writes too. Indexed that way, the copy that lost becomes an
/// ordinary file, syncs, and lands in the *peer's* quarantine looking like
/// something it set aside itself. Found live: 1 446 control-directory entries,
/// five of one machine's conflict copies sitting in the other's quarantine.
#[test]
fn a_quarantined_copy_never_reaches_the_peer() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("notes.txt", b"shared")]);
    put(&fs, &b.root, &[("notes.txt", b"shared")]);
    reindex(&a);
    reindex(&b);

    put(&fs, &a.root, &[("notes.txt", b"a's version")]);
    put(&fs, &b.root, &[("notes.txt", b"b's version")]);
    reindex(&a);
    reindex(&b);
    let (sa, _) = sync(&a, &b, &fs);

    // Whichever side lost now holds a copy under its control directory.
    let loser = if sa.conflicts == 1 && quarantined(&a.root).len() == 1 {
        &a
    } else {
        &b
    };
    let winner = if std::ptr::eq(loser, &a) { &b } else { &a };
    let copies = walk::walk(&loser.root.join(CONTROL_DIR).join("conflicts"), 0)
        .map(|e| e.path)
        .collect::<Vec<_>>();
    assert_eq!(copies.len(), 1, "no conflict copy to test with");
    let copy = format!("{CONTROL_DIR}/conflicts/{}", copies[0]);

    // The watcher saw that write, because the watcher sees every write. No
    // rescan follows: a daemon does not rescan to notice a change, and a rescan
    // here would sweep the entry back out and hide the bug being tested.
    feed(loser, &copy);

    let before = names(&winner.root);
    sync(&a, &b, &fs);

    assert_eq!(
        names(&winner.root),
        before,
        "a quarantined copy crossed the wire into the peer's folder"
    );
    assert!(
        !winner
            .root
            .join(CONTROL_DIR)
            .join("conflicts")
            .join(&copies[0])
            .exists(),
        "the copy that lost was handed to the machine that won"
    );
}

/// Both sides need to know how big the other folder is, and the greeting only
/// tells one of them.
///
/// `Hello` carries the sender's totals, and the side that was dialled does not
/// greet back — deliberately, because a greeting opens a conversation and
/// making it mean "I heard you" as well cost a stall every two minutes. So the
/// caller learned nothing, and its panel had no denominator: on a live pair the
/// machine whose button started the sync showed the peer's folder as empty
/// while the peer's showed real progress.
///
/// The folders here already agree, so nothing transfers and no side sends the
/// fresh totals it would attach to a goodbye. Whatever the caller ends up
/// knowing about the peer can only have come from the answer to its greeting.
#[test]
fn the_side_that_dialled_learns_how_big_the_other_folder_is() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files: &[(&str, &[u8])] = &[("one.txt", b"1"), ("two.txt", b"22222")];
    put(&fs, &a.root, files);
    put(&fs, &b.root, files);
    reindex(&a);
    reindex(&b);

    // `run_to_completion` starts the conversation from `a`, so `a` is the
    // caller — the side that used to be left in the dark.
    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(
        sa.files_received, 0,
        "the folders were meant to agree already"
    );
    assert_eq!(sb.files_received, 0);
    assert_eq!(
        sa.peer_files, 2,
        "the calling side never learned the peer's size"
    );
    assert_eq!(sa.peer_bytes, 6);
    assert_eq!(
        sb.peer_files, 2,
        "the answering side lost what the greeting told it"
    );
    assert_eq!(sb.peer_bytes, 6);
}

/// The side that served has to be told how big the other folder ended up.
///
/// Its picture of the peer is the greeting it got before the transfer, so after
/// a sync that worked it still believes the peer is behind — by exactly what it
/// just sent. Live, that was one machine reporting "папки разошлись" while the
/// other reported "синхронизирован", about the same two folders at the same
/// moment.
#[test]
fn the_serving_side_learns_the_peer_grew() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("one.txt", b"1"), ("two.txt", b"22")]);
    reindex(&a);
    reindex(&b);

    // `run_to_completion` opens from `a`, and `b` starts empty, so `a` serves.
    let (sa, sb) = sync(&a, &b, &fs);

    assert_eq!(sb.files_received, 2, "the test did not actually transfer");
    assert_eq!(
        sa.peer_files, 2,
        "the serving side still believes the peer holds what it held before the transfer"
    );
    assert_eq!(sa.peer_bytes, 3);
}

/// A machine-generated cache stays machine-local: never indexed, never
/// offered, never fetched.
///
/// Python writes a `.pyc` from the `.py` beside it, on each machine
/// independently, and the header records the source's mtime — so the two are
/// never byte-identical, and syncing them can never converge: a live Python
/// rewrites its cache from the source the moment the synced copy lands.
/// Measured on the real pair as one `bot.cpython-312.pyc` oscillating forever,
/// the only divergence between two folders of 1.9 million files. The earlier
/// treatment — settle the conflict quietly but still transfer — silenced the
/// report and left the oscillation.
#[test]
fn cached_bytecode_stays_machine_local() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let cached = "pkg/__pycache__/bot.cpython-312.pyc";
    let written = "pkg/notes.txt";
    // Different cache bytes on each machine — the permanent state of any pair
    // that has run the code — and one real file only A holds.
    put(
        &fs,
        &a.root,
        &[(cached, b"a's bytecode"), (written, b"the work")],
    );
    put(&fs, &b.root, &[(cached, b"b's bytecode")]);
    reindex(&a);
    reindex(&b);

    let (sa, sb) = sync(&a, &b, &fs);

    // The real file crossed; the caches did not, in either direction.
    assert_eq!(
        fs.read(&b.root.join(written)).unwrap(),
        b"the work".to_vec(),
        "the real file was not synced"
    );
    assert_eq!(
        fs.read(&a.root.join(cached)).unwrap(),
        b"a's bytecode".to_vec()
    );
    assert_eq!(
        fs.read(&b.root.join(cached)).unwrap(),
        b"b's bytecode".to_vec()
    );
    assert_eq!(sa.conflicts, 0, "machine-local caches must not conflict");
    assert_eq!(sb.conflicts, 0);

    // And the indexes agree completely — the exact figure the panel's check
    // compares. With the caches indexed, this is what could never come true.
    let ca = syncapp_core::recon::whole_folder(&a.index, FOLDER).unwrap();
    let cb = syncapp_core::recon::whole_folder(&b.index, FOLDER).unwrap();
    assert_eq!(ca.count, cb.count);
    assert_eq!(
        ca.fingerprint, cb.fingerprint,
        "the caches reached the index and broke the audit forever"
    );
}

/// A peer still running a build that indexes caches offers them; this side
/// must neither fetch nor record what it is offered.
#[test]
fn an_offered_cache_from_a_stale_peer_is_refused() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let cached = "pkg/__pycache__/bot.cpython-312.pyc";
    put(&fs, &a.root, &[(cached, b"stale peer's bytecode")]);
    reindex(&a);
    // Plant the cache in A's index the way an old build would have left it —
    // the scanner refuses these now, so it goes in by hand.
    let entry = walk::stat_entry(&a.root, cached).expect("stat");
    let mut ing = a.index.ingest().unwrap();
    ing.put(
        FOLDER,
        cached,
        &syncapp_core::index::FileMeta {
            size: entry.size,
            mtime_ns: entry.mtime_ns,
            file_id: entry.file_id,
            content_hash: syncapp_core::index::ContentHash::from_stored([7u8; 32]),
            version: 1,
            generation: 1,
            flags: 0,
        },
    )
    .unwrap();
    ing.commit().unwrap();
    reindex(&b);

    sync(&a, &b, &fs);

    assert!(
        !b.root.join(cached).exists(),
        "the cache crossed the wire from a stale peer"
    );
    assert!(
        b.index.get(FOLDER, cached).unwrap().is_none(),
        "the cache was recorded even though it must never be"
    );
}

/// The audit answers the question a file count cannot.
///
/// Two folders with the same number of files are not the same folder, and a
/// panel that says "1 902 905 both sides" is reporting a coincidence as an
/// agreement. The summary is a sum over every entry's path *and* content, so
/// same count with different bytes — or the same bytes under different names —
/// comes back as a disagreement.
#[test]
fn an_audit_tells_a_matching_count_from_a_matching_folder() {
    let fs = RealFs::new();

    // Identical folders: agreement, and both sides say so.
    let (a, b) = (peer("a"), peer("b"));
    let same: &[(&str, &[u8])] = &[("one.txt", b"1"), ("two.txt", b"22")];
    put(&fs, &a.root, same);
    put(&fs, &b.root, same);
    reindex(&a);
    reindex(&b);
    let (sa, sb) = audit(&a, &b, &fs);
    assert!(
        sa.audit.expect("no verdict").agree,
        "identical folders disagreed"
    );
    assert!(sb.audit.expect("no verdict").agree);
    assert_eq!(sa.files_received, 0, "an audit must not move files");
    assert_eq!(sb.files_received, 0);

    // Same count, different bytes in one file.
    let (c, d) = (peer("c"), peer("d"));
    put(&fs, &c.root, &[("one.txt", b"1"), ("two.txt", b"22")]);
    put(&fs, &d.root, &[("one.txt", b"1"), ("two.txt", b"XX")]);
    reindex(&c);
    reindex(&d);
    let (sc, sd) = audit(&c, &d, &fs);
    let vc = sc.audit.expect("no verdict");
    assert!(!vc.agree, "a difference in content passed as agreement");
    assert_eq!(vc.ours_files, 2);
    assert_eq!(
        vc.theirs_files, 2,
        "the counts really do match, which is the point"
    );
    assert!(!sd.audit.expect("no verdict").agree);

    // Same count and the same bytes, under different names.
    let (e, f) = (peer("e"), peer("f"));
    put(&fs, &e.root, &[("one.txt", b"1"), ("two.txt", b"22")]);
    put(&fs, &f.root, &[("one.txt", b"1"), ("three.txt", b"22")]);
    reindex(&e);
    reindex(&f);
    let (se, _) = audit(&e, &f, &fs);
    assert!(
        !se.audit.expect("no verdict").agree,
        "a rename passed as agreement"
    );
}

/// The check's count is the greeting's count: files on disk, not rows in the
/// index. The fingerprint has to cover tombstones — two folders that disagree
/// about a deletion are not the same — but the number shown beside it is
/// read against "files here", and that one counts what is on disk. Measured
/// live as "не хватает 61 412" on a card whose check line said the folders
/// were identical, the gap being exactly the tombstones both sides held.
#[test]
fn an_audit_counts_files_the_way_the_greeting_does() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(60);
    put(&fs, &a.root, &refs(&files));
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    // A deletion, carried over: both sides now hold 59 files and a tombstone.
    remove(&a.root, "f000.txt");
    reindex(&a);
    sync(&a, &b, &fs);
    reindex(&b);
    assert_eq!(names(&b.root).len(), 59, "the deletion did not carry");
    assert_eq!(b.index.count_tombstones(FOLDER).unwrap(), 1);

    let (sa, sb) = audit(&a, &b, &fs);
    let va = sa.audit.expect("no verdict");
    assert!(va.agree, "two folders that just synced do not agree");
    assert_eq!(
        va.ours_files, 59,
        "the check counted the tombstone as a file"
    );
    assert_eq!(va.theirs_files, 59);
    assert_eq!(sb.audit.expect("no verdict").ours_files, 59);
    // And what the card shows as the peer's size after a check is that count.
    assert_eq!(
        sa.peer_files, 59,
        "the card's files-there figure is the row count"
    );
    assert_eq!(sb.peer_files, 59);
}

/// The check that says where: one exchange per level, and the level's answer
/// is which children differ — subfolders and the files lying directly in the
/// level, by name, with both sides' live counts and sizes, and "nothing at
/// all" for a side that has no entry for the child.
///
/// Measured live three evenings running: "папки различаются" with the same
/// count on both sides, the cause a live database in one subfolder, and the
/// subfolder found by hand — one scoped check after another, in a folder
/// whose root has 510 of them.
#[test]
fn a_locate_names_the_children_that_differ() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(20);
    put(&fs, &a.root, &refs(&files));
    put(
        &fs,
        &a.root,
        &[
            ("deep/one/x.txt", b"x"),
            ("deep/two/y.txt", b"y"),
            ("flat/z.txt", b"z"),
        ],
    );
    reindex(&a);
    reindex(&b);
    sync(&a, &b, &fs);
    reindex(&b);

    // Everything agrees: no child differs at any level.
    let (sa, _) = locate(&a, &b, &fs, "");
    let l = sa.locate.expect("no answer");
    assert!(l.differing.is_empty(), "{:?}", l.differing);
    assert_eq!(l.same, 22, "the root's children: its 20 files, deep, flat");

    // a gains a file two levels down and one in the root; b hears nothing.
    put(
        &fs,
        &a.root,
        &[("deep/one/new.txt", b"new"), ("top.txt", b"top")],
    );
    reindex(&a);

    let (sa, sb) = locate(&a, &b, &fs, "");
    let l = sa.locate.expect("no answer");
    let names: Vec<&str> = l.differing.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["deep", "top.txt"], "{:?}", l.differing);
    assert!(!l.differing[0].file);
    assert_eq!(l.differing[0].ours_files, Some(3));
    assert_eq!(l.differing[0].theirs_files, Some(2));
    // The file in the root is named itself, not "the root's files".
    assert!(l.differing[1].file);
    assert_eq!(l.differing[1].ours_files, Some(1));
    assert_eq!(l.differing[1].theirs_files, None);
    assert_eq!(l.differing[1].ours_bytes, Some(3));
    assert_eq!(l.same, 21, "the corpus and flat still agree");
    // The answering side kept the same comparison, seen from its side.
    let lb = sb.locate.expect("the answering side kept no comparison");
    assert_eq!(lb.differing[0].ours_files, Some(2));
    assert_eq!(lb.differing[0].theirs_files, Some(3));

    // The next level, asked about only the child that differed.
    let (sa, _) = locate(&a, &b, &fs, "deep");
    let l = sa.locate.expect("no answer");
    let names: Vec<&str> = l.differing.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, vec!["one"]);
    assert_eq!(l.same, 1, "deep/two agrees");

    // A child the other side has never heard of at all reads as nothing there.
    put(&fs, &a.root, &[("fresh/f.txt", b"f")]);
    reindex(&a);
    let (sa, _) = locate(&a, &b, &fs, "");
    let l = sa.locate.expect("no answer");
    let fresh = l
        .differing
        .iter()
        .find(|d| d.name == "fresh")
        .expect("fresh not listed");
    assert_eq!(fresh.ours_files, Some(1));
    assert_eq!(fresh.theirs_files, None);

    // The same file, different on each side: both sizes, at the level it is in.
    put(&fs, &a.root, &[("flat/z.txt", b"z, longer now")]);
    reindex(&a);
    let (sa, _) = locate(&a, &b, &fs, "flat");
    let l = sa.locate.expect("no answer");
    assert_eq!(l.differing.len(), 1, "{:?}", l.differing);
    let z = &l.differing[0];
    assert_eq!((z.name.as_str(), z.file), ("z.txt", true));
    assert_eq!((z.ours_bytes, z.theirs_bytes), (Some(13), Some(1)));
}

/// Drives one locate between two peers, the way the hub does.
fn locate(a: &Peer, b: &Peer, fs: &RealFs, prefix: &str) -> (SessionStats, SessionStats) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);
    let mut to_b = sa.start_locate_in(prefix).expect("start_locate_in");
    let mut to_a: Vec<syncapp_core::wire::Frame> = Vec::new();
    for _ in 0..8 {
        let mut next_a = Vec::new();
        for frame in to_b.drain(..) {
            next_a.extend(sb.handle(frame).expect("b"));
        }
        let mut next_b = Vec::new();
        for frame in to_a.drain(..) {
            next_b.extend(sa.handle(frame).expect("a"));
        }
        to_a = next_a;
        to_b = next_b;
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
    }
    assert!(sa.is_done() && sb.is_done(), "the locate did not finish");
    (sa.stats(), sb.stats())
}

/// Drives one audit between two peers, the way the hub does.
fn audit(a: &Peer, b: &Peer, fs: &RealFs) -> (SessionStats, SessionStats) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);
    let mut to_b = sa.start_audit().expect("start_audit");
    let mut to_a: Vec<syncapp_core::wire::Frame> = Vec::new();
    for _ in 0..8 {
        let mut next_a = Vec::new();
        for frame in to_b.drain(..) {
            next_a.extend(sb.handle(frame).expect("b"));
        }
        let mut next_b = Vec::new();
        for frame in to_a.drain(..) {
            next_b.extend(sa.handle(frame).expect("a"));
        }
        to_a = next_a;
        to_b = next_b;
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
    }
    (sa.stats(), sb.stats())
}

/// A check and a sync aimed at one subfolder must see that subfolder and
/// nothing else.
///
/// The point is a folder that is never quiet: something writes to one corner
/// of it all day, so the whole-folder answer is "different" forever and the
/// question a person actually has — is *this* directory settled — has no way to
/// be asked. Scoping is handing reconciliation a smaller range, so the risk is
/// not that it fails to work but that it quietly covers the wrong ground.
#[test]
fn a_scoped_check_and_sync_stay_inside_the_subfolder() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    // `wanted` is the subfolder under test. `noise` differs too and must be
    // left strictly alone; `wanted2` is a sibling whose name starts the same
    // way, which is where an off-by-one in the range would show.
    put(
        &fs,
        &a.root,
        &[
            ("wanted/keep.txt", b"a"),
            ("wanted/only-here.txt", b"aa"),
            ("wanted2/sibling.txt", b"aaa"),
            ("noise/log.txt", b"aaaa"),
        ],
    );
    put(&fs, &b.root, &[("wanted/keep.txt", b"a")]);
    reindex(&a);
    reindex(&b);

    // The check, scoped: it must disagree about `wanted` while ignoring the
    // rest, and the numbers must be the subfolder's rather than the folder's.
    let (sa, _) = audit_in(&a, &b, &fs, "wanted");
    let v = sa.audit.clone().expect("no verdict");
    assert!(!v.agree, "the subfolder differs and the check missed it");
    assert_eq!(v.scope, "wanted");
    assert_eq!(v.ours_files, 2, "counted outside the subfolder");
    assert_eq!(v.theirs_files, 1);

    // The sync, scoped: `wanted` converges, everything else stays untouched.
    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    let mut to_b = sa.start_in("wanted").expect("start_in");
    let mut to_a: Vec<syncapp_core::wire::Frame> = Vec::new();
    for _ in 0..200 {
        let mut next_a = Vec::new();
        for f in to_b.drain(..) {
            next_a.extend(sb.handle(f).expect("b"));
        }
        let mut next_b = Vec::new();
        for f in to_a.drain(..) {
            next_b.extend(sa.handle(f).expect("a"));
        }
        to_a = next_a;
        to_b = next_b;
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
    }

    assert_eq!(
        names(&b.root),
        vec![
            "wanted/keep.txt".to_string(),
            "wanted/only-here.txt".to_string()
        ],
        "a scoped sync carried files from outside the subfolder"
    );

    // And now the scoped check agrees, while the folder as a whole still does
    // not — which is the whole reason for scoping.
    let (sa2, _) = audit_in(&a, &b, &fs, "wanted");
    assert!(
        sa2.audit.expect("no verdict").agree,
        "the subfolder did not converge"
    );
    let (sa3, _) = audit_in(&a, &b, &fs, "");
    assert!(
        !sa3.audit.expect("no verdict").agree,
        "the folder was reported as settled while `noise` still differs"
    );
}

/// One scoped audit exchange between two peers.
fn audit_in(a: &Peer, b: &Peer, fs: &RealFs, prefix: &str) -> (SessionStats, SessionStats) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);
    let mut to_b = sa.start_audit_in(prefix).expect("start_audit_in");
    let mut to_a: Vec<syncapp_core::wire::Frame> = Vec::new();
    for _ in 0..8 {
        let mut next_a = Vec::new();
        for f in to_b.drain(..) {
            next_a.extend(sb.handle(f).expect("b"));
        }
        let mut next_b = Vec::new();
        for f in to_a.drain(..) {
            next_b.extend(sa.handle(f).expect("a"));
        }
        to_a = next_a;
        to_b = next_b;
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
    }
    (sa.stats(), sb.stats())
}

/// A live row whose content hash is the all-zero sentinel is damage, and it is
/// damage that never heals on its own.
///
/// A session records the hash *reconciliation* reported for a path it fetched
/// by block map. When the peer held a tombstone as the summaries were exchanged
/// and the file was revived before it served, that reported hash is the
/// sentinel, and it lands against real bytes as a live row hashing to zeros.
/// From then on the row reconciles as zeros while the peer reconciles the real
/// hash, so the two never agree; and because the sentinel reads as a deletion
/// to `decide`, the damaged side's newer history keeps winning and the same
/// files are fetched again every session. Measured live as 297 files moving on
/// every sync between two folders whose bytes were byte-for-byte identical.
///
/// The stat tuple cannot be allowed to certify such a row: the bytes on disk
/// never move again, so nothing would ever reread them.
#[test]
fn a_live_row_with_a_zeroed_hash_is_reread_and_then_converges() {
    let fs = RealFs;
    let (a, b) = (peer("a"), peer("b"));
    // Big enough to travel by block map — the route that records the hash
    // reconciliation reported rather than one computed from the bytes.
    let clip = vec![7u8; 512 * 1024];
    put(&fs, &a.root, &[("media/clip.mp4", &clip[..])]);
    put(&fs, &b.root, &[("media/clip.mp4", &clip[..])]);
    reindex(&a);
    reindex(&b);

    let real = b
        .index
        .get(FOLDER, "media/clip.mp4")
        .unwrap()
        .unwrap()
        .content_hash;

    // Exactly the shape a mid-session revival leaves behind: live row, sentinel
    // hash, stat tuple still matching the untouched file on disk.
    let mut damaged = a.index.get(FOLDER, "media/clip.mp4").unwrap().unwrap();
    damaged.content_hash = syncapp_core::index::ContentHash::from_stored([0u8; 32]);
    let mut ing = a.index.ingest().unwrap();
    ing.put(FOLDER, "media/clip.mp4", &damaged).unwrap();
    ing.commit().unwrap();
    assert!(
        !damaged.is_deleted(),
        "the row is live; only its hash is wrong"
    );

    reindex(&a);

    let healed = a.index.get(FOLDER, "media/clip.mp4").unwrap().unwrap();
    assert_ne!(
        healed.content_hash,
        syncapp_core::index::ContentHash::from_stored([0u8; 32]),
        "the scan must reread a row carrying the sentinel instead of trusting its stat tuple"
    );
    assert_eq!(
        healed.content_hash, real,
        "rereading must restore the hash the bytes actually have"
    );

    // And the pair agrees again: identical folders move nothing.
    let (sa, sb) = sync(&a, &b, &fs);
    assert_eq!(
        (sa.files_received, sb.files_received),
        (0, 0),
        "byte-for-byte identical folders must not re-fetch anything"
    );
}
