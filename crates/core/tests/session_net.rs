//! The session on a network that misbehaves.
//!
//! `crates/core/tests/session.rs` drives the state machine by hand, which proves
//! the logic and nothing about the network. This drives the same machine through
//! `SimNet`, where messages are dropped, duplicated, reordered and cut off
//! mid-conversation — on a virtual clock, so a failing seed replays exactly.
//!
//! # What is actually being tested
//!
//! Not that a session survives loss. It does not, and is not meant to: nothing
//! retransmits. What is tested is the property the design rests on instead —
//! **a session is disposable**. It holds no state worth repairing, because
//! everything it knows is derived from the two indexes. So an interrupted
//! session leaves a folder that is smaller than it should be and never wrong,
//! and the next session finishes the job.
//!
//! A test that asserted "one session always converges" would be asserting
//! something false about a lossy network. These assert convergence across
//! restarts, and that nothing is ever corrupt in between.

use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::{FileSystem, RealFs};
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::net::sim::{Faults, SimHandle, SimNet};
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{self, Session};
use syncapp_core::walk;

const FOLDER: FolderId = 1;
/// Enough deliveries for any healthy session; small enough that a livelock is a
/// failure rather than a hang.
const MAX_STEPS: usize = 4000;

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

fn put(fs: &RealFs, root: &Path, files: &[(String, Vec<u8>)]) {
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(n.clone(), c.clone()))
        .collect();
    Applier::flat(fs, root, 64).write_batch(&specs).unwrap();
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

/// A body a file's own name determines, so "the right bytes landed under the
/// right name" is checkable without carrying the corpus around.
fn body(i: usize) -> Vec<u8> {
    format!("file {i} ").repeat(3 + i % 7).into_bytes()
}

fn corpus(n: usize) -> Vec<(String, Vec<u8>)> {
    (0..n).map(|i| (format!("f{i:03}.txt"), body(i))).collect()
}

/// Two nodes on one simulated network.
struct Link {
    net: SimNet,
    a: SimHandle,
    b: SimHandle,
    a_id: PeerId,
    b_id: PeerId,
}

fn link(seed: u64, faults: Faults) -> Link {
    let net = SimNet::with_faults(seed, faults);
    let (a_id, b_id) = (PeerId::synthetic(1), PeerId::synthetic(2));
    Link {
        a: net.node(a_id),
        b: net.node(b_id),
        a_id,
        b_id,
        net,
    }
}

/// Runs one session to a standstill and reports how many messages were
/// delivered.
///
/// A standstill, not completion: on a lossy network the two sides can simply run
/// out of things to say with work left undone, and that is the case worth
/// getting right rather than papering over.
///
/// **One message per step, not a drained queue.** Draining everything in flight
/// each turn quietly made the whole transfer atomic — the first version of the
/// partition test below cut the cable and found the folder untouched, so it was
/// asserting nothing. Real messages arrive one at a time, and a cut lands
/// between two of them.
fn session_once(link: &Link, a: &Peer, b: &Peer, fs: &RealFs) -> usize {
    drive(link, a, b, fs, |_| true)
}

/// As above, but `keep_going` is consulted before each delivery and may stop the
/// session mid-flight — a dropped connection, at a point of the caller's
/// choosing.
fn drive(
    link: &Link,
    a: &Peer,
    b: &Peer,
    fs: &RealFs,
    keep_going: impl FnMut(usize) -> bool,
) -> usize {
    drive_reporting(link, a, b, fs, keep_going).0
}

/// As [`drive`], and also reports whether each side *finished* — both of them
/// having said they have nothing more.
///
/// Convergence and completion are different questions, and only the first was
/// ever asked here. A session that moves every file and then never mutually
/// finishes passes every assertion in this file while leaving a daemon holding
/// an active session with nothing to do — which it abandons on its stall
/// timeout and opens again, forever. Measured live before this existed: a
/// Windows/macOS pair cycling every 120 s with the folders already in
/// agreement.
fn drive_reporting(
    link: &Link,
    a: &Peer,
    b: &Peer,
    fs: &RealFs,
    mut keep_going: impl FnMut(usize) -> bool,
) -> (usize, bool, bool) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);

    if session::open(&mut sa, &link.a, &link.b_id).is_err() {
        return (0, false, false);
    }

    let mut steps = 0;
    while steps < MAX_STEPS {
        if !keep_going(steps) {
            break;
        }
        // The reordering happens here: the heap pops in delivery-time order and
        // the delays differ, so send order is not arrival order.
        let stepped = link.net.step();
        steps += usize::from(stepped);

        let ha = session::poll(&mut sa, &link.a, &link.b_id).unwrap_or(0);
        let hb = session::poll(&mut sb, &link.b, &link.a_id).unwrap_or(0);

        if !stepped && ha + hb == 0 && link.net.in_flight() == 0 {
            break;
        }
    }
    (steps, sa.is_done(), sb.is_done())
}

/// Restarts sessions until the folders agree, the way a daemon reconnecting
/// would. Returns how many it took, or `None` if it never got there.
fn converge(link: &Link, a: &Peer, b: &Peer, fs: &RealFs, limit: usize) -> Option<usize> {
    for round in 1..=limit {
        session_once(link, a, b, fs);
        reindex(a);
        reindex(b);
        if names(&a.root) == names(&b.root) {
            return Some(round);
        }
    }
    None
}

/// Every file present must be the whole, correct file. This is the assertion
/// that matters most: falling behind is acceptable, being wrong is not.
fn assert_nothing_corrupt(root: &Path, fs: &RealFs, expected: &[(String, Vec<u8>)]) {
    for name in names(root) {
        let want = expected
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("{name} appeared from nowhere"));
        let got = fs.read(&root.join(&name)).expect("read");
        assert_eq!(got, want.1, "{name} landed with the wrong contents");
    }
}

// ---------------------------------------------------------------------------

/// The baseline, and a check that the traffic really is going through the
/// simulator rather than around it.
#[test]
fn a_session_converges_over_the_simulated_network() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(30);
    put(&fs, &b.root, &files);
    reindex(&a);
    reindex(&b);

    let link = link(1, Faults::perfect());
    session_once(&link, &a, &b, &fs);

    assert_eq!(names(&a.root).len(), 30);
    assert_nothing_corrupt(&a.root, &fs, &files);
    let stats = link.net.stats();
    assert!(
        stats.delivered >= 4,
        "only {} messages crossed the network — the session is not using it",
        stats.delivered
    );
}

/// The design property, stated as a test: sessions are disposable, so loss
/// costs a restart and never correctness.
///
/// Run over many seeds rather than one, because a single seed proves only that
/// one interleaving works.
#[test]
fn a_lossy_network_converges_across_restarts() {
    let fs = RealFs::new();
    let files = corpus(24);
    let mut worst = 0usize;
    let mut total_dropped = 0u64;

    for seed in 1..=20u64 {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);

        let link = link(seed, Faults::lossy());
        let rounds = converge(&link, &a, &b, &fs, 40)
            .unwrap_or_else(|| panic!("seed {seed} never converged in 40 sessions"));

        assert_nothing_corrupt(&a.root, &fs, &files);
        worst = worst.max(rounds);
        total_dropped += link.net.stats().dropped;
    }

    // A test on a lossy network that never lost anything has tested a perfect
    // one. This has caught the faults being silently switched off before.
    assert!(
        total_dropped > 0,
        "no message was dropped across 20 lossy seeds — the faults are not firing"
    );
    // Loud rather than asserted: worth seeing move when the protocol changes.
    println!("worst case: {worst} sessions to converge, {total_dropped} messages dropped");
}

/// Every message twice. Duplicates are ordinary the moment anything retries, and
/// a protocol that miscounts or double-writes under them is broken in a way that
/// only shows up in the field.
#[test]
fn duplicated_messages_change_nothing() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(20);
    put(&fs, &b.root, &files);
    reindex(&a);
    reindex(&b);

    let link = link(
        7,
        Faults {
            drop_percent: 0,
            duplicate_percent: 100,
            max_delay: 0,
        },
    );
    let rounds = converge(&link, &a, &b, &fs, 5).expect("duplicates prevented convergence");

    assert_eq!(rounds, 1, "duplicates cost a restart");
    assert_eq!(names(&a.root).len(), 20);
    assert_nothing_corrupt(&a.root, &fs, &files);
    assert!(
        link.net.stats().duplicated > 0,
        "nothing was duplicated — the fault is not firing"
    );
}

/// Reordering alone, with nothing lost: the protocol must not depend on the
/// order two messages happen to arrive in.
#[test]
fn reordering_alone_does_not_stall_a_session() {
    let fs = RealFs::new();
    let files = corpus(20);

    for seed in 1..=8u64 {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);

        let link = link(
            seed,
            Faults {
                drop_percent: 0,
                duplicate_percent: 0,
                max_delay: 25,
            },
        );
        session_once(&link, &a, &b, &fs);

        assert_eq!(
            names(&a.root).len(),
            20,
            "seed {seed}: reordering alone lost files"
        );
        assert_nothing_corrupt(&a.root, &fs, &files);
    }
}

/// Converging is not finishing, and a daemon needs both.
///
/// Every other test here asks whether the files arrived. None asked whether the
/// two sides agreed they were done — so a session that delivered everything and
/// then sat waiting for a frame the peer had already sent passed them all. The
/// daemon does not have that luxury: it holds such a session open, calls it
/// active, abandons it after the stall timeout and opens another, which does
/// the same. Measured live on the Windows/macOS pair as a stall every 120 s
/// with both folders already in agreement.
///
/// Nothing is lost or duplicated here — only reordered, which QUIC does by
/// design: every message rides its own unidirectional stream and the streams
/// are delivered independently. The live trace that prompted this shows it
/// plainly, a `Done` arriving one millisecond before the `Recon` sent before
/// it.
#[test]
fn reordering_still_lets_both_sides_finish() {
    let fs = RealFs::new();
    let files = corpus(20);

    for seed in 1..=16u64 {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);

        let link = link(
            seed,
            Faults {
                drop_percent: 0,
                duplicate_percent: 0,
                max_delay: 25,
            },
        );
        let (_, a_done, b_done) = drive_reporting(&link, &a, &b, &fs, |_| true);

        assert_eq!(
            names(&a.root).len(),
            20,
            "seed {seed}: reordering alone lost files"
        );
        assert!(
            a_done && b_done,
            "seed {seed}: the session went quiet without finishing \
             (a_done {a_done}, b_done {b_done}) — a daemon stalls here"
        );
    }
}

/// A cable pulled mid-conversation, at every point in the conversation.
///
/// Cutting once at a hand-picked moment proves very little — the first version
/// of this test cut before a single file had moved and passed while asserting
/// nothing. So it cuts after every possible number of messages and holds the
/// same two properties at each: whatever landed is whole and correct, and a
/// fresh session afterwards finishes the job.
///
/// The corpus mixes both routes on purpose. Small files ride one bundle;
/// anything over 64 KiB takes a block map, a request and a payload, so there
/// are three distinct moments per file at which a cut can land.
#[test]
fn a_partition_at_any_moment_leaves_whole_files_behind() {
    let fs = RealFs::new();
    let mut files: Vec<(String, Vec<u8>)> = (0..16)
        .map(|i| (format!("s{i:02}.txt"), vec![b'a' + (i % 26) as u8; 2000]))
        .collect();
    files.extend((0..8).map(|i| {
        (
            format!("big{i:02}.bin"),
            (0..200_000u32)
                .map(|x| (x.wrapping_add(i) % 251) as u8)
                .collect(),
        )
    }));
    let total = files.len();

    // How long a clean run is, so every cut point inside it gets tried.
    let clean = {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);
        session_once(&link(0, Faults::perfect()), &a, &b, &fs)
    };
    assert!(clean > 8, "a clean run took only {clean} messages");

    let mut genuinely_partial = 0;
    for cut in 1..clean {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);

        let link = link(3, Faults::perfect());
        drive(&link, &a, &b, &fs, |step| {
            if step == cut {
                link.net.partition(&[&[link.a_id], &[link.b_id]]);
            }
            true
        });
        assert!(
            link.net.stats().partitioned > 0,
            "cut at {cut}: the partition never bit"
        );

        // The assertion that matters: falling behind is fine, being wrong is not.
        reindex(&a);
        assert_nothing_corrupt(&a.root, &fs, &files);
        let landed = names(&a.root).len();
        if landed > 0 && landed < total {
            genuinely_partial += 1;
        }

        // Heal, and a fresh session finishes what the dead one started.
        link.net.heal();
        converge(&link, &a, &b, &fs, 5)
            .unwrap_or_else(|| panic!("cut at {cut}: never converged after healing"));
        assert_eq!(names(&a.root).len(), total, "cut at {cut}");
        assert_nothing_corrupt(&a.root, &fs, &files);
    }

    // Without this the test could pass on a protocol that transfers everything
    // atomically, having never once cut a transfer in half.
    assert!(
        genuinely_partial > 0,
        "no cut point left a partly-filled folder — the middle is never being hit"
    );
    println!(
        "{} cut points tried, {genuinely_partial} of them landed mid-transfer",
        clean - 1
    );
}

/// Both sides holding files the other lacks, over a network losing 10% of them.
#[test]
fn both_directions_converge_over_a_lossy_network() {
    let fs = RealFs::new();
    let mine = corpus(15);
    let theirs: Vec<(String, Vec<u8>)> = (0..15)
        .map(|i| (format!("g{i:03}.txt"), body(i + 100)))
        .collect();
    let everything: Vec<(String, Vec<u8>)> = mine.iter().chain(theirs.iter()).cloned().collect();

    for seed in 1..=10u64 {
        let (a, b) = (peer("a"), peer("b"));
        put(&fs, &a.root, &mine);
        put(&fs, &b.root, &theirs);
        reindex(&a);
        reindex(&b);

        let link = link(seed, Faults::lossy());
        converge(&link, &a, &b, &fs, 40).unwrap_or_else(|| panic!("seed {seed} never converged"));

        assert_eq!(names(&a.root).len(), 30, "seed {seed}: a is short");
        assert_eq!(names(&b.root).len(), 30, "seed {seed}: b is short");
        assert_nothing_corrupt(&a.root, &fs, &everything);
        assert_nothing_corrupt(&b.root, &fs, &everything);
    }
}

/// A large file crosses in several block frames, so a lossy network loses some
/// of them and the receiver is left holding part of a file.
///
/// Two properties, and the second is the one that took work.
///
/// **A partial set must never become a file.** Until the block payloads were
/// split this case could not arise at all — one frame carried everything, so it
/// either arrived or did not.
///
/// **The blocks that did arrive are kept.** The number of *sessions* does not
/// show this and never could: on a lossy link that number is decided by which
/// message gets dropped, not by how much work was thrown away. What shows it is
/// **bytes**, so that is what this asserts. Before partial files existed every
/// restart re-sent the whole 12 MiB from zero.
#[test]
fn an_interrupted_large_file_resumes_rather_than_restarting() {
    const MIB: u64 = 1024 * 1024;
    let fs = RealFs::new();
    // 12 MiB in 1 MiB blocks: three block frames at the 4 MiB target.
    let big: Vec<u8> = (0..12 * MIB as u32).map(|i| (i % 251) as u8).collect();
    let files = vec![("big.bin".to_string(), big.clone())];

    const SEEDS: u64 = 5;

    // The same work twice: once keeping what arrived, once throwing it away
    // between sessions the way the pre-partial-file version did. Comparing the
    // two is what makes this test unable to quietly stop testing anything — an
    // absolute byte bound would still pass if resume regressed and the seeds
    // simply got lucky.
    let run = |wipe_partials: bool| -> (usize, u64) {
        let (mut restarts, mut total_bytes) = (0usize, 0u64);
        for seed in 1..=SEEDS {
            let (a, b) = (peer("a"), peer("b"));
            put(&fs, &b.root, &files);
            reindex(&a);
            reindex(&b);

            // Harsher than `lossy()` on purpose. Dropping the responder's
            // greeting removed a round trip, and at 10% loss the whole 12 MiB
            // then crossed in a single session for every seed, leaving nothing
            // to resume and a test comparing 60 MiB against 60 MiB while
            // claiming to prove something. Interruptions have to actually
            // happen for resume to be observable.
            let link = link(
                seed,
                Faults {
                    drop_percent: 20,
                    duplicate_percent: 5,
                    max_delay: 20,
                },
            );
            for round in 1..=40 {
                session_once(&link, &a, &b, &fs);
                reindex(&a);
                // Whether or not it finished, what is on disk is whole or absent.
                assert_nothing_corrupt(&a.root, &fs, &files);
                if names(&a.root) == names(&b.root) {
                    restarts += round;
                    break;
                }
                if wipe_partials {
                    let _ = std::fs::remove_dir_all(
                        a.root.join(syncapp_core::CONTROL_DIR).join("partial"),
                    );
                }
                assert!(round < 40, "seed {seed} never converged");
            }
            assert_eq!(
                fs.read(&a.root.join("big.bin")).unwrap(),
                big,
                "seed {seed}"
            );
            total_bytes += link.net.stats().bytes;
        }
        (restarts, total_bytes)
    };

    let (restarts, resumed) = run(false);
    let (_, from_scratch) = run(true);
    let floor = 12 * MIB * SEEDS;

    assert!(
        resumed < from_scratch,
        "resuming moved {} MiB and starting over moved {} MiB — the partial \
         files are not being used",
        resumed / MIB,
        from_scratch / MIB
    );
    assert!(
        resumed < floor * 2,
        "moved {} MiB to deliver {} MiB",
        resumed / MIB,
        floor / MIB
    );
    println!(
        "12 MiB over a lossy link, {restarts} sessions across {SEEDS} seeds: \
         {} MiB with resume, {} MiB without, for {} MiB of files",
        resumed / MIB,
        from_scratch / MIB,
        floor / MIB
    );
}

/// Once converged, reconnecting must cost a handful of messages, not a re-sync.
/// This is the "reconnect, nothing changed" target from PHASE3-PLAN.md.
#[test]
fn reconnecting_after_convergence_is_nearly_free() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files = corpus(500);
    put(&fs, &b.root, &files);
    reindex(&a);
    reindex(&b);

    let link = link(11, Faults::perfect());
    session_once(&link, &a, &b, &fs);
    reindex(&a);
    assert_eq!(names(&a.root).len(), 500);

    let before = link.net.stats();
    session_once(&link, &a, &b, &fs);
    let after = link.net.stats();

    let messages = after.sent - before.sent;
    let bytes = after.bytes - before.bytes;
    assert!(messages <= 8, "an idle reconnect cost {messages} messages");
    assert!(
        bytes < 64 * 1024,
        "an idle reconnect moved {bytes} bytes for 500 unchanged files"
    );
}

/// The simulator's whole value is that a failure replays. If two runs of the
/// same seed diverge, every other test here is only telling you about one run.
#[test]
fn a_seed_replays_exactly() {
    let run = || {
        let fs = RealFs::new();
        let (a, b) = (peer("a"), peer("b"));
        let files = corpus(20);
        put(&fs, &b.root, &files);
        reindex(&a);
        reindex(&b);

        let link = link(99, Faults::lossy());
        let rounds = converge(&link, &a, &b, &fs, 40);
        (rounds, link.net.stats(), names(&a.root).len())
    };

    let first = run();
    let second = run();
    assert_eq!(
        first.0, second.0,
        "the same seed took a different number of sessions"
    );
    assert_eq!(
        first.1, second.1,
        "the same seed produced different network stats"
    );
    assert_eq!(first.2, second.2);
}

/// A peer that cannot read what it is sent says so, rather than leaving the
/// other end waiting on a frame that will never come.
#[test]
fn an_unreadable_frame_is_reported_not_ignored() {
    let fs = RealFs::new();
    let a = peer("a");
    reindex(&a);

    let link = link(5, Faults::perfect());
    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);

    // Something from a build that speaks a protocol this one does not.
    use syncapp_core::net::{Message, Transport};
    link.b
        .send(&link.a_id, Message::new(vec![250u8, 0, 0, 0]))
        .unwrap();
    while link.net.step() {}

    let err = session::poll(&mut sa, &link.a, &link.b_id).unwrap_err();
    assert!(
        err.to_string().contains("protocol version"),
        "unexpected error: {err}"
    );

    // And the peer was told, rather than left to time out.
    while link.net.step() {}
    let told = link.b.inbox_len();
    assert_eq!(told, 1, "the peer was not told why the session ended");
}
