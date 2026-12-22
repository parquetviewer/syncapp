//! A mesh of peers on one transport, without losing anyone's frames.
//!
//! The hub exists for one reason: a shared transport's inbox interleaves every
//! peer's traffic, and the single-peer driver drains that inbox and discards
//! frames addressed to other conversations. With two peers that is silent data
//! loss. These tests run three, because three is where routing starts to be a
//! real claim — every hub holds two interleaved sessions at once.

use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::RealFs;
use syncapp_core::hub::Hub;
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::sim::{Faults, SimHandle, SimNet};
use syncapp_core::net::{PeerId, Transport};
use syncapp_core::scanner::Scanner;
use syncapp_core::walk;

const FOLDER: FolderId = 1;
const MAX_STEPS: usize = 20_000;

struct Peer {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
    index: Index,
    device: PeerId,
    net: SimHandle,
}

fn peer(name: &str, net: &SimNet) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(name);
    std::fs::create_dir_all(&root).unwrap();
    let index = Index::open_default(&dir.path().join("index.redb")).expect("index");
    let device = PeerId::synthetic(name.as_bytes()[0]);
    Peer {
        _dir: dir,
        root,
        index,
        device,
        net: net.node(device),
    }
}

fn put(root: &Path, files: &[(&str, &[u8])]) {
    let fs = RealFs::new();
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(*n, c.to_vec()))
        .collect();
    Applier::flat(&fs, root, 64).write_batch(&specs).unwrap();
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

/// Delivers one message at a time and pumps every hub, until the mesh goes
/// quiet. One at a time for the same reason the session tests do it: draining
/// the queue per turn quietly serialises what should interleave.
fn run(net: &SimNet, hubs: &mut [(&Peer, &mut Hub<'_, RealFs>)]) -> usize {
    let mut steps = 0;
    while steps < MAX_STEPS {
        let stepped = net.step();
        steps += usize::from(stepped);

        let mut handled = 0;
        for (p, hub) in hubs.iter_mut() {
            handled += hub.pump(&p.net).unwrap_or(0);
        }
        if !stepped && handled == 0 && net.in_flight() == 0 {
            break;
        }
    }
    steps
}

// ---------------------------------------------------------------------------

/// One peer has the files; the other two dial it. Both directions of routing
/// run interleaved on the source's hub, and everything converges.
#[test]
fn three_peers_converge_in_a_mesh() {
    let fs = RealFs::new();
    let net = SimNet::new(1);
    let (a, b, c) = (peer("a", &net), peer("b", &net), peer("c", &net));
    let files: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| (format!("f{i:02}.txt"), format!("body {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&a.root, &refs);
    reindex(&a);
    reindex(&b);
    reindex(&c);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
    let mut hc = Hub::new(&fs, &c.index, FOLDER, &c.root);

    // b and c both dial a. a never dials anyone — its responder sessions are
    // created by the frames themselves.
    hb.sync_with(&b.net, a.device).unwrap();
    hc.sync_with(&c.net, a.device).unwrap();

    run(&net, &mut [(&a, &mut ha), (&b, &mut hb), (&c, &mut hc)]);

    assert_eq!(names(&b.root).len(), 40, "b did not converge");
    assert_eq!(names(&c.root).len(), 40, "c did not converge");
    assert!(ha.idle() && hb.idle() && hc.idle());
    // a ran two responder sessions it never asked for.
    assert_eq!(ha.stats().sessions_started, 2);
}

/// The routing claim itself: two peers hold *different* files, and a session
/// with one must not absorb frames belonging to the session with the other.
/// Before the hub existed this test could not pass — the single-peer driver
/// discards the other peer's frames.
#[test]
fn interleaved_sessions_do_not_cross_or_drop_frames() {
    let fs = RealFs::new();
    let net = SimNet::new(7);
    let (a, b, c) = (peer("a", &net), peer("b", &net), peer("c", &net));
    put(&b.root, &[("from_b.txt", b"b's file")]);
    put(&c.root, &[("from_c.txt", b"c's file")]);
    reindex(&a);
    reindex(&b);
    reindex(&c);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
    let mut hc = Hub::new(&fs, &c.index, FOLDER, &c.root);

    // a dials both at once, so its transport inbox interleaves b's and c's
    // replies from the first frame onward.
    ha.sync_with(&a.net, b.device).unwrap();
    ha.sync_with(&a.net, c.device).unwrap();

    run(&net, &mut [(&a, &mut ha), (&b, &mut hb), (&c, &mut hc)]);

    let fs2 = RealFs::new();
    let _ = fs2;
    assert_eq!(
        names(&a.root),
        vec!["from_b.txt".to_string(), "from_c.txt".to_string()],
        "a frame was dropped or misrouted"
    );
    assert_eq!(
        std::fs::read(a.root.join("from_b.txt")).unwrap(),
        b"b's file"
    );
    assert_eq!(
        std::fs::read(a.root.join("from_c.txt")).unwrap(),
        b"c's file"
    );
    // And the files travelled on to the third peer? No — b and c never spoke.
    // The mesh converges pairwise; relaying is the daemon's job, done by
    // syncing with each peer, not the hub's.
    assert_eq!(names(&b.root).len(), 1);
}

/// After convergence, a change on one peer reaches the others through fresh
/// sessions — the spent ones are replaced, not resumed.
#[test]
fn a_change_after_convergence_travels_through_a_new_session() {
    let fs = RealFs::new();
    let net = SimNet::new(3);
    let (a, b) = (peer("a", &net), peer("b", &net));
    put(&a.root, &[("one.txt", b"1")]);
    reindex(&a);
    reindex(&b);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
    hb.sync_with(&b.net, a.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert_eq!(names(&b.root).len(), 1);

    // A new file lands on a; a daemon would notice via the watcher and re-sync.
    put(&a.root, &[("two.txt", b"2")]);
    reindex(&a);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    assert_eq!(
        names(&b.root),
        vec!["one.txt".to_string(), "two.txt".to_string()]
    );
    let stats = hb.stats();
    assert!(
        stats.sessions_started >= 2,
        "the second sync did not run a fresh session"
    );
}

/// A peer that speaks a different folder is refused without taking the mesh
/// down: the session with the good peer still converges.
#[test]
fn one_bad_conversation_does_not_poison_the_mesh() {
    let fs = RealFs::new();
    let net = SimNet::new(5);
    let (a, b, c) = (peer("a", &net), peer("b", &net), peer("c", &net));
    put(&b.root, &[("good.txt", b"fine")]);
    reindex(&a);
    reindex(&b);
    reindex(&c);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
    // c serves folder 99. Its sessions with anyone here must die cleanly.
    let mut hc = Hub::new(&fs, &c.index, 99, &c.root);

    ha.sync_with(&a.net, b.device).unwrap();
    ha.sync_with(&a.net, c.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb), (&c, &mut hc)]);

    assert_eq!(
        names(&a.root),
        vec!["good.txt".to_string()],
        "the good session suffered"
    );
    assert!(
        hc.stats().sessions_failed >= 1,
        "the wrong-folder conversation did not fail"
    );
}

/// The whole mesh on a lossy network: sessions stall, the daemon-shaped retry
/// (sync_with again) finishes the job, and nothing is ever wrong in between.
#[test]
fn a_lossy_mesh_converges_across_retries() {
    let fs = RealFs::new();
    let files: Vec<(String, Vec<u8>)> = (0..25)
        .map(|i| (format!("f{i:02}.txt"), format!("payload {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();

    for seed in 1..=8u64 {
        let net = SimNet::with_faults(seed, Faults::lossy());
        let (a, b, c) = (peer("a", &net), peer("b", &net), peer("c", &net));
        put(&a.root, &refs);
        reindex(&a);
        reindex(&b);
        reindex(&c);

        let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
        let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
        let mut hc = Hub::new(&fs, &c.index, FOLDER, &c.root);

        let mut rounds = 0;
        loop {
            rounds += 1;
            assert!(rounds <= 40, "seed {seed} never converged");
            hb.sync_with(&b.net, a.device).unwrap();
            hc.sync_with(&c.net, a.device).unwrap();
            run(&net, &mut [(&a, &mut ha), (&b, &mut hb), (&c, &mut hc)]);

            reindex(&b);
            reindex(&c);
            if names(&b.root).len() == 25 && names(&c.root).len() == 25 {
                break;
            }
        }

        // Everything that landed anywhere is the right bytes.
        for root in [&b.root, &c.root] {
            for name in names(root) {
                let want = files.iter().find(|(n, _)| *n == name).unwrap();
                assert_eq!(
                    std::fs::read(walk::full_path(root, &name)).unwrap(),
                    want.1,
                    "seed {seed}: {name} corrupted"
                );
            }
        }
    }
}

/// Both peers dial each other in the same instant — the live pattern that
/// stalled a real pair for minutes at a time.
///
/// Two users saving files on two machines within one watcher poll is not a
/// race, it is Tuesday. Each daemon owes the other a sync, both call
/// `sync_with` simultaneously, and the two sessions' frames interleave on both
/// hubs. Observed in the field: the *transfers* completed and the *sessions*
/// never did — both sides stuck in "waiting", every later change deferred
/// behind a session that would never finish.
#[test]
fn mutual_simultaneous_dials_converge_and_finish() {
    let fs = RealFs::new();
    for seed in 1..=10u64 {
        let net = SimNet::new(seed);
        let (a, b) = (peer("a", &net), peer("b", &net));
        put(&a.root, &[("from_a.txt", b"a's news")]);
        put(&b.root, &[("from_b.txt", b"b's news")]);
        reindex(&a);
        reindex(&b);

        let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
        let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);

        // The same instant, both directions.
        ha.sync_with(&a.net, b.device).unwrap();
        hb.sync_with(&b.net, a.device).unwrap();
        run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

        assert_eq!(
            names(&a.root),
            vec!["from_a.txt".to_string(), "from_b.txt".to_string()],
            "seed {seed}: a did not converge"
        );
        assert_eq!(
            names(&a.root),
            names(&b.root),
            "seed {seed}: b did not converge"
        );
        // The part the field run failed: the sessions must *finish*, or every
        // later change sits behind a corpse that never says Done.
        assert!(
            ha.idle() && hb.idle(),
            "seed {seed}: converged but the sessions never finished (a idle: {}, b idle: {})",
            ha.idle(),
            hb.idle()
        );
    }
}

/// A `Hello` that arrives after the `Recon` it was sent with, on a hub whose
/// previous session has finished.
///
/// This is the field failure, reduced. From the live trace of a Windows/macOS
/// pair, with the folders already in agreement:
///
/// ```text
/// <- done     the previous conversation completes
/// <- recon    1.3 s later, the peer opens a new one
/// -> recon    answered out of the *finished* session's reconciler
/// <- hello    the greeting sent with that recon, arriving after it
/// <- done
/// ```
///
/// The `Hello` retires the finished session, as it is meant to — and the fresh
/// session that replaces it has never seen the opening `Recon`, because the
/// session it retired ate it. So it sits in `Reconciling` with nothing to
/// reconcile, never fetches, never says `Done`, and the daemon abandons it 120
/// seconds later and opens another that does the same. Measured live as a stall
/// every two minutes with nothing to sync.
///
/// QUIC delivers each message on its own unidirectional stream, so `Hello` and
/// the opening `Recon` — sent together by `start` — arrive in either order by
/// design. The order is not the peer's choice and cannot be assumed.
#[test]
fn a_greeting_behind_its_own_reconciliation_still_finishes() {
    let fs = RealFs::new();
    let net = SimNet::new(1);
    let (a, b) = (peer("a", &net), peer("b", &net));
    put(&a.root, &[("from_a.txt", b"a's news")]);
    reindex(&a);
    reindex(&b);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);

    // A first conversation, run to completion the ordinary way.
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert!(ha.idle() && hb.idle(), "the first session did not finish");

    // Now b opens a second conversation — driven by hand, so its two opening
    // frames can be delivered in the order the wire actually delivered them.
    let mut sb = syncapp_core::session::Session::new(&fs, &b.index, FOLDER, &b.root);
    let opening = sb.start().unwrap();
    assert!(
        matches!(
            opening.first(),
            Some(syncapp_core::wire::Frame::Hello { .. })
        ),
        "start no longer leads with Hello; this test's premise needs rewriting"
    );
    for frame in opening.into_iter().rev() {
        b.net.send(&a.device, frame.into()).unwrap();
    }

    // Let it settle: a's hub answers, b's hand-driven session replies.
    let mut steps = 0;
    while steps < MAX_STEPS {
        let stepped = net.step();
        steps += usize::from(stepped);
        let handled = ha.pump(&a.net).unwrap_or(0)
            + syncapp_core::session::poll(&mut sb, &b.net, &a.device).unwrap_or(0);
        if !stepped && handled == 0 && net.in_flight() == 0 {
            break;
        }
    }

    assert_eq!(
        names(&b.root),
        vec!["from_a.txt".to_string()],
        "the second conversation did not move the file"
    );
    assert!(
        sb.is_done(),
        "b's session never finished — it is still waiting for a Done"
    );
    assert!(
        ha.idle(),
        "a's hub is holding an unfinished session; the daemon stalls on this"
    );
}

/// A check that follows a sync has to finish — the panel's "готово" is now
/// that check, and it holds its verdict until the check's goodbye lands.
///
/// On the answering side the check arrives at the session the sync left
/// behind: finished, and kept on purpose. That session had already said Done
/// and would not say it twice, so it answered the check without a goodbye and
/// the asking side sat waiting for one. Measured live on the Windows/macOS
/// pair as every button press ending in "сессия зависла" two minutes later,
/// with the two folders in agreement the whole time.
#[test]
fn an_audit_after_a_finished_sync_still_finishes() {
    let fs = RealFs::new();
    let net = SimNet::new(5);
    let (a, b) = (peer("a", &net), peer("b", &net));
    put(&a.root, &[("one.txt", b"1")]);
    reindex(&a);
    reindex(&b);

    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
    hb.sync_with(&b.net, a.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert_eq!(names(&b.root).len(), 1);
    assert!(ha.idle() && hb.idle(), "the sync itself did not finish");

    // The same peer, asked again — only whether the folders agree this time.
    hb.audit_with(&b.net, a.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    assert!(
        hb.idle(),
        "the asking side never heard the answer's goodbye; the daemon stalls on this"
    );
    assert!(
        ha.idle(),
        "the answering side is holding an unfinished session"
    );
    let asked = hb
        .session_stats(&a.device)
        .and_then(|s| s.audit)
        .expect("the asking side got no verdict");
    assert!(asked.agree, "two folders that just synced do not agree");
    let answered = ha
        .peer_totals(&b.device)
        .audit
        .expect("the answering side kept no verdict");
    assert!(answered.agree);

    // The check that says where opens a conversation the same way, and lands
    // on the finished session the check just left behind.
    hb.locate_with_in(&b.net, a.device, "").unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert!(hb.idle() && ha.idle(), "the locate never heard its goodbye");
    let located = hb
        .session_stats(&a.device)
        .and_then(|s| s.locate)
        .expect("the asking side got no answer");
    assert!(located.differing.is_empty());
    assert_eq!(located.same, 1, "one child: the files in the root");
}

/// One side opens a check at the very instant the other opens a sync.
///
/// Not a rare race: both follow from the same event. A panel sync is followed
/// by a check the moment the sync's session finishes, and a sync the other
/// machine has been holding back behind that session is released by the same
/// goodbye. Measured live on the Windows/macOS pair, 2026-12-15: the button
/// pressed on both panels a few seconds apart, and every time one machine sat
/// in "жду ответа" until the stall detector gave up on it two minutes later.
/// The check's question was answered by the session that had just opened the
/// sync, which said its one goodbye there and then; the sync's greeting
/// landed on the session waiting for the check's answer and turned it into
/// half of a sync. Two conversations, one session at each end.
///
/// Each conversation now carries its own name, the two ends agree without
/// asking which of two crossing ones goes first, and the one that waited is
/// opened again when the first is over.
#[test]
fn a_check_and_a_sync_opened_at_the_same_instant_both_finish() {
    let fs = RealFs::new();
    for seed in 1..=40u64 {
        for checker_is_a in [true, false] {
            let net = jittery(seed);
            let (a, b) = (peer("a", &net), peer("b", &net));
            put(&a.root, &[("one.txt", b"1")]);
            reindex(&a);
            reindex(&b);
            let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
            let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
            hb.sync_with(&b.net, a.device).unwrap();
            run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
            assert!(
                ha.idle() && hb.idle(),
                "seed {seed}: the first sync did not finish"
            );

            // News on both sides, so the sync that crosses the check has
            // something to show for having run.
            put(&a.root, &[("late_a.txt", b"a's news")]);
            put(&b.root, &[("late_b.txt", b"b's news")]);
            reindex(&a);
            reindex(&b);

            if checker_is_a {
                ha.audit_with(&a.net, b.device).unwrap();
                hb.sync_with(&b.net, a.device).unwrap();
            } else {
                hb.audit_with(&b.net, a.device).unwrap();
                ha.sync_with(&a.net, b.device).unwrap();
            }
            run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

            let what = format!(
                "seed {seed}, check opened by {}",
                if checker_is_a { "a" } else { "b" }
            );
            assert!(
                ha.idle() && hb.idle(),
                "{what}: a session never finished (a idle: {}, b idle: {})",
                ha.idle(),
                hb.idle()
            );
            let all = vec![
                "late_a.txt".to_string(),
                "late_b.txt".to_string(),
                "one.txt".to_string(),
            ];
            assert_eq!(names(&a.root), all, "{what}: the sync did not reach a");
            assert_eq!(names(&b.root), all, "{what}: the sync did not reach b");
            let (checker, other) = if checker_is_a {
                (&ha, b.device)
            } else {
                (&hb, a.device)
            };
            assert!(
                checker.peer_totals(&other).audit.is_some(),
                "{what}: the check was never answered"
            );
        }
    }
}

/// Two checks, or a check and a search, crossing the same way.
#[test]
fn two_short_conversations_opened_at_the_same_instant_both_finish() {
    let fs = RealFs::new();
    for seed in 1..=40u64 {
        let net = jittery(seed);
        let (a, b) = (peer("a", &net), peer("b", &net));
        put(&a.root, &[("one.txt", b"1")]);
        reindex(&a);
        reindex(&b);
        let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
        let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);
        hb.sync_with(&b.net, a.device).unwrap();
        run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

        ha.audit_with(&a.net, b.device).unwrap();
        hb.audit_with(&b.net, a.device).unwrap();
        run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
        assert!(
            ha.idle() && hb.idle(),
            "seed {seed}: two checks crossed and one never finished"
        );
        assert!(
            ha.peer_totals(&b.device).audit.is_some_and(|v| v.agree),
            "seed {seed}"
        );
        assert!(
            hb.peer_totals(&a.device).audit.is_some_and(|v| v.agree),
            "seed {seed}"
        );

        ha.locate_with_in(&a.net, b.device, "").unwrap();
        hb.audit_with(&b.net, a.device).unwrap();
        run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
        assert!(
            ha.idle() && hb.idle(),
            "seed {seed}: a search and a check crossed and one never finished"
        );
        assert!(
            ha.peer_totals(&b.device).locate.is_some(),
            "seed {seed}: the search was never answered"
        );
    }
}

/// A network that delivers everything, once — but in any order on odd seeds,
/// as the real one does: every message is its own QUIC stream, and the last
/// frame of one conversation can arrive behind the first of the next.
fn jittery(seed: u64) -> SimNet {
    SimNet::with_faults(
        seed,
        Faults {
            max_delay: if seed % 2 == 1 { 4 } else { 0 },
            ..Faults::perfect()
        },
    )
}

/// The live sequence whole: the button pressed on both machines at once, and
/// each following its sync with a check as soon as it has nothing in flight,
/// which is what the daemon does. Five conversations between two machines,
/// every one of them opened without knowing what the other is about to open.
#[test]
fn both_buttons_pressed_at_once_run_to_the_end() {
    let fs = RealFs::new();
    for seed in 1..=60u64 {
        let net = jittery(seed);
        let (a, b) = (peer("a", &net), peer("b", &net));
        put(&a.root, &[("from_a.txt", b"a's news")]);
        put(&b.root, &[("from_b.txt", b"b's news")]);
        reindex(&a);
        reindex(&b);
        let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
        let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);

        ha.sync_with(&a.net, b.device).unwrap();
        hb.sync_with(&b.net, a.device).unwrap();
        let (mut a_checked, mut b_checked) = (false, false);
        let mut steps = 0;
        while steps < MAX_STEPS {
            let stepped = net.step();
            steps += usize::from(stepped);
            let handled = ha.pump(&a.net).unwrap() + hb.pump(&b.net).unwrap();
            if !a_checked && ha.idle() {
                a_checked = true;
                ha.audit_with(&a.net, b.device).unwrap();
            }
            if !b_checked && hb.idle() {
                b_checked = true;
                hb.audit_with(&b.net, a.device).unwrap();
            }
            if !stepped && handled == 0 && net.in_flight() == 0 {
                break;
            }
        }

        assert!(
            a_checked && b_checked && ha.idle() && hb.idle(),
            "seed {seed}: stuck (a checked {a_checked}, idle {}; b checked {b_checked}, idle {})",
            ha.idle(),
            hb.idle()
        );
        let both = vec!["from_a.txt".to_string(), "from_b.txt".to_string()];
        assert_eq!(names(&a.root), both, "seed {seed}: a did not converge");
        assert_eq!(names(&b.root), both, "seed {seed}: b did not converge");
        for (hub, other, who) in [(&ha, b.device, "a"), (&hb, a.device, "b")] {
            let verdict = hub.peer_totals(&other).audit;
            assert!(
                verdict.is_some_and(|v| v.agree),
                "seed {seed}: {who}'s check did not come back in agreement"
            );
        }
    }
}

/// What is left of a conversation that is over starts nothing.
///
/// A frame from the middle of a conversation this hub never saw begin, or an
/// answer to one it never opened, used to be "a peer dialling in": it got a
/// session of its own, which had nothing to say and nobody to hear from, and
/// stood in front of every real conversation until the stall detector cleared
/// it two minutes later.
#[test]
fn a_leftover_frame_opens_no_session() {
    use syncapp_core::net::Message;
    use syncapp_core::wire::{Frame, Talk, encode_in};

    let fs = RealFs::new();
    let net = SimNet::new(3);
    let (a, b) = (peer("a", &net), peer("b", &net));
    put(&a.root, &[("one.txt", b"1")]);
    reindex(&a);
    reindex(&b);
    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);

    let send = |talk: Talk, frame: Frame| {
        let bytes = encode_in(Some(talk), &frame).unwrap();
        b.net.send(&a.device, Message::new(bytes)).unwrap();
    };
    // From the middle of a conversation b says it opened.
    send(
        Talk { id: 7, ours: true },
        Frame::Want {
            paths: vec!["one.txt".into()],
        },
    );
    send(Talk { id: 7, ours: true }, Frame::Done);
    // And an "answer" in a conversation a is supposed to have opened, which
    // it never did — even one shaped like an opening.
    let greeting = syncapp_core::session::Session::new(&fs, &b.index, FOLDER, &b.root)
        .start()
        .unwrap()
        .remove(0);
    send(Talk { id: 9, ours: false }, greeting);

    while net.step() {
        ha.pump(&a.net).unwrap();
    }
    ha.pump(&a.net).unwrap();

    let stats = ha.stats();
    assert_eq!(stats.sessions_started, 0, "a leftover was given a session");
    assert_eq!(stats.frames_dropped, 3);
    assert!(ha.idle() && !ha.is_active(&b.device));
    assert_eq!(b.net.inbox_len(), 0, "a leftover was answered");
}

/// A peer that gives up on a conversation and opens another is believed: the
/// session that was answering the first one is replaced, not left to wait for
/// the rest of it while the new one is fed into it.
#[test]
fn a_peer_that_opens_again_replaces_the_conversation_it_left() {
    use syncapp_core::net::Message;
    use syncapp_core::wire::{Talk, encode_in};

    let fs = RealFs::new();
    for seed in 1..=10u64 {
        let net = jittery(seed);
        let (a, b) = (peer("a", &net), peer("b", &net));
        put(&b.root, &[("from_b.txt", b"b's news")]);
        reindex(&a);
        reindex(&b);
        let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root);
        let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root);

        // The start of a conversation whose rest never comes: b restarted,
        // or gave up on it.
        let greeting = syncapp_core::session::Session::new(&fs, &b.index, FOLDER, &b.root)
            .start()
            .unwrap()
            .remove(0);
        let bytes = encode_in(Some(Talk { id: 1, ours: true }), &greeting).unwrap();
        b.net.send(&a.device, Message::new(bytes)).unwrap();
        while net.step() {
            ha.pump(&a.net).unwrap();
        }
        ha.pump(&a.net).unwrap();
        assert!(
            ha.is_active(&b.device),
            "seed {seed}: the half-open session is the premise"
        );
        // Whatever a said back to the conversation that is gone.
        while b.net.try_recv().unwrap().is_some() {}

        hb.sync_with(&b.net, a.device).unwrap();
        run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
        assert_eq!(
            names(&a.root),
            vec!["from_b.txt".to_string()],
            "seed {seed}: the new conversation did not sync"
        );
        assert!(
            ha.idle() && hb.idle(),
            "seed {seed}: the new conversation never finished"
        );
    }
}

/// A batch the guard refused can be let through from the holding side
/// without restarting anything: the approval is bounded to that batch, spent
/// by the session that deletes under it, and the note the other side received
/// is withdrawn once the deletions have landed.
///
/// Before this the only way past a hold was `--force-deletions` — a restart of
/// a daemon that launchd or the Startup folder had started, on the machine
/// that was not being watched. Measured live as 10 080 deletions of a folder
/// that had genuinely been removed, held on every sync, and "различаются"
/// with no explanation on the panel that was.
#[test]
fn an_approved_hold_is_applied_by_the_next_session_and_then_spent() {
    use syncapp_core::safety::DeletionGuard;

    let fs = RealFs::new();
    let net = SimNet::new(9);
    let (a, b) = (peer("a", &net), peer("b", &net));
    let files: Vec<(String, Vec<u8>)> = (0..30)
        .map(|i| (format!("f{i:02}.txt"), format!("body {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&a.root, &refs);
    reindex(&a);
    reindex(&b);

    // A brake that trips at five, so a folder of thirty can trip it.
    let guard = DeletionGuard::new(5, 1.1);
    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root).deletion_guard(guard);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root).deletion_guard(guard);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert_eq!(names(&b.root).len(), 30, "the first sync did not converge");

    // a deletes eight files — more than the brake lets through unasked.
    for i in 0..8 {
        std::fs::remove_file(walk::full_path(&a.root, &format!("f{i:02}.txt"))).unwrap();
    }
    reindex(&a);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    assert_eq!(names(&b.root).len(), 30, "b deleted without asking");
    let held = hb.drain_held();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].peer, a.device);
    assert_eq!(held[0].deletions, 8);
    let doomed: Vec<String> = (0..8).map(|i| format!("f{i:02}.txt")).collect();
    assert_eq!(held[0].paths, doomed, "the batch should name its files");
    let told = ha
        .peer_totals(&b.device)
        .peer_held
        .expect("a was not told its deletions were held");
    assert_eq!(told.deletions, 8);
    assert_eq!(
        *told.paths, doomed,
        "the side that deleted should hear which files"
    );
    assert_eq!(hb.allowed_deletions(&a.device), None);

    // A person at b looks at the batch and says it is meant.
    assert_eq!(hb.allow_deletions(a.device, held[0].id), Some(8));
    assert_eq!(hb.allowed_deletions(&a.device), Some(8));
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    assert_eq!(
        names(&b.root).len(),
        22,
        "the approved deletions were not applied"
    );
    assert!(
        hb.drain_held().is_empty(),
        "held again after being approved"
    );
    assert!(
        ha.peer_totals(&b.device).peer_held.is_none(),
        "the note outlived the hold it described"
    );
    // Spent: the next batch is judged by the brake again, not waved through
    // on the strength of this one.
    assert_eq!(
        hb.allowed_deletions(&a.device),
        None,
        "the approval survived the session that used it"
    );
    assert!(ha.idle() && hb.idle());
}

/// Thirty files on a and b, synced, and a brake that trips at five.
fn held_pair(seed: u64) -> (SimNet, Peer, Peer, Vec<(String, Vec<u8>)>) {
    let net = SimNet::new(seed);
    let (a, b) = (peer("a", &net), peer("b", &net));
    let files: Vec<(String, Vec<u8>)> = (0..30)
        .map(|i| (format!("f{i:02}.txt"), format!("body {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&a.root, &refs);
    reindex(&a);
    reindex(&b);
    (net, a, b, files)
}

/// An approval is of the files that were on the screen, not of a number.
///
/// It used to be a count — "the next session may delete up to eight" — and a
/// batch that had meanwhile become eight *other* files went through on an
/// answer given about the first eight. Here the person on a restores what
/// they deleted and deletes a different eight before b's approval is used:
/// same count, different files, and nobody at b has seen the second list.
#[test]
fn an_approval_lets_through_the_batch_that_was_shown_and_nothing_else() {
    use syncapp_core::safety::DeletionGuard;

    let fs = RealFs::new();
    let (net, a, b, files) = held_pair(11);
    let guard = DeletionGuard::new(5, 1.1);
    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root).deletion_guard(guard);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root).deletion_guard(guard);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert_eq!(names(&b.root).len(), 30, "the first sync did not converge");

    for (name, _) in &files[..8] {
        std::fs::remove_file(walk::full_path(&a.root, name)).unwrap();
    }
    reindex(&a);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    let shown = hb.drain_held();
    assert_eq!(shown.len(), 1, "{shown:?}");

    // The batch changes under the approval: the eight come back, eight others go.
    let back: Vec<(&str, &[u8])> = files[..8]
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&a.root, &back);
    for (name, _) in &files[10..18] {
        std::fs::remove_file(walk::full_path(&a.root, name)).unwrap();
    }
    reindex(&a);
    assert_eq!(hb.allow_deletions(a.device, shown[0].id), Some(8));

    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    assert_eq!(
        names(&b.root).len(),
        30,
        "eight files nobody looked at went through on an approval of eight others"
    );
    let again = hb.drain_held();
    assert_eq!(
        again.len(),
        1,
        "the new batch should be asked about: {again:?}"
    );
    let expected: Vec<String> = files[10..18].iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(again[0].paths, expected);
    assert_ne!(again[0].id, shown[0].id);
    assert_eq!(
        hb.allowed_deletions(&a.device),
        None,
        "an approval of a batch the peer no longer asks for should not linger"
    );
}

/// An approval quotes the batch it is for; a batch no longer on offer — the
/// list changed while it was on the screen — is not approved by default.
#[test]
fn an_approval_naming_a_batch_not_on_offer_is_refused() {
    use syncapp_core::safety::DeletionGuard;

    let fs = RealFs::new();
    let (net, a, b, files) = held_pair(12);
    let guard = DeletionGuard::new(5, 1.1);
    let mut ha = Hub::new(&fs, &a.index, FOLDER, &a.root).deletion_guard(guard);
    let mut hb = Hub::new(&fs, &b.index, FOLDER, &b.root).deletion_guard(guard);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);

    for (name, _) in &files[..8] {
        std::fs::remove_file(walk::full_path(&a.root, name)).unwrap();
    }
    reindex(&a);
    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    let held = hb.drain_held();
    assert_eq!(held.len(), 1);

    assert_eq!(hb.allow_deletions(a.device, held[0].id ^ 1), None);
    assert_eq!(hb.allow_deletions(b.device, held[0].id), None);
    assert_eq!(hb.allowed_deletions(&a.device), None);

    ha.sync_with(&a.net, b.device).unwrap();
    run(&net, &mut [(&a, &mut ha), (&b, &mut hb)]);
    assert_eq!(
        names(&b.root).len(),
        30,
        "a refused approval deleted something"
    );
}

/// The alarm for a conflict that keeps coming back: the same path, the same
/// two versions, in two syncs running. A conflict that was settled and then
/// met a new edit is a new pair and says nothing.
#[test]
fn only_the_same_pair_meeting_again_is_a_repeated_conflict() {
    use syncapp_core::hub::repeated_conflicts;
    use syncapp_core::index::{Claim, ContentHash};
    use syncapp_core::session::ConflictNote;

    let live = |n: u8| Claim::Live(ContentHash::from_stored([n; 32]));
    let note = |path: &str, ours: Claim, theirs: Claim| ConflictNote {
        path: path.to_string(),
        we_kept: true,
        set_aside: None,
        ours,
        theirs,
    };
    let before = vec![
        note("meow/sql.py", live(1), live(2)),
        note("a.txt", live(3), live(4)),
    ];

    let now = vec![note("meow/sql.py", live(1), live(2))];
    assert_eq!(repeated_conflicts(&before, &now), vec!["meow/sql.py"]);

    // Someone edited again: a different pair, a real conflict, no alarm.
    let now = vec![note("meow/sql.py", live(1), live(5))];
    assert!(repeated_conflicts(&before, &now).is_empty());

    // Nothing before, nothing repeated.
    assert!(repeated_conflicts(&[], &before).is_empty());
}
