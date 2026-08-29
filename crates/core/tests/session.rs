//! Two peers, one folder, until they agree.
//!
//! The session is where everything built so far meets: reconciliation decides
//! what differs, transfer moves it, the applier writes it durably, the index
//! records it. What is worth testing is not that a happy path works, but that
//! an interrupted one leaves nothing broken behind.

use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::{FileSystem, RealFs};
use syncapp_core::index::{FolderId, Index};
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{Session, outstanding, run_to_completion};
use syncapp_core::walk;

const FOLDER: FolderId = 1;

struct Peer {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
    index: Index,
    /// Whose edits this peer's scans record. Two peers sharing one id cannot
    /// tell their edits apart, so every difference between them looks like a
    /// conflict with identical histories.
    device: syncapp_core::net::PeerId,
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
        device: syncapp_core::net::PeerId::synthetic(name.as_bytes()[0]),
    }
}

fn put(fs: &RealFs, root: &Path, files: &[(&str, &[u8])]) {
    let ap = Applier::flat(fs, root, 64);
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(*n, c.to_vec()))
        .collect();
    ap.write_batch(&specs).unwrap();
}

/// Brings a peer's index up to date with its folder, the way the daemon would
/// before opening a session.
fn reindex(p: &Peer) {
    Scanner::new(&p.index, FOLDER)
        .device(p.device)
        .scan(walk::walk(&p.root, 0), |e| walk::hash_file(&p.root, e))
        .expect("scan");
}

fn names(fs: &RealFs, root: &Path) -> Vec<String> {
    let mut v: Vec<String> = walk::walk(root, 0).map(|e| e.path).collect();
    let _ = fs;
    v.sort();
    v
}

fn sync(a: &Peer, b: &Peer, fs: &RealFs) -> (usize, usize) {
    let mut sa = Session::new(fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(fs, &b.index, FOLDER, &b.root);
    let moved = run_to_completion(&mut sa, &mut sb, 10_000).expect("session");
    (
        moved,
        sa.stats().files_received as usize + sb.stats().files_received as usize,
    )
}

// ---------------------------------------------------------------------------

#[test]
fn two_identical_folders_exchange_almost_nothing() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files: Vec<(String, Vec<u8>)> = (0..200)
        .map(|i| (format!("f{i:03}.txt"), format!("content {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&fs, &a.root, &refs);
    put(&fs, &b.root, &refs);
    reindex(&a);
    reindex(&b);

    let (moved, received) = sync(&a, &b, &fs);
    assert_eq!(
        received, 0,
        "identical folders transferred {received} files"
    );
    // Hello, one reconciliation exchange, done. Not two hundred.
    assert!(moved <= 8, "identical folders cost {moved} frames");
}

#[test]
fn a_peer_receives_what_it_is_missing() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("shared.txt", b"same")]);
    put(
        &fs,
        &b.root,
        &[("shared.txt", b"same"), ("only_b.txt", b"from b")],
    );
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);

    assert_eq!(names(&fs, &a.root), vec!["only_b.txt", "shared.txt"]);
    assert_eq!(fs.read(&a.root.join("only_b.txt")).unwrap(), b"from b");
    // And the index knows about it, not just the disk.
    assert!(a.index.get(FOLDER, "only_b.txt").unwrap().is_some());
}

#[test]
fn both_directions_converge_in_one_session() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &a.root, &[("from_a.txt", b"a's file")]);
    put(&fs, &b.root, &[("from_b.txt", b"b's file")]);
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);

    let expected = vec!["from_a.txt".to_string(), "from_b.txt".to_string()];
    assert_eq!(names(&fs, &a.root), expected);
    assert_eq!(names(&fs, &b.root), expected);
    assert_eq!(fs.read(&a.root.join("from_b.txt")).unwrap(), b"b's file");
    assert_eq!(fs.read(&b.root.join("from_a.txt")).unwrap(), b"a's file");
}

#[test]
fn nested_paths_survive() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &b.root, &[("deep/nested/file.txt", b"down here")]);
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);
    assert_eq!(
        fs.read(&a.root.join("deep").join("nested").join("file.txt"))
            .unwrap(),
        b"down here"
    );
}

/// Small files must not cost a round trip each — the arithmetic Phase 0 did is
/// eight minutes of pure latency for half a million of them.
#[test]
fn many_small_files_travel_in_bundles() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files: Vec<(String, Vec<u8>)> = (0..500)
        .map(|i| (format!("s{i:03}.txt"), vec![b'x'; 200]))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&fs, &b.root, &refs);
    reindex(&a);
    reindex(&b);

    let (moved, received) = sync(&a, &b, &fs);
    assert_eq!(received, 500);
    assert!(
        moved < 60,
        "500 files took {moved} frames — they are not being bundled"
    );
}

/// A large file that differs in one block moves one block, not the file.
///
/// Both peers start from the same file and one of them edits it. That makes it
/// an *edit* — b's history descends from the shared one — rather than two peers
/// independently inventing different content at the same path, which is a
/// conflict and is tested separately.
#[test]
fn a_large_file_transfers_by_block() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    const BLOCK: usize = 1024 * 1024;

    let original: Vec<u8> = (0..BLOCK * 4).map(|i| (i % 251) as u8).collect();
    let mut edited = original.clone();
    for byte in edited.iter_mut().skip(BLOCK * 2 + 10).take(32) {
        *byte ^= 0xFF;
    }

    put(&fs, &a.root, &[("big.bin", &original)]);
    put(&fs, &b.root, &[("big.bin", &original)]);
    reindex(&a);
    reindex(&b);

    // Now b edits it.
    put(&fs, &b.root, &[("big.bin", &edited)]);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sa, &mut sb, 10_000).expect("session");

    // Three of four blocks were already present, so only one crossed.
    assert!(
        sa.stats().blocks_skipped >= 3,
        "only {} blocks were skipped",
        sa.stats().blocks_skipped
    );
    assert_eq!(
        sa.stats().conflicts,
        0,
        "an edit was mistaken for a conflict"
    );
    assert_eq!(fs.read(&a.root.join("big.bin")).unwrap(), edited);
}

/// Block payloads must not all ride in one frame.
///
/// `wire::MAX_FRAME` is 64 MiB, and a file that is missing entirely needs every
/// one of its blocks — so a single `Blocks` frame carrying the lot would refuse
/// to encode somewhere north of a 64 MiB file, and would allocate the whole file
/// twice on both sides well before that. Found by reading the code rather than
/// by a test, which is why this one exists.
#[test]
fn block_payloads_are_split_across_frames() {
    use syncapp_core::wire::{Frame, MAX_FRAME, encode};

    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    // 20 MiB in 1 MiB blocks, none of which a holds.
    let big: Vec<u8> = (0..20 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    put(&fs, &b.root, &[("big.bin", &big)]);
    reindex(&a);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);

    let mut to_b = sa.start().unwrap();
    let mut to_a: Vec<Frame> = Vec::new();
    let mut largest = 0usize;
    let mut block_frames = 0usize;

    for _ in 0..200 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        let mut next_a = Vec::new();
        let mut next_b = Vec::new();
        for frame in to_b.drain(..) {
            next_a.extend(sb.handle(frame).unwrap());
        }
        for frame in to_a.drain(..) {
            next_b.extend(sa.handle(frame).unwrap());
        }
        for frame in next_a.iter().chain(next_b.iter()) {
            if matches!(frame, Frame::Blocks { .. }) {
                block_frames += 1;
                largest = largest.max(
                    encode(frame)
                        .expect("a Blocks frame failed to encode")
                        .len(),
                );
            }
        }
        to_a = next_a;
        to_b = next_b;
    }

    assert!(
        block_frames > 1,
        "20 MiB of blocks travelled in {block_frames} frame(s)"
    );
    assert!(
        largest < MAX_FRAME / 4,
        "one Blocks frame carried {largest} bytes — payloads are not being split"
    );
    assert_eq!(fs.read(&a.root.join("big.bin")).unwrap(), big);
}

/// A folder-sized first sync must not produce folder-sized frames.
///
/// The failure this pins down was found by arithmetic, not by a test: the
/// first version sent every missing path in one `Want` — ~100 MB of path
/// strings on the real corpus, against a 64 MiB frame cap — and a first sync
/// against an empty peer answers with one reconciliation batch listing
/// *everything*, which is ~180 MB there. Both refuse to encode long before
/// 100 GB of data is in play, so the daemon would fall over exactly when it
/// was finally pointed at the folder it exists for.
///
/// The corpus here is only big enough to force several waves and several
/// reconciliation chunks; the *bounds* are what is being tested, and they are
/// per-frame properties that hold at any scale.
#[test]
fn a_large_first_sync_stays_within_frame_bounds() {
    use syncapp_core::recon::Msg;
    use syncapp_core::session::{FETCH_WAVE, RECON_MAX_ITEMS};
    use syncapp_core::wire::{Frame, MAX_FRAME, encode};

    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    const N: usize = 9_000;
    let files: Vec<(String, Vec<u8>)> = (0..N)
        .map(|i| {
            (
                format!("dir{:02}/f{i:05}.txt", i % 40),
                format!("{i}").into_bytes(),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&fs, &b.root, &refs);
    reindex(&a);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);

    let mut to_b = sa.start().unwrap();
    let mut to_a: Vec<Frame> = Vec::new();
    let (mut waves, mut recon_chunks, mut largest) = (0usize, 0usize, 0usize);

    for _ in 0..100_000 {
        if to_a.is_empty() && to_b.is_empty() {
            break;
        }
        for frame in to_a.iter().chain(to_b.iter()) {
            largest = largest.max(encode(frame).expect("encode").len());
            match frame {
                Frame::Want { paths } => {
                    waves += 1;
                    assert!(
                        paths.len() <= FETCH_WAVE,
                        "a Want carried {} paths",
                        paths.len()
                    );
                }
                Frame::Recon(Msg::Exchange(b)) => {
                    recon_chunks += 1;
                    let items: usize = b.listings.iter().map(|l| l.items.len()).sum::<usize>()
                        + b.claims.len()
                        + b.wants.len();
                    assert!(
                        items <= RECON_MAX_ITEMS,
                        "an Exchange carried {items} items"
                    );
                }
                _ => {}
            }
        }
        let mut next_a = Vec::new();
        let mut next_b = Vec::new();
        for frame in to_b.drain(..) {
            next_a.extend(sb.handle(frame).unwrap());
        }
        for frame in to_a.drain(..) {
            next_b.extend(sa.handle(frame).unwrap());
        }
        to_a = next_a;
        to_b = next_b;
    }

    assert_eq!(names(&fs, &a.root).len(), N, "the sync did not converge");
    assert!(waves >= N / FETCH_WAVE, "only {waves} waves for {N} files");
    assert!(
        recon_chunks > 2,
        "reconciliation never split: {recon_chunks} exchanges"
    );
    assert!(largest < MAX_FRAME / 4, "a frame reached {largest} bytes");
    println!("{N} files: {waves} waves, {recon_chunks} recon chunks, largest frame {largest} B");
}

/// The property the design rests on: a session holds no state worth repairing,
/// because everything it knows is derived from the two indexes.
#[test]
fn an_interrupted_session_is_finished_by_the_next_one() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    let files: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| (format!("f{i:02}.txt"), format!("body {i}").into_bytes()))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&fs, &b.root, &refs);
    reindex(&a);
    reindex(&b);

    // Cut the first session off after a handful of frames, as a dropped
    // connection would.
    {
        let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
        let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
        let _ = run_to_completion(&mut sa, &mut sb, 4);
        assert!(!sa.is_done(), "the session finished before it was cut off");
    }

    // A fresh session, with no memory of the first, converges.
    reindex(&a);
    let (_, _) = sync(&a, &b, &fs);

    assert_eq!(
        names(&fs, &a.root).len(),
        40,
        "the second session did not finish the job"
    );
    for (name, body) in &files {
        assert_eq!(&fs.read(&a.root.join(name)).unwrap(), body);
    }
}

/// Running it again when nothing changed must do nothing, or a daemon syncing
/// on every event would loop forever.
#[test]
fn a_second_session_has_nothing_to_do() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    put(&fs, &b.root, &[("one.txt", b"1"), ("two.txt", b"2")]);
    reindex(&a);
    reindex(&b);

    sync(&a, &b, &fs);
    reindex(&a);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sa, &mut sb, 10_000).expect("second session");

    assert_eq!(sa.stats().files_received, 0, "it re-fetched files it had");
    assert_eq!(outstanding(&sa), 0);
    assert!(sa.is_done() && sb.is_done());
}

#[test]
fn a_session_for_the_wrong_folder_is_refused() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    reindex(&a);
    reindex(&b);

    let mut sb = Session::new(&fs, &b.index, 99, &b.root);
    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let opening = sa.start().unwrap();

    let mut err = None;
    for frame in opening {
        if let Err(e) = sb.handle(frame) {
            err = Some(e);
            break;
        }
    }
    assert!(err.is_some(), "a session joined the wrong folder");
}

#[test]
fn an_error_frame_stops_the_session() {
    let fs = RealFs::new();
    let a = peer("a");
    reindex(&a);
    let mut s = Session::new(&fs, &a.index, FOLDER, &a.root);
    let e = s
        .handle(syncapp_core::wire::Frame::Error("disk on fire".into()))
        .unwrap_err();
    assert!(e.to_string().contains("disk on fire"));
}

/// Reconciliation leaves in a window, however much of it there is.
///
/// The field failure this exists for: reconciling 1.7 million paths produced
/// 946 frames of roughly 440 KB from one side and handed them all to the
/// transport at once — some 400 MB pushed into a 2.5 MB/s link. The link had no
/// room left for anything else, the peer's dial timed out, it opened a fresh
/// session, and the frames of the old one were lost. 946 sent, 500 arrived, and
/// reconciliation never finished on any attempt.
///
/// Splitting the answer was always safe — each piece covers its own sub-range.
/// Sending every piece at once was not.
#[test]
fn reconciliation_leaves_in_a_window_not_all_at_once() {
    use syncapp_core::session::RECON_WINDOW;
    use syncapp_core::wire::Frame;

    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));
    // Enough paths that the opening answer needs far more frames than the
    // window allows: at RECON_MAX_ITEMS per frame this is tens of them.
    const N: usize = 45_000;
    let files: Vec<(String, Vec<u8>)> = (0..N)
        .map(|i| {
            (
                format!("d{:03}/f{i:06}.txt", i % 200),
                format!("{i}").into_bytes(),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    put(&fs, &b.root, &refs);
    reindex(&a);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);

    // The opening burst is what used to flatten the link.
    let opening = sa.start().unwrap();
    let recon_out = opening
        .iter()
        .filter(|f| matches!(f, Frame::Recon(_)))
        .count();
    assert!(
        recon_out <= RECON_WINDOW,
        "opened with {recon_out} reconciliation frames, window is {RECON_WINDOW}"
    );

    // The burst comes later, when ranges split and listings grow — so the
    // window is watched across the whole conversation, not just its opening.
    let mut to_b = opening;
    let mut to_a: Vec<Frame> = Vec::new();
    let mut worst = 0usize;
    let mut queued_at_most = 0usize;
    for _ in 0..200_000 {
        if to_a.is_empty() && to_b.is_empty() {
            let n = sa.nudge();
            let m = sb.nudge();
            if n.is_empty() && m.is_empty() {
                break;
            }
            to_b.extend(n);
            to_a.extend(m);
        }
        let mut next_a = Vec::new();
        let mut next_b = Vec::new();
        for f in to_b.drain(..) {
            next_a.extend(sb.handle(f).unwrap());
        }
        for f in to_a.drain(..) {
            next_b.extend(sa.handle(f).unwrap());
        }
        worst = worst.max(next_a.len()).max(next_b.len());
        queued_at_most = queued_at_most.max(sa.backlog_len()).max(sb.backlog_len());
        to_a = next_a;
        to_b = next_b;
    }

    assert!(
        worst <= RECON_WINDOW.max(1) + 2,
        "a single turn produced {worst} frames, window is {RECON_WINDOW}"
    );
    // Proof the window was doing something: without it these frames would all
    // have gone out at once, which is exactly what flattened the real link.
    assert!(
        queued_at_most > RECON_WINDOW,
        "nothing was ever held back ({queued_at_most} queued at most), so this \
         test would pass with no window at all"
    );
    assert_eq!(
        names(&fs, &a.root).len(),
        N,
        "reconciliation did not converge under the window"
    );
    assert_eq!(
        sa.backlog_len(),
        0,
        "frames were left stranded in the queue"
    );
}

/// A session must not say "nothing more from me" while it still owes the peer
/// reconciliation.
///
/// The window holds answers back on purpose, and `next_wave` decided the
/// conversation was over by looking only at what *this* side still wants. A
/// side with far more files than its peer wants nothing almost immediately —
/// and used to announce Done with a queue of unsent answers behind it. The
/// session is then retired and those frames go with it, so the ranges they
/// described are never compared and the paths in them are never offered.
///
/// Only reachable at a scale where the window actually holds work back, which
/// is why a folder of 22 000 files converged and one of 1.9 million was short
/// by a file or two after every sync, always on the same side.
#[test]
fn a_full_backlog_is_not_the_end_of_the_conversation() {
    let fs = RealFs::new();
    let (a, b) = (peer("a"), peer("b"));

    // Enough that the opening answer needs several windows' worth of frames.
    const N: usize = 45_000;
    let files: Vec<(String, Vec<u8>)> = (0..N)
        .map(|i| {
            (
                format!("d{:03}/f{i:06}.txt", i % 200),
                format!("{i}").into_bytes(),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, c)| (n.as_str(), c.as_slice()))
        .collect();
    // Everything on one side, nothing on the other: the side that holds them
    // has nothing to fetch and reaches the end of its own work at once.
    put(&fs, &a.root, &refs);
    reindex(&a);
    reindex(&b);

    let mut sa = Session::new(&fs, &a.index, FOLDER, &a.root);
    let mut sb = Session::new(&fs, &b.index, FOLDER, &b.root);
    run_to_completion(&mut sa, &mut sb, 5_000_000).expect("session");

    assert_eq!(
        names(&fs, &b.root).len(),
        N,
        "the peer was left short: answers were still queued when the session ended"
    );
    assert_eq!(
        sa.backlog_len(),
        0,
        "the conversation ended with reconciliation still unsent"
    );
}
