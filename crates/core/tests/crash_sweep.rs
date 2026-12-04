//! Every crash point in a workload, checked.
//!
//! The property under test is the one the whole durability sequence exists to
//! provide:
//!
//! > **The index never claims what it cannot prove.**
//!
//! After a crash the journal may *under*-claim — a file is on disk that it does
//! not know about, costing a re-verify — but it must never over-claim. Under
//! claiming costs time. Over-claiming loses data silently, and a synchroniser
//! then propagates that loss to every other device.

use std::collections::BTreeMap;
use std::path::Path;

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::sim::{CrashPoint, TearMode};
use syncapp_core::fs::{FileSystem, SimFs};

const ROOT: &str = "/root";
const BATCH: usize = 4;

fn workload() -> Vec<FileSpec> {
    // Sizes deliberately straddle the 4 KiB sector boundary so torn-write mode
    // has something to tear.
    (0..11)
        .map(|i| {
            let len = match i % 4 {
                0 => 10,
                1 => 4096,
                2 => 4097,
                _ => 9000,
            };
            FileSpec::new(format!("f{i:02}.bin"), vec![b'a' + (i as u8 % 26); len])
        })
        .collect()
}

fn expected() -> BTreeMap<String, Vec<u8>> {
    workload()
        .into_iter()
        .map(|s| (s.name, s.content))
        .collect()
}

/// Runs the workload against a fresh `SimFs` that dies at `crash_at`.
fn run_until(crash_at: CrashPoint, tear: TearMode) -> SimFs {
    let fs = SimFs::with_crash(crash_at).tear_mode(tear);
    let ap = Applier::new(&fs, ROOT, BATCH);
    let _ = ap.init();
    let _ = ap.apply(&workload());
    fs
}

fn total_ops() -> u64 {
    let fs = run_until(CrashPoint::Never, TearMode::Whole);
    assert!(!fs.crashed());
    fs.ops()
}

#[test]
fn clean_run_applies_everything() {
    let fs = run_until(CrashPoint::Never, TearMode::Whole);
    let ap = Applier::new(&fs, ROOT, BATCH);
    let rep = ap.recover().expect("recover");

    assert!(rep.is_consistent(), "{rep:?}");
    assert_eq!(rep.verified, workload().len());
    assert_eq!(rep.swept, 0, "a clean run should leave no temporaries");
}

/// The sweep. Every operation in the workload is a crash point.
#[test]
fn index_never_over_claims_at_any_crash_point() {
    let ops = total_ops();
    assert!(
        ops > 50,
        "workload is too small to be interesting: {ops} ops"
    );
    println!(
        "sweeping {ops} crash points over {} files in batches of {BATCH}",
        workload().len()
    );

    let want = expected();
    let mut with_claims = 0u64;

    for n in 0..ops {
        let crashed = run_until(CrashPoint::At(n), TearMode::Whole);
        let after = crashed.after_crash();
        let ap = Applier::new(&after, ROOT, BATCH);

        let rep = ap
            .recover()
            .unwrap_or_else(|e| panic!("crash_at={n}: recovery failed: {e}"));

        assert!(
            rep.is_consistent(),
            "crash_at={n}: index over-claimed. missing={:?} corrupt={:?}",
            rep.missing,
            rep.corrupt
        );

        // Whatever it does claim must be content we actually meant to write —
        // recovery proved the bytes on disk match the claim, this proves the
        // claim matches the intent.
        let claims = ap.claims().expect("claims");
        if !claims.is_empty() {
            with_claims += 1;
        }
        for name in claims.keys() {
            let spec = want
                .get(name)
                .unwrap_or_else(|| panic!("crash_at={n}: claimed unknown file {name}"));
            let got = ap.data_dir().join(name);
            let bytes = after
                .read(&got)
                .unwrap_or_else(|e| panic!("crash_at={n}: {name} claimed but unreadable: {e}"));
            assert_eq!(&bytes, spec, "crash_at={n}: {name} differs from intent");
        }

        // Recovery must leave nothing behind, and must be safe to run again —
        // a machine can crash during recovery too.
        let again = ap.recover().expect("second recovery");
        assert_eq!(
            again.swept, 0,
            "crash_at={n}: temporaries survived recovery"
        );
        assert_eq!(
            again.verified, rep.verified,
            "crash_at={n}: recovery is not idempotent"
        );
    }

    assert!(
        with_claims > 0,
        "no crash point produced a non-empty journal; the sweep proved nothing"
    );
}

/// Same sweep, but unflushed data comes back as an arbitrary mix of 4 KiB
/// sectors rather than vanishing. This is what a real device leaves, and it
/// catches code that assumes a file is either complete or absent.
#[test]
fn survives_torn_writes() {
    let ops = total_ops();
    for n in 0..ops {
        let crashed = run_until(CrashPoint::At(n), TearMode::Sectors);
        let after = crashed.after_crash();
        let ap = Applier::new(&after, ROOT, BATCH);

        let rep = ap
            .recover()
            .unwrap_or_else(|e| panic!("crash_at={n} (torn): recovery failed: {e}"));

        assert!(
            rep.is_consistent(),
            "crash_at={n} (torn): index over-claimed. missing={:?} corrupt={:?}",
            rep.missing,
            rep.corrupt
        );
    }
}

/// A file renamed over a durable name must still show the old contents if the
/// power goes before the directory is synced. This is the case that makes an
/// atomic index commit safe, and modelling it wrongly would hide real bugs.
#[test]
fn atomic_replace_is_not_durable_until_sync_dir() {
    let fs = SimFs::new();
    let root = Path::new(ROOT);
    fs.create_dir_all(root).unwrap();

    // Establish a durable "old".
    let target = root.join("x");
    let tmp1 = root.join("x.tmp");
    let mut h = fs.create(&tmp1).unwrap();
    fs.write_all(&mut h, b"old").unwrap();
    fs.flush_file(&h).unwrap();
    fs.barrier(&h).unwrap();
    fs.close(h).unwrap();
    fs.rename(&tmp1, &target).unwrap();
    fs.sync_dir(root).unwrap();

    // Replace it, durably, but stop short of syncing the directory.
    let tmp2 = root.join("x.tmp");
    let mut h = fs.create(&tmp2).unwrap();
    fs.write_all(&mut h, b"new").unwrap();
    fs.flush_file(&h).unwrap();
    fs.barrier(&h).unwrap();
    fs.close(h).unwrap();
    fs.rename(&tmp2, &target).unwrap();

    assert_eq!(
        fs.read(&target).unwrap(),
        b"new",
        "live view sees the new file"
    );

    let after = fs.after_crash();
    assert_eq!(
        after.read(&target).unwrap(),
        b"old",
        "without sync_dir the rename does not survive the crash"
    );

    // And with the sync, it does.
    fs.sync_dir(root).unwrap();
    let after = fs.after_crash();
    assert_eq!(after.read(&target).unwrap(), b"new");
}

/// A conflict's losing copy goes to the quarantine, and then the winner takes
/// its name. At every crash point in that sequence the losing bytes have to be
/// whole somewhere — still under the original name, or in the quarantine —
/// because "nothing is lost to a conflict" is the promise the quarantine makes.
///
/// The copy used to go through the unflushed writes that partial transfers
/// use, and its name was never synced: the winner's batch made its own rename
/// durable and nothing ever did the same for the quarantine. A power cut any
/// time after that left neither copy — which is why the sweep runs one past
/// the last operation, the crash that comes once everything has "finished".
#[test]
fn a_quarantined_loser_survives_every_crash_point() {
    let loser = vec![b'L'; 9000];
    let winner = vec![b'W'; 5000];
    let root = Path::new(ROOT);
    let original = root.join("f.bin");
    let quarantine = root.join(".syncapp").join("conflicts").join("f.bin.aaaaaa");

    let setup = |fs: &SimFs| -> bool {
        fs.create_dir_all(root).is_ok()
            && Applier::flat(fs, ROOT, BATCH)
                .write_batch(&[FileSpec::new("f.bin", loser.clone())])
                .is_ok()
    };
    let work = |fs: &SimFs| {
        let _ = syncapp_core::fs::copy_durably(fs, &original, &quarantine).and_then(|_| {
            Applier::flat(fs, ROOT, BATCH).write_batch(&[FileSpec::new("f.bin", winner.clone())])
        });
    };

    let probe = SimFs::new();
    assert!(setup(&probe));
    let start = probe.ops();
    work(&probe);
    let end = probe.ops();
    assert_eq!(
        probe.read(&original).unwrap(),
        winner,
        "the clean run did not finish"
    );

    for n in start..=end {
        for tear in [TearMode::Whole, TearMode::Sectors] {
            let fs = SimFs::with_crash(CrashPoint::At(n)).tear_mode(tear);
            assert!(
                setup(&fs),
                "crash_at={n}: the setup is before the crash point"
            );
            work(&fs);
            let after = fs.after_crash();
            let here = after.read(&original).ok();
            let aside = after.read(&quarantine).ok();
            assert!(
                here.as_deref() == Some(&loser[..]) || aside.as_deref() == Some(&loser[..]),
                "crash_at={n} ({tear:?}): the losing version is gone — original holds {:?} bytes, quarantine {:?}",
                here.map(|b| b.len()),
                aside.map(|b| b.len()),
            );
        }
    }
}
