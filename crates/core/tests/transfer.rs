//! Bundling and block-level transfer.
//!
//! Two claims are being tested, and they are the only two that matter:
//! bundling turns a per-file round trip into a per-frame one, and a large file
//! that changed in one place moves one block rather than all of them.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use syncapp_core::applier::{Applier, FileSpec};
use syncapp_core::fs::{FileHandle, FileSystem, Meta, RealFs};
use syncapp_core::transfer::{
    BLOCK, BUNDLE_MAX, Receiver, Route, Sender, block_map, route_all, route_for,
};

/// A real filesystem that remembers the largest single read anyone made.
///
/// The point of a block-at-a-time design is a memory bound, and a memory bound
/// is not something an ordinary test can observe. This can: if any call hands
/// back more than a block, some code path is reading a whole file.
struct Watched {
    inner: RealFs,
    largest_read: AtomicUsize,
}

impl Watched {
    fn new() -> Self {
        Self {
            inner: RealFs::new(),
            largest_read: AtomicUsize::new(0),
        }
    }

    fn note(&self, n: usize) {
        self.largest_read.fetch_max(n, Ordering::Relaxed);
    }

    fn largest(&self) -> usize {
        self.largest_read.load(Ordering::Relaxed)
    }
}

impl FileSystem for Watched {
    fn read(&self, path: &Path) -> syncapp_core::fs::Result<Vec<u8>> {
        let out = self.inner.read(path)?;
        self.note(out.len());
        Ok(out)
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> syncapp_core::fs::Result<Vec<u8>> {
        let out = self.inner.read_at(path, offset, len)?;
        self.note(out.len());
        Ok(out)
    }

    fn create(&self, p: &Path) -> syncapp_core::fs::Result<FileHandle> {
        self.inner.create(p)
    }
    fn write_all(&self, f: &mut FileHandle, b: &[u8]) -> syncapp_core::fs::Result<()> {
        self.inner.write_all(f, b)
    }
    fn flush_file(&self, f: &FileHandle) -> syncapp_core::fs::Result<()> {
        self.inner.flush_file(f)
    }
    fn barrier(&self, f: &FileHandle) -> syncapp_core::fs::Result<()> {
        self.inner.barrier(f)
    }
    fn close(&self, f: FileHandle) -> syncapp_core::fs::Result<()> {
        self.inner.close(f)
    }
    fn rename(&self, a: &Path, b: &Path) -> syncapp_core::fs::Result<()> {
        self.inner.rename(a, b)
    }
    fn sync_dir(&self, p: &Path) -> syncapp_core::fs::Result<()> {
        self.inner.sync_dir(p)
    }
    fn remove(&self, p: &Path) -> syncapp_core::fs::Result<()> {
        self.inner.remove(p)
    }
    fn create_dir(&self, p: &Path) -> syncapp_core::fs::Result<()> {
        self.inner.create_dir(p)
    }
    fn create_dir_all(&self, p: &Path) -> syncapp_core::fs::Result<()> {
        self.inner.create_dir_all(p)
    }
    fn write_at(&self, p: &Path, o: u64, b: &[u8]) -> syncapp_core::fs::Result<()> {
        self.inner.write_at(p, o, b)
    }
    fn set_len(&self, p: &Path, len: u64) -> syncapp_core::fs::Result<()> {
        self.inner.set_len(p, len)
    }
    fn metadata(&self, p: &Path) -> syncapp_core::fs::Result<Meta> {
        self.inner.metadata(p)
    }
    fn exists(&self, p: &Path) -> bool {
        self.inner.exists(p)
    }
    fn read_dir(&self, p: &Path) -> syncapp_core::fs::Result<Vec<PathBuf>> {
        self.inner.read_dir(p)
    }
}

fn scratch() -> (tempfile::TempDir, RealFs) {
    (tempfile::tempdir().expect("tempdir"), RealFs::new())
}

/// Writes files into a directory through the applier, so the tests exercise the
/// same durable path the real thing uses.
fn seed(fs: &RealFs, root: &std::path::Path, files: &[(&str, Vec<u8>)]) {
    let ap = Applier::flat(fs, root, 64);
    fs.create_dir_all(root).unwrap();
    let specs: Vec<FileSpec> = files
        .iter()
        .map(|(n, c)| FileSpec::new(*n, c.clone()))
        .collect();
    ap.write_batch(&specs).unwrap();
}

fn blob(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

#[test]
fn routing_follows_the_corpus_shape() {
    // 89% of the real corpus is under 16 KiB, so the common case must bundle.
    assert_eq!(route_for(0), Route::Bundled);
    assert_eq!(route_for(1024), Route::Bundled);
    assert_eq!(route_for(BUNDLE_MAX), Route::Bundled);
    assert_eq!(route_for(BUNDLE_MAX + 1), Route::Blocks);
    assert_eq!(route_for(100 * 1024 * 1024), Route::Blocks);

    let (small, large) = route_all([("a", 100u64), ("b", BUNDLE_MAX + 1), ("c", 4096)]);
    assert_eq!(small, vec!["a", "c"]);
    assert_eq!(large, vec!["b"]);
}

// ---------------------------------------------------------------------------
// Bundling
// ---------------------------------------------------------------------------

/// The claim: N small files cost a handful of exchanges, not N. Phase 0's
/// arithmetic is 500 000 files at 1 ms RTT being eight minutes of pure latency
/// if each needs its own.
#[test]
fn a_thousand_small_files_fit_in_a_few_frames() {
    let (dir, fs) = scratch();
    let root = dir.path().join("src");
    let files: Vec<(String, Vec<u8>)> = (0..1000)
        .map(|i| (format!("f{i:04}.dat"), blob(i as u8, 4096)))
        .collect();
    let refs: Vec<(&str, Vec<u8>)> = files.iter().map(|(n, c)| (n.as_str(), c.clone())).collect();
    seed(&fs, &root, &refs);

    let sender = Sender::new(&fs, &root);
    let paths: Vec<String> = files.iter().map(|(n, _)| n.clone()).collect();

    let mut frames = 0;
    let mut sent = 0usize;
    let mut delivered = 0usize;
    while sent < paths.len() {
        let (bundle, taken, vanished) = sender.bundle(&paths[sent..], 1024 * 1024).unwrap();
        assert_eq!(vanished, 0);
        frames += 1;
        delivered += bundle.len();
        sent += taken;
    }

    assert_eq!(delivered, 1000, "files went missing between frames");
    // 1000 x 4 KiB against a 1 MiB budget is about four frames. The point is
    // that it is not a thousand.
    assert!(frames <= 6, "1000 files took {frames} frames");
}

#[test]
fn a_bundle_stops_at_its_budget() {
    let (dir, fs) = scratch();
    let root = dir.path().join("src");
    let refs: Vec<(&str, Vec<u8>)> = vec![
        ("a.dat", blob(1, 40_000)),
        ("b.dat", blob(2, 40_000)),
        ("c.dat", blob(3, 40_000)),
    ];
    seed(&fs, &root, &refs);

    let sender = Sender::new(&fs, &root);
    let paths: Vec<String> = refs.iter().map(|(n, _)| n.to_string()).collect();

    let (bundle, taken, _) = sender.bundle(&paths, 50_000).unwrap();
    assert_eq!(taken, 2, "the budget did not stop the frame");
    assert_eq!(bundle.len(), 2);
    let bytes: usize = bundle.iter().map(|(_, c)| c.len()).sum();
    assert!(bytes >= 50_000);
}

/// A file bigger than the whole budget still has to travel, not wedge the loop.
#[test]
fn an_oversized_file_still_goes() {
    let (dir, fs) = scratch();
    let root = dir.path().join("src");
    let refs: Vec<(&str, Vec<u8>)> = vec![("huge.dat", blob(9, 200_000))];
    seed(&fs, &root, &refs);

    let sender = Sender::new(&fs, &root);
    let (bundle, taken, _) = sender.bundle(&["huge.dat".to_string()], 1024).unwrap();
    assert_eq!(taken, 1);
    assert_eq!(bundle.len(), 1);
    assert_eq!(bundle.iter().map(|(_, c)| c.len()).sum::<usize>(), 200_000);
}

/// A file deleted between planning and reading is routine on a live folder.
#[test]
fn a_vanished_file_is_skipped_not_fatal() {
    let (dir, fs) = scratch();
    let root = dir.path().join("src");
    seed(&fs, &root, &[("here.dat", blob(1, 100))]);

    let sender = Sender::new(&fs, &root);
    let paths = vec!["here.dat".to_string(), "gone.dat".to_string()];
    let (bundle, taken, vanished) = sender.bundle(&paths, 1024 * 1024).unwrap();

    assert_eq!(taken, 2);
    assert_eq!(vanished, 1);
    assert_eq!(bundle.len(), 1);
    assert_eq!(bundle[0].0, "here.dat");
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

#[test]
fn a_block_map_covers_the_whole_file() {
    let content = blob(1, BLOCK * 3 + 512);
    let map = block_map(&content);
    assert_eq!(map.len(), 4, "the trailing partial block was dropped");

    // Identical content gives identical hashes; a changed byte does not.
    let mut changed = content.clone();
    changed[BLOCK + 10] ^= 0xFF;
    let map2 = block_map(&changed);
    assert_eq!(map[0], map2[0]);
    assert_ne!(map[1], map2[1], "the edited block hashed the same");
    assert_eq!(map[2], map2[2]);
    assert_eq!(map[3], map2[3]);
}

/// The claim: editing one block of a large file moves one block.
#[test]
fn only_the_changed_block_travels() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");

    let original = blob(7, BLOCK * 5 + 1234);
    let mut edited = original.clone();
    // Change something in the middle of block 3, and nowhere else.
    for b in edited.iter_mut().skip(BLOCK * 3 + 500).take(64) {
        *b ^= 0xFF;
    }

    seed(&fs, &dst, &[("big.bin", original.clone())]);
    seed(&fs, &src, &[("big.bin", edited.clone())]);

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);

    let want = sender.block_map_of("big.bin").unwrap();
    assert_eq!(want.len(), 6);

    let missing = receiver.missing_blocks("big.bin", &want).unwrap();
    assert_eq!(
        missing,
        vec![3],
        "moved {} blocks instead of one",
        missing.len()
    );

    let sent = sender.blocks("big.bin", &missing).unwrap();
    let moved: usize = sent.iter().map(|(_, b)| b.len()).sum();
    assert_eq!(moved, BLOCK, "sent {moved} bytes for a one-block edit");

    receiver.stage("big.bin", &sent).unwrap();
    assert!(
        receiver
            .finish("big.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );
    assert_eq!(fs.read(&dst.join("big.bin")).unwrap(), edited);
}

#[test]
fn a_file_the_receiver_lacks_needs_every_block() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    let content = blob(3, BLOCK * 2 + 10);
    seed(&fs, &src, &[("new.bin", content.clone())]);

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);

    let want = sender.block_map_of("new.bin").unwrap();
    let missing = receiver.missing_blocks("new.bin", &want).unwrap();
    assert_eq!(missing, vec![0, 1, 2]);

    let sent = sender.blocks("new.bin", &missing).unwrap();
    receiver.stage("new.bin", &sent).unwrap();
    assert!(
        receiver
            .finish("new.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );
    assert_eq!(fs.read(&dst.join("new.bin")).unwrap(), content);
}

#[test]
fn a_shrinking_file_reassembles_correctly() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");

    seed(&fs, &dst, &[("f.bin", blob(1, BLOCK * 4))]);
    // Same leading blocks, but shorter.
    let shorter = blob(1, BLOCK * 2);
    seed(&fs, &src, &[("f.bin", shorter.clone())]);

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);

    let want = sender.block_map_of("f.bin").unwrap();
    assert_eq!(want.len(), 2);
    let missing = receiver.missing_blocks("f.bin", &want).unwrap();
    assert!(missing.is_empty(), "unchanged leading blocks were re-sent");

    assert!(
        receiver
            .finish("f.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );
    assert_eq!(
        fs.read(&dst.join("f.bin")).unwrap(),
        shorter,
        "the file kept its old tail"
    );
}

/// Writing a file with a hole in it is far worse than admitting the transfer is
/// incomplete.
#[test]
fn an_incomplete_transfer_refuses_to_assemble() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    let content = blob(5, BLOCK * 3);
    seed(&fs, &src, &[("x.bin", content)]);

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);
    let want = sender.block_map_of("x.bin").unwrap();

    // Deliver only the first of three blocks.
    receiver
        .stage("x.bin", &sender.blocks("x.bin", &[0]).unwrap())
        .unwrap();
    assert!(
        !receiver
            .finish("x.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );
    assert!(
        !fs.exists(&dst.join("x.bin")),
        "an incomplete transfer produced a file anyway"
    );
}

// ---------------------------------------------------------------------------
// Resume
// ---------------------------------------------------------------------------

/// The claim: an interrupted transfer of a large file costs the blocks that were
/// in flight, not the ones that already arrived.
///
/// Before partial files existed, blocks were held in memory until the file was
/// complete, so a dropped connection threw away everything and the next attempt
/// started from zero. On a 12 MiB file over a lossy link that was the difference
/// between three sessions and sixteen.
#[test]
fn an_interrupted_transfer_resumes_where_it_stopped() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    let content = blob(9, BLOCK * 6);
    seed(&fs, &src, &[("big.bin", content.clone())]);

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);
    let want = sender.block_map_of("big.bin").unwrap();
    assert_eq!(want.len(), 6);

    // First attempt: four of six blocks arrive, then the connection dies.
    let first = receiver.missing_blocks("big.bin", &want).unwrap();
    assert_eq!(
        first.len(),
        6,
        "a file with nothing there needs every block"
    );
    receiver
        .stage("big.bin", &sender.blocks("big.bin", &first[..4]).unwrap())
        .unwrap();
    assert!(
        !receiver
            .finish("big.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap(),
        "an incomplete file was published"
    );

    // Second attempt, with no memory of the first.
    let second = Receiver::new(&fs, &dst);
    assert_eq!(
        second.missing_blocks("big.bin", &want).unwrap(),
        vec![4, 5],
        "the resumed transfer re-fetched blocks it already had"
    );
    assert_eq!(
        second.staged_bytes("big.bin", &want).unwrap(),
        (BLOCK * 4) as u64
    );

    second
        .stage("big.bin", &sender.blocks("big.bin", &[4, 5]).unwrap())
        .unwrap();
    assert!(
        second
            .finish("big.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );
    assert_eq!(fs.read(&dst.join("big.bin")).unwrap(), content);
}

/// A partial left over from an older version of the file must not be trusted.
///
/// It needs no expiry rule and no metadata: the blocks are hashed against the
/// map that is wanted *now*, so stale ones simply do not match.
#[test]
fn a_stale_partial_is_not_mistaken_for_progress() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    // Stage three blocks of one version.
    seed(&fs, &src, &[("f.bin", blob(1, BLOCK * 3))]);
    let old_sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);
    let old_want = old_sender.block_map_of("f.bin").unwrap();
    receiver
        .stage("f.bin", &old_sender.blocks("f.bin", &[0, 1, 2]).unwrap())
        .unwrap();
    assert_eq!(receiver.missing_blocks("f.bin", &old_want).unwrap(), vec![]);

    // The source is replaced wholesale. Every staged block is now wrong.
    seed(&fs, &src, &[("f.bin", blob(200, BLOCK * 3))]);
    let want = Sender::new(&fs, &src).block_map_of("f.bin").unwrap();
    assert_eq!(
        receiver.missing_blocks("f.bin", &want).unwrap(),
        vec![0, 1, 2],
        "stale staged blocks were counted as progress"
    );
    assert_eq!(receiver.staged_bytes("f.bin", &want).unwrap(), 0);
}

/// A partial staged for a longer version of the file, then finished for a
/// shorter one.
///
/// The live case: a debug build rewrote a 336 MB .pdb as a 335 MB one while the
/// old version was half across. Every block but the last matched; the last,
/// read back from a partial that still ran on past the new end, came out a whole
/// block long, never matched, and was fetched again every session for hours.
#[test]
fn a_partial_from_a_longer_version_is_cut_to_the_new_end() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    let old = blob(1, BLOCK * 3);
    seed(&fs, &src, &[("app.pdb", old.clone())]);
    let receiver = Receiver::new(&fs, &dst);
    receiver
        .stage("app.pdb", &Sender::new(&fs, &src).blocks("app.pdb", &[0, 1, 2]).unwrap())
        .unwrap();

    // Rebuilt shorter: the same first two blocks, and a tail that is the start
    // of the old third block — so only the length tells them apart.
    let new = old[..BLOCK * 2 + 45_056].to_vec();
    seed(&fs, &src, &[("app.pdb", new.clone())]);
    let sender = Sender::new(&fs, &src);
    let want = sender.block_map_of("app.pdb").unwrap();
    let missing = receiver.missing_blocks("app.pdb", &want).unwrap();
    assert_eq!(missing, vec![2], "only the new, shorter tail is needed");

    receiver
        .stage("app.pdb", &sender.blocks("app.pdb", &missing).unwrap())
        .unwrap();
    assert_eq!(receiver.missing_blocks("app.pdb", &want).unwrap(), vec![]);
    assert!(
        receiver
            .finish("app.pdb", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap(),
        "the tail that just arrived was not recognised"
    );
    assert_eq!(fs.read(&dst.join("app.pdb")).unwrap(), new);
}

/// The memory claim, made observable: a large file goes end to end without any
/// single read exceeding one block.
///
/// The target is a folder of 100 GB with individual files far larger than the
/// 300 MiB the whole process is allowed. Reading a file whole to hash it, to
/// serve it, or to rebuild it each looked harmless on a small corpus and each
/// would have been an allocation the size of the file.
#[test]
fn a_large_file_moves_without_ever_being_held_whole() {
    let dir = tempfile::tempdir().unwrap();
    let fs = Watched::new();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    // Eight blocks — comfortably more than anything that could be a coincidence.
    let content = blob(11, BLOCK * 8);
    {
        let ap = Applier::flat(&fs, &src, 4);
        fs.create_dir_all(&src).unwrap();
        ap.write_batch(&[FileSpec::new("huge.bin", content.clone())])
            .unwrap();
    }

    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);

    // Everything a real transfer does to a large file, in order.
    let want = sender.block_map_of("huge.bin").unwrap();
    let missing = receiver.missing_blocks("huge.bin", &want).unwrap();
    for index in &missing {
        receiver
            .stage("huge.bin", &sender.blocks("huge.bin", &[*index]).unwrap())
            .unwrap();
    }
    assert!(
        receiver
            .finish("huge.bin", &want, &Applier::flat(&fs, &dst, 1))
            .unwrap()
    );

    // Read before verifying, because verifying reads the file whole and would
    // otherwise be the number this measures.
    let largest = fs.largest();
    assert!(
        largest >= BLOCK,
        "the largest read was {largest} bytes — the test never reached the block path"
    );
    assert_eq!(
        largest, BLOCK,
        "a read returned {largest} bytes for a {}-byte block size — something is \
         reading the file whole",
        BLOCK
    );

    // Correctness last, using std::fs so it stays out of the measurement above.
    assert_eq!(std::fs::read(dst.join("huge.bin")).unwrap(), content);
}

/// Partials live in the control directory, which is never synced. If they landed
/// in the folder itself every peer would receive half-written files.
#[test]
fn partials_stay_out_of_the_synced_folder() {
    let (dir, fs) = scratch();
    let src = dir.path().join("src");
    let dst = dir.path().join("dst");
    fs.create_dir_all(&dst).unwrap();

    seed(&fs, &src, &[("deep/nested/f.bin", blob(4, BLOCK * 2))]);
    let sender = Sender::new(&fs, &src);
    let receiver = Receiver::new(&fs, &dst);
    receiver
        .stage(
            "deep/nested/f.bin",
            &sender.blocks("deep/nested/f.bin", &[0]).unwrap(),
        )
        .unwrap();

    let staged: Vec<String> = syncapp_core::walk::walk(&dst, 0).map(|e| e.path).collect();
    assert!(
        staged.is_empty(),
        "a partial transfer showed up in the folder: {staged:?}"
    );
    assert!(dst.join(syncapp_core::CONTROL_DIR).join("partial").exists());
}
