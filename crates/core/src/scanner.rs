//! Turning a directory tree into index entries.
//!
//! The walk itself is pluggable: this takes an iterator of [`ScanEntry`] and a
//! hashing closure, so the decision logic — rehash or skip, commit or continue,
//! and what counts as an error — is testable without touching a real
//! filesystem. [`crate::walk`] supplies the real one.
//!
//! Three things here come straight out of Phase 0.
//!
//! **Never rehash without evidence.** Reading a cold small file costs ~190 µs
//! against ~0.9 µs to stat it (§3). The size/mtime/file-id tuple is trusted, and
//! a periodic full rehash is deliberately not done — that stop-the-world rescan
//! is most of why the tool this replaces feels like it is always busy.
//!
//! **`NotFound` is routine.** Around 0.25% of what a walk lists is gone before
//! the hasher opens it, and that was with one background writer rather than a
//! user (§3). Treating it as an error means hundreds of spurious failures per
//! pass on any live folder; worse, an implementer who then adds a retry has
//! built a loop that fights the user. Drop the entry — the change feed will
//! deliver the deletion.
//!
//! **Deletions are found by generation, not by diffing.** See
//! [`crate::index::Index::sweep_stale`].

use crate::index::{ContentHash, FileId, FileMeta, FolderId, Index, Ingest, Result};
use crate::net::PeerId;
use crate::versions::VersionVector;

/// One file, as the walk found it. Contents are not read at this point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEntry {
    /// Relative to the folder root, `/`-separated.
    pub path: String,
    pub size: u64,
    pub mtime_ns: i64,
    /// Inode on Unix. **Zero on Windows**, where the walk cannot get a file
    /// reference number without opening a handle per file — ~100 µs each, or
    /// 200 seconds across the corpus. There it arrives from the USN journal
    /// instead, which carries it natively. [`FileMeta::looks_unchanged`]
    /// tolerates a zero on either side.
    pub file_id: FileId,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    pub seen: u64,
    /// Stat matched the index; contents were not read.
    pub unchanged: u64,
    /// Contents were read and hashed.
    pub hashed: u64,
    /// Listed by the walk, gone before it could be opened. Routine.
    pub vanished: u64,
    /// Anything else the hasher reported.
    pub errors: u64,
    /// Tombstoned by the sweep because no scan of this generation saw them.
    pub deleted: u64,
    /// In the index, not listed by the walk, and the disk would not say
    /// whether they are there. Left as they were: not being able to look is
    /// not a deletion.
    pub unreachable: u64,
    /// Hashed, and found to differ from content the index already held — a real
    /// local edit, and the only thing that bumps a version vector. Always at
    /// most [`ScanStats::hashed`]; the gap is files that were touched without
    /// changing, and files seen for the first time.
    pub edited: u64,
    /// Interrupted receives finished rather than mistaken for local edits — the
    /// bytes on disk matched a hash a session had declared before writing them,
    /// so the peer's history was adopted and nothing was bumped. Normally zero;
    /// a non-zero count means a receive was killed part-way.
    pub adopted: u64,
    pub bytes_hashed: u64,
}

impl ScanStats {
    /// Share of listed files that disappeared mid-scan. Phase 0 saw 0.23–0.27%
    /// against a background writer; a much larger number means something is
    /// deleting in bulk, not that the scanner is broken.
    pub fn vanished_ratio(&self) -> f64 {
        if self.seen == 0 {
            0.0
        } else {
            self.vanished as f64 / self.seen as f64
        }
    }
}

/// One chunk of entries, with what the index already knew about them and which
/// of them therefore need reading.
struct Prepared {
    entries: Vec<ScanEntry>,
    priors: Vec<Option<FileMeta>>,
    /// Histories, one per entry, read alongside the metas so the write side does
    /// not need a second pass over the index.
    histories: Vec<VersionVector>,
    /// What a session said it was about to write here, if anything. Read only
    /// when the folder has any at all — see [`IndexSide::intents_present`].
    intents: Vec<Option<crate::index::Intent>>,
    needs: Vec<usize>,
}

/// Hashes everything a chunk decided it needed, across every core.
///
/// Returns one slot per entry: `None` where the index was trusted and the file
/// was never opened.
fn hash_chunk<H>(p: &Prepared, hash: &H) -> Vec<Option<std::io::Result<ContentHash>>>
where
    H: Fn(&ScanEntry) -> std::io::Result<ContentHash> + Sync,
{
    use rayon::prelude::*;
    let done: Vec<(usize, std::io::Result<ContentHash>)> = p
        .needs
        .par_iter()
        .map(|&i| (i, hash(&p.entries[i])))
        .collect();
    let mut out: Vec<Option<std::io::Result<ContentHash>>> =
        (0..p.entries.len()).map(|_| None).collect();
    for (i, r) in done {
        out[i] = Some(r);
    }
    out
}

/// Drives chunks through decide → hash → write, overlapping the index work of
/// neighbouring chunks with the hashing of the current one.
fn run_pipeline<I, H>(side: &mut IndexSide<'_>, mut it: I, hash: &H, chunk: usize) -> Result<()>
where
    I: Iterator<Item = ScanEntry> + Send,
    H: Fn(&ScanEntry) -> std::io::Result<ContentHash> + Sync,
{
    let mut cur = side.prepare(&mut it, chunk)?;
    // Hashed, not yet written. Held back one iteration so its write can overlap
    // the next chunk's hashing.
    let mut ready: Option<(Prepared, Vec<Option<std::io::Result<ContentHash>>>)> = None;

    while let Some(c) = cur.take() {
        let (hashes, next) = rayon::join(
            || hash_chunk(&c, hash),
            || -> Result<Option<Prepared>> {
                if let Some((p, r)) = ready.take() {
                    side.write(&p, r)?;
                }
                side.prepare(&mut it, chunk)
            },
        );
        cur = next?;
        ready = Some((c, hashes));
    }
    if let Some((p, r)) = ready.take() {
        side.write(&p, r)?;
    }
    Ok(())
}

/// Everything that touches the index. Kept together so it can be handed to one
/// half of a [`rayon::join`] while the other half hashes.
struct IndexSide<'a> {
    index: &'a Index,
    device: PeerId,
    /// An `Option` so a full batch can be committed and released *before* the
    /// next one is opened. redb allows a single writer, so `begin_write` blocks
    /// until the outstanding transaction ends — opening the next one first
    /// deadlocks against a transaction only this thread can close.
    ing: Option<Ingest>,
    folder: FolderId,
    generation: u64,
    batch: usize,
    staged: usize,
    /// Whether the folder holds any write intent at all, asked once per scan.
    /// False on every ordinary run, and then the per-path lookup never happens:
    /// that lookup is the 22 µs-apiece cost the whole prepare/write split exists
    /// to avoid.
    intents_present: bool,
    st: ScanStats,
}

impl IndexSide<'_> {
    fn ing(&self) -> &Ingest {
        self.ing
            .as_ref()
            .expect("ingest is open for the whole scan")
    }

    fn ing_mut(&mut self) -> &mut Ingest {
        self.ing
            .as_mut()
            .expect("ingest is open for the whole scan")
    }

    /// Commits the current batch and starts the next. Order matters — see the
    /// note on the field.
    fn roll(&mut self) -> Result<()> {
        if let Some(full) = self.ing.take() {
            full.commit()?;
        }
        self.ing = Some(self.index.ingest()?);
        self.staged = 0;
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if let Some(full) = self.ing.take() {
            full.commit()?;
        }
        Ok(())
    }
    /// Pulls the next chunk from the walk and looks each entry up.
    ///
    /// The lookups go through the batch's own transaction: [`Index::get`] would
    /// open a fresh read transaction per file, measured at 22 µs, which is 44
    /// seconds across a 2M-file corpus.
    fn prepare<I>(&self, it: &mut I, n: usize) -> Result<Option<Prepared>>
    where
        I: Iterator<Item = ScanEntry>,
    {
        let mut entries: Vec<ScanEntry> = Vec::with_capacity(n);
        for e in it.by_ref().take(n) {
            entries.push(e);
        }
        if entries.is_empty() {
            return Ok(None);
        }

        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        let priors = self.ing().get_many(self.folder, &paths)?;
        let histories = self.ing().get_versions_many(self.folder, &paths)?;
        let intents = if self.intents_present {
            self.ing().get_intents_many(self.folder, &paths)?
        } else {
            vec![None; entries.len()]
        };
        drop(paths);
        let needs: Vec<usize> = (0..entries.len())
            .filter(|&i| {
                !priors[i].is_some_and(|m| {
                    m.looks_unchanged(entries[i].size, entries[i].mtime_ns, entries[i].file_id)
                })
            })
            .collect();

        Ok(Some(Prepared {
            entries,
            priors,
            histories,
            intents,
            needs,
        }))
    }

    fn write(
        &mut self,
        p: &Prepared,
        mut results: Vec<Option<std::io::Result<ContentHash>>>,
    ) -> Result<()> {
        self.st.seen += p.entries.len() as u64;
        // Collected and written through one set of table handles — see
        // Ingest::put_many.
        let mut batch: Vec<(&str, FileMeta)> = Vec::with_capacity(p.entries.len());
        let mut histories: Vec<(&str, VersionVector)> = Vec::new();
        let mut cleared: Vec<&str> = Vec::new();

        for (i, e) in p.entries.iter().enumerate() {
            let (content_hash, version) = match results[i].take() {
                // Stat matched; contents were never read.
                None => {
                    self.st.unchanged += 1;
                    let m = p.priors[i].expect("unchanged implies a prior entry");
                    (m.content_hash, m.version)
                }
                Some(Ok(h)) => {
                    self.st.hashed += 1;
                    self.st.bytes_hashed += e.size;
                    (h, p.priors[i].map(|m| m.version + 1).unwrap_or(1))
                }
                Some(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    // Gone between the walk listing it and us opening it. Leave
                    // it stale so the sweep removes it, and say nothing: the
                    // change feed reports the deletion.
                    self.st.vanished += 1;
                    continue;
                }
                Some(Err(_)) => {
                    self.st.errors += 1;
                    // Deliberately restamped, not swept: an unreadable file is
                    // not a deleted one, and dropping the entry would make the
                    // next scan treat it as new.
                    if let Some(m) = p.priors[i] {
                        batch.push((
                            e.path.as_str(),
                            FileMeta {
                                generation: self.generation,
                                ..m
                            },
                        ));
                    }
                    continue;
                }
            };

            // Three rules, and only the first is obvious.
            //
            // **An interrupted receive is not local work.** A session declares
            // what it is about to write before it writes it, so bytes on disk
            // that hash to exactly what a peer said it was sending are that
            // peer's, however the index still describes them. Finishing the
            // receive — adopting the declared history — is the only reading
            // that does not invent an edit nobody made. Without this, a daemon
            // killed mid-write (`taskkill /F`, a power cut, an abandoned
            // session) left a counter that nothing could ever rewrite and
            // reconciliation could never see, until the peer's next real edit
            // turned it into a coin-flip conflict. See [`crate::index::Intent`].
            //
            // Otherwise the bump keys on the **content**, not the stat tuple. A
            // file whose mtime moved but whose bytes did not has not been
            // edited, and recording an edit would manufacture a conflict out of
            // a touch. It is also what stops a file this peer just *received*
            // and recorded from looking locally edited.
            //
            // A file seen for the **first time** is not an edit either, and this
            // one cost a test to find. Bumping on first sight gives two peers
            // holding the identical file two different histories — and
            // reconciliation never notices, because it compares content and the
            // content agrees. The histories sit there looking concurrent until
            // somebody makes a real edit, and that edit is then reported as a
            // conflict with a file nobody touched. Nobody knows where a file
            // came from the first time it is seen, so the honest history is an
            // empty one.
            //
            // A file back at a tombstoned path is an edit whatever its bytes.
            // The tombstone remembers the hash it removed so a peer can honour
            // that deletion against exactly those bytes — and a revival with the
            // same bytes that did not outrank the tombstone was honoured
            // straight back into the trash. Measured live: ten thousand files
            // restored on one machine, and that machine agreeing to delete them
            // all again on the other's echo of its own deletion, stopped only by
            // the guard.
            //
            // Keyed on the bound `content_hash` rather than inside the hashed
            // arm, so the case where the hash was recorded but the history was
            // not is settled without reading the file at all: `looks_unchanged`
            // short-circuits, and the intent still matches.
            let supplied = p.intents[i]
                .as_ref()
                .is_some_and(|it| it.claim == crate::index::Claim::Live(content_hash));
            if supplied {
                let it = p.intents[i].as_ref().expect("checked on the line above");
                // Merge rather than replace: for a plain take ours is strictly
                // older, so the merge *is* theirs, and for a conflict the peer
                // resolved, the merged vector already contains ours.
                let mut vv = p.histories[i].clone();
                vv.merge(&it.version);
                vv.set_parent(it.version.parent().copied());
                histories.push((e.path.as_str(), vv));
                cleared.push(e.path.as_str());
                self.st.adopted += 1;
            } else if let Some(prior) =
                p.priors[i].filter(|m| m.is_deleted() || m.content_hash != content_hash)
            {
                self.st.edited += 1;
                let mut vv = p.histories[i].clone();
                vv.bump_over(self.device, &prior.content_hash);
                // A file back at a tombstoned path was made from nothing either
                // side holds — not from the bytes the tombstone remembers — so
                // it stands as its own parent. Claiming the deleted bytes made
                // it read as an edit of them, and a restoration of those bytes
                // elsewhere lost to it with no conflict. Its own bytes are
                // also what marks it as a revival: no edit is recorded that
                // leaves the bytes as they were, so a parent equal to the
                // content is only ever this. See `Session::decide`, where a
                // revival is never taken for a stale copy of what the other
                // side deleted.
                if prior.is_deleted() {
                    vv.set_parent(Some(content_hash));
                }
                histories.push((e.path.as_str(), vv));
            }

            batch.push((
                e.path.as_str(),
                FileMeta {
                    size: e.size,
                    mtime_ns: e.mtime_ns,
                    file_id: e.file_id,
                    content_hash,
                    version,
                    generation: self.generation,
                    // A path the walk found is a live file, whatever the index
                    // used to say. This is what un-deletes a re-created file.
                    flags: 0,
                },
            ));
        }

        let folder = self.folder;
        let written = batch.len();
        self.ing_mut().put_many(folder, &batch)?;
        self.ing_mut().put_versions_many(folder, &histories)?;
        // Same transaction as the rows they finished: both or neither.
        self.ing_mut().clear_intents_many(folder, &cleared)?;
        self.staged += written;

        if self.staged >= self.batch {
            self.roll()?;
        }
        Ok(())
    }
}

pub struct Scanner<'a> {
    index: &'a Index,
    folder: FolderId,
    batch: usize,
    device: PeerId,
    /// User rules from the folder's `.syncignore`, if it has one. Matching
    /// paths never enter the index — same treatment, and for the same
    /// reasons, as [`crate::versions::is_regenerable`], but user-defined.
    rules: Option<std::sync::Arc<crate::ignore_rules::IgnoreRules>>,
}

impl<'a> Scanner<'a> {
    pub fn new(index: &'a Index, folder: FolderId) -> Self {
        Self {
            index,
            folder,
            batch: crate::index::DEFAULT_INGEST_BATCH,
            device: PeerId([0u8; 32]),
            rules: None,
        }
    }

    /// The folder's `.syncignore` rules, when it has any.
    pub fn rules(
        mut self,
        rules: Option<std::sync::Arc<crate::ignore_rules::IgnoreRules>>,
    ) -> Self {
        self.rules = rules;
        self
    }

    fn ignored(&self, rel: &str) -> bool {
        self.rules.as_ref().is_some_and(|r| r.matches(rel))
    }

    /// Whose edits these are.
    ///
    /// Defaults to the all-zero id, which is honest rather than convenient: a
    /// folder scanned without one records every edit as coming from the same
    /// unnamed device, so two peers that both do it cannot tell their edits
    /// apart and every genuine conflict looks like an ordinary ordering. Any
    /// scanner that will ever talk to a peer must set this.
    pub fn device(mut self, id: PeerId) -> Self {
        self.device = id;
        self
    }

    /// Entries per write transaction. Fewer, larger commits are strictly better
    /// — see [`crate::index::DEFAULT_INGEST_BATCH`].
    pub fn batch(mut self, n: usize) -> Self {
        self.batch = n.max(1);
        self
    }

    /// Scans, then sweeps whatever this generation did not see.
    ///
    /// `hash` is called only for files whose stat tuple moved, and is called
    /// **in parallel** across a chunk: Phase 0 measured cold hashing at 5 254
    /// files/sec across sixteen threads, and doing it serially would make the
    /// scan an order of magnitude slower than the drive allows. It may return
    /// `NotFound`, which is counted and skipped rather than propagated.
    ///
    /// # The pipeline
    ///
    /// A chunk passes through three stages — read the index to decide what
    /// moved, hash what did, write the results back. The first version ran them
    /// in that order and paid for all three: 3 195 files/sec against Phase 0's
    /// 5 254 for hashing alone, so the index was costing ~120 µs per file on top
    /// of the I/O rather than hiding behind it.
    ///
    /// So the index stages of the *neighbouring* chunks run alongside the
    /// hashing of the current one:
    ///
    /// ```text
    ///   hash chunk N        ──────────────────►
    ///   write chunk N-1, read chunk N+1  ─────►
    /// ```
    ///
    /// Hashing is the long pole on a cold scan, so the index work disappears
    /// underneath it. On a warm scan almost nothing needs hashing and the index
    /// side dominates — which is fine, because then there is no I/O to hide
    /// behind and the work is genuinely all there is.
    ///
    /// Moving the index side to a dedicated thread was tried and was **worse**:
    /// no change to the cold scan (432 s against 428 s) and nearly twice as slow
    /// warm (148 s against 83 s), where there is no hashing to overlap and the
    /// per-chunk handoff is pure cost. The theory it was testing — that
    /// `hash_chunk` saturates the rayon pool and starves `join`'s second closure
    /// — did not survive the measurement. `join` overlaps well enough; what
    /// remained was the raw per-file cost of the index operations, which is why
    /// reads and writes now go through [`crate::index::Ingest::get_many`] and
    /// [`crate::index::Ingest::put_many`].
    ///
    /// Whatever `entries` leaves out is taken to be gone. For a real folder
    /// that is not a safe thing to assume, and [`Scanner::scan_folder`] is the
    /// one to call.
    pub fn scan<I, H>(&self, entries: I, hash: H) -> Result<ScanStats>
    where
        I: IntoIterator<Item = ScanEntry>,
        // The walk is pulled from the index half of the pipeline, which runs on
        // the other side of a `rayon::join`.
        I::IntoIter: Send,
        H: Fn(&ScanEntry) -> std::io::Result<ContentHash> + Sync,
    {
        self.scan_against(entries, hash, None)
    }

    /// Walks the folder at `root` and brings the index in line with it.
    ///
    /// [`Scanner::scan`] over a real walk, with the one check that needs the
    /// disk: nothing is recorded as deleted because the walk did not mention
    /// it, only because the disk was asked about that very path and said it is
    /// not there. A folder that cannot be read at all is an error, and leaves
    /// the index alone.
    pub fn scan_folder(&self, root: &std::path::Path) -> Result<ScanStats> {
        if !crate::walk::folder_is_there(root) {
            return Err(crate::index::Error::Unreachable(root.display().to_string()));
        }
        let mut walk = crate::walk::walk_with(root, 0, self.rules.clone());
        let stats = std::sync::Arc::clone(&walk.stats);
        let st = self.scan_against(
            walk.by_ref(),
            |e| crate::walk::hash_file(root, e),
            Some(root),
        )?;
        // Temporaries of writes that were cut off. An hour old, so not one
        // that is being written this moment.
        for left in stats
            .leftovers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let old = std::fs::metadata(left)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > std::time::Duration::from_secs(3600));
            if old {
                let _ = std::fs::remove_file(left);
            }
        }
        Ok(st)
    }

    fn scan_against<I, H>(
        &self,
        entries: I,
        hash: H,
        root: Option<&std::path::Path>,
    ) -> Result<ScanStats>
    where
        I: IntoIterator<Item = ScanEntry>,
        I::IntoIter: Send,
        H: Fn(&ScanEntry) -> std::io::Result<ContentHash> + Sync,
    {
        // Large enough to keep every core busy, small enough that two chunks in
        // flight are not themselves the memory problem the index exists to
        // avoid.
        const CHUNK: usize = 1024;

        // Rules first, sweep later: every matching entry still in the index
        // is *forgotten* — removed without a tombstone — before the walk's
        // absence of it can look like a deletion. This is what makes turning
        // a rule on over a live folder safe: nothing about it propagates.
        //
        // Caches the same way, whether or not there are rules: the walk's
        // entries for them are dropped below, so a row for one would look
        // stale for ever.
        self.index.forget_matching(self.folder, |p| {
            crate::versions::is_regenerable(p) || self.ignored(p)
        })?;

        let generation = self.index.next_generation(self.folder)?;
        let mut side = self.side(generation)?;
        // Machine-generated caches never enter the index — not indexed, not
        // offered, not fetched, each machine keeps its own. Filtered before
        // hashing, so a walk over a big `__pycache__` costs a name check per
        // file rather than a read. See [`crate::versions::is_regenerable`] for
        // why syncing them cannot ever converge.
        run_pipeline(
            &mut side,
            entries
                .into_iter()
                .filter(|e| !crate::versions::is_regenerable(&e.path) && !self.ignored(&e.path)),
            &hash,
            CHUNK,
        )?;
        side.finish()?;

        let mut st = side.st;
        let Some(root) = root else {
            st.deleted = self
                .index
                .sweep_stale(self.folder, generation, self.device)?;
            return Ok(st);
        };

        let mut looker = crate::walk::Looker::new(root);
        let mut there: Vec<ScanEntry> = Vec::new();
        let mut unreachable = 0u64;
        st.deleted = self.index.sweep_stale_where(
            self.folder,
            generation,
            self.device,
            |path| match looker.look(path) {
                // Every path in an unplugged drive is "not found" too, and it
                // can be unplugged halfway through a scan.
                crate::walk::Look::Gone if !crate::walk::folder_is_there(root) => {
                    Err(crate::index::Error::Unreachable(root.display().to_string()))
                }
                crate::walk::Look::Gone => Ok(true),
                crate::walk::Look::File(e) => {
                    there.push(e);
                    Ok(false)
                }
                crate::walk::Look::Unknown => {
                    unreachable += 1;
                    Ok(false)
                }
            },
        )?;
        st.unreachable = unreachable;
        // There after all, so scanned like the rest: read if the stat moved,
        // and stamped as seen.
        if !there.is_empty() {
            let mut side = self.side(generation)?;
            run_pipeline(&mut side, there.into_iter(), &hash, CHUNK)?;
            side.finish()?;
            st.seen += side.st.seen;
            st.unchanged += side.st.unchanged;
            st.hashed += side.st.hashed;
            st.vanished += side.st.vanished;
            st.errors += side.st.errors;
            st.edited += side.st.edited;
            st.adopted += side.st.adopted;
            st.bytes_hashed += side.st.bytes_hashed;
        }
        Ok(st)
    }

    /// Applies a watcher's dirty set without walking the tree.
    ///
    /// `present` is the dirty paths that still exist, already stat-ed; `gone` is
    /// the ones that do not. Splitting it that way keeps the filesystem out of
    /// here, the same as [`Scanner::scan`].
    ///
    /// **No sweep, and no new generation.** Entries are stamped with the
    /// generation the last full scan used, because bumping it would make every
    /// file this update did not touch look stale and the next sweep would empty
    /// the folder.
    pub fn apply_changes<I, H>(&self, present: I, gone: &[String], hash: H) -> Result<ScanStats>
    where
        I: IntoIterator<Item = ScanEntry>,
        I::IntoIter: Send,
        H: Fn(&ScanEntry) -> std::io::Result<ContentHash> + Sync,
    {
        const CHUNK: usize = 1024;

        // The engine's own directory is not part of the folder, and whoever
        // calls this does not necessarily know that. A full scan prunes it
        // before descending (see [`crate::walk::walk`]); this path is *handed*
        // paths, and a change feed reports every write the daemon itself makes —
        // into the trash, into partials, into the conflict quarantine.
        //
        // Filtered here rather than in the caller because there is no caller for
        // whom the answer differs, and the one that forgot produced 1 446 such
        // entries on a live folder: the quarantine copies among them synced to
        // the peer and landed in its quarantine, which is the exact outcome
        // keeping conflicts outside the folder exists to prevent.
        let gone: Vec<String> = gone
            .iter()
            .filter(|p| {
                !crate::walk::is_control_path(p)
                    && !crate::versions::is_regenerable(p)
                    // An ignored path that vanished is not a deletion — it was
                    // never the engine's to report. Without this, deleting a
                    // local `.git` branch file would tombstone it and reach
                    // into every peer's `.git`.
                    && !self.ignored(p)
            })
            .cloned()
            .collect();
        let gone = &gone[..];

        let generation = self.index.current_generation(self.folder)?;
        let mut side = self.side(generation)?;

        // A tombstone rather than a removal, for the same reason the sweep
        // writes one: a removed row makes this peer look like one that never had
        // the file, and the deletion would never reach anybody.
        let now = crate::index::now_ns();
        for path in gone {
            let folder = self.folder;
            let device = self.device;
            // What the deletion removed, from the index: the disk cannot be
            // asked, the file being gone is the whole event.
            let Some(prior) = side.ing().get(folder, path)? else {
                continue; // never indexed: not a deletion, feed noise
            };
            if prior.is_deleted() {
                continue; // already a tombstone; re-stamping would bump forever
            }
            // The same rule as a write: a deletion this daemon carried out on a
            // peer's instruction and did not live to record is not a local
            // deletion, and bumping for it would invent a decision nobody made.
            let intents = side.ing().get_intents_many(folder, &[path.as_str()])?;
            let finishing = intents
                .into_iter()
                .next()
                .flatten()
                .filter(|it| it.claim.is_deleted());
            let mut vv = side.ing().get_version(folder, path)?;
            match &finishing {
                Some(it) => vv.merge(&it.version),
                None => vv.bump_over(device, &prior.content_hash),
            }
            side.ing_mut()
                .tombstone(folder, path, now, generation, prior.content_hash, &vv)?;
            if finishing.is_some() {
                side.ing_mut()
                    .clear_intents_many(folder, &[path.as_str()])?;
            }
            side.st.deleted += 1;
        }

        run_pipeline(
            &mut side,
            present.into_iter().filter(|e| {
                !crate::walk::is_control_path(&e.path)
                    && !crate::versions::is_regenerable(&e.path)
                    && !self.ignored(&e.path)
            }),
            &hash,
            CHUNK,
        )?;
        side.finish()?;
        Ok(side.st)
    }

    fn side(&self, generation: u64) -> Result<IndexSide<'_>> {
        Ok(IndexSide {
            index: self.index,
            device: self.device,
            ing: Some(self.index.ingest()?),
            folder: self.folder,
            generation,
            batch: self.batch,
            staged: 0,
            intents_present: self.index.has_intents(self.folder)?,
            st: ScanStats::default(),
        })
    }
}
