//! Writing a batch of files durably, and recovering from a crash mid-write.
//!
//! The sequence is the one Phase 0 measured (§4b):
//!
//! ```text
//! write tmp → flush each → ONE barrier → close → rename each → sync_dir → commit
//! ```
//!
//! Each step is load-bearing:
//!
//! * **One barrier per batch, not per file.** On APFS a per-file device barrier
//!   costs 64× — 51 minutes against 1 minute per million files, for the same
//!   guarantee at the point the index commits.
//! * **Close before renaming.** Windows refuses to rename a file with an open
//!   handle unless it was opened `FILE_SHARE_DELETE`, which ordinary creation is
//!   not.
//! * **`sync_dir` before committing.** The contents are durable by then; this is
//!   what makes the *names* durable. It costs 0.4% and skipping it can leave a
//!   fully written file that nothing can open.
//! * **Commit last.** Everything above is already durable, so the commit can
//!   never claim something that is not there — unless the device lied, which
//!   §4c checked separately by cutting the power for real.
//!
//! The journal here stands in for the index. It is replaced atomically, which
//! is what an index commit will do too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::fs::{Error, FileHandle, FileSystem, Result};

pub const DATA_DIR: &str = "data";
pub const JOURNAL: &str = "journal";
pub const JOURNAL_TMP: &str = "journal.tmp";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    pub name: String,
    pub content: Vec<u8>,
}

impl FileSpec {
    pub fn new(name: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            content: content.into(),
        }
    }
}

fn hash_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// What the journal claims: name → content hash.
pub type Claims = BTreeMap<String, String>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Files the journal claims and that came back exactly as claimed.
    pub verified: usize,
    /// Claimed but absent. An over-claim: the index asserted something the disk
    /// does not have.
    pub missing: Vec<String>,
    /// Claimed but with different content. Also an over-claim, and the worse
    /// kind — the name is there so nothing looks wrong.
    pub corrupt: Vec<String>,
    /// Temporaries left by an interrupted batch, removed by recovery.
    pub swept: usize,
}

impl Recovery {
    /// True when the journal did not claim anything it could not prove.
    pub fn is_consistent(&self) -> bool {
        self.missing.is_empty() && self.corrupt.is_empty()
    }
}

pub struct Applier<'a, F: FileSystem> {
    fs: &'a F,
    root: PathBuf,
    data: PathBuf,
    batch: usize,
}

impl<'a, F: FileSystem> Applier<'a, F> {
    /// Files land in `root/data`, with the journal beside it in `root`. This is
    /// the shape the crash sweep uses, where keeping the two apart makes it
    /// obvious which is being checked.
    pub fn new(fs: &'a F, root: impl Into<PathBuf>, batch: usize) -> Self {
        let root = root.into();
        Self {
            fs,
            data: root.join(DATA_DIR),
            root,
            batch: batch.max(1),
        }
    }

    /// Files land directly in `root`. This is a real synced folder, where there
    /// is no room for a wrapper directory.
    pub fn flat(fs: &'a F, root: impl Into<PathBuf>, batch: usize) -> Self {
        let root = root.into();
        Self {
            fs,
            data: root.clone(),
            root,
            batch: batch.max(1),
        }
    }

    pub fn data_dir(&self) -> PathBuf {
        self.data.clone()
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(JOURNAL)
    }

    pub fn init(&self) -> Result<()> {
        self.fs.create_dir_all(&self.root)?;
        self.fs.create_dir_all(&self.data_dir())?;
        Ok(())
    }

    /// Reads what the journal claims. A torn final line is expected — the power
    /// can go out mid-append — and is simply not a claim.
    pub fn claims(&self) -> Result<Claims> {
        let mut out = Claims::new();
        let raw = match self.fs.read(&self.journal_path()) {
            Ok(r) => r,
            Err(e) if e.is_not_found() => return Ok(out),
            Err(e) => return Err(e),
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            if let Some((hash, name)) = line.split_once(' ')
                && hash.len() == 64
                && !name.is_empty()
            {
                out.insert(name.to_string(), hash.to_string());
            }
        }
        Ok(out)
    }

    /// Replaces the journal atomically: write a temporary, make it durable,
    /// rename over the old one, then make the *name* durable. Exactly what an
    /// index commit has to do.
    fn commit(&self, claims: &Claims) -> Result<()> {
        let mut body = String::new();
        for (name, hash) in claims {
            body.push_str(hash);
            body.push(' ');
            body.push_str(name);
            body.push('\n');
        }

        let tmp = self.root.join(JOURNAL_TMP);
        let mut h = self.fs.create(&tmp)?;
        self.fs.write_all(&mut h, body.as_bytes())?;
        self.fs.flush_file(&h)?;
        self.fs.barrier(&h)?;
        self.fs.close(h)?;
        self.fs.rename(&tmp, &self.journal_path())?;
        self.fs.sync_dir(&self.root)?;
        Ok(())
    }

    /// Writes one batch durably and returns once every file is on stable
    /// storage **and** visible under its final name.
    ///
    /// This is the primitive the whole durability argument rests on, and it is
    /// deliberately the same code whether the caller commits a journal
    /// afterwards (as the crash sweep does) or a real index. Nothing here
    /// claims anything: the caller records what landed, after this returns.
    ///
    /// Each step is load-bearing:
    ///
    /// * **One barrier per batch, not per file.** On APFS a per-file device
    ///   barrier costs 64× — 51 minutes against 1 minute per million files,
    ///   for the same guarantee at the point an index commits.
    /// * **Close before renaming.** Windows will not rename a file with an open
    ///   handle unless it was opened `FILE_SHARE_DELETE`, which creation is not.
    /// * **One live handle, not a batch of them.** `F_FULLFSYNC` commits the
    ///   device rather than the file, so one descriptor speaks for the batch —
    ///   and holding 256 across 8 threads would exceed the macOS limit outright.
    /// * **`sync_dir` last.** Contents are durable by then; this is what makes
    ///   the *names* durable, and it costs 0.4%.
    pub fn write_batch(&self, chunk: &[FileSpec]) -> Result<()> {
        match self.write_each(chunk)?.into_iter().next() {
            Some((_, e)) => Err(e),
            None => Ok(()),
        }
    }

    /// [`Applier::write_batch`] for files that have nothing to do with each
    /// other: the ones that could not be written are returned, by position and
    /// with the reason, and the rest are in place.
    ///
    /// A synced folder is one people work in, so on any given pass some file
    /// in it is open in a program that will not let go. That used to end the
    /// whole batch, and with it the session, over one file — and the next
    /// session met the same file and ended there too.
    ///
    /// `Err` is for trouble that is not one file's: a full disk, a barrier the
    /// device refused.
    pub fn write_each(&self, chunk: &[FileSpec]) -> Result<Vec<(usize, Error)>> {
        let mut failed: Vec<(usize, Error)> = Vec::new();
        if chunk.is_empty() {
            return Ok(failed);
        }
        let data = self.data_dir();
        let mut renames: Vec<(usize, PathBuf, PathBuf)> = Vec::with_capacity(chunk.len());
        let mut barrier_handle = None;

        // Distinct parents, so a nested path does not fail on a missing
        // directory — and so the directories are also what `sync_dir` covers.
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for (i, spec) in chunk.iter().enumerate() {
            let staged = self
                .make_parent(&spec.name, &mut dirs)
                .and_then(|()| self.stage(&spec.name, |h| self.fs.write_all(h, &spec.content)));
            let (tmp, h) = match staged {
                Ok(s) => s,
                Err(e) if e.is_everyones() => {
                    self.drop_temps(&renames);
                    return Err(e);
                }
                Err(e) => {
                    failed.push((i, e));
                    continue;
                }
            };
            if barrier_handle.is_none() {
                barrier_handle = Some(h);
            } else {
                self.fs.close(h)?;
            }
            renames.push((i, tmp, data.join(&spec.name)));
        }

        if let Some(h) = barrier_handle.take() {
            self.fs.barrier(&h)?;
            self.fs.close(h)?;
        }

        for (i, tmp, fin) in &renames {
            if let Err(e) = self.fs.rename(tmp, fin) {
                if e.is_everyones() {
                    return Err(e);
                }
                let _ = self.fs.remove(tmp);
                failed.push((*i, e));
            }
        }
        // Every directory the batch touched, not just the root: a name is only
        // durable once *its own* parent has been synced.
        self.fs.sync_dir(&data)?;
        for d in &dirs {
            self.fs.sync_dir(d)?;
        }
        Ok(failed)
    }

    /// Creates the directory `name` goes into, unless `made` already has it.
    fn make_parent(&self, name: &str, made: &mut BTreeSet<PathBuf>) -> Result<()> {
        if let Some(parent) = Path::new(name).parent()
            && !parent.as_os_str().is_empty()
        {
            let full = self.data_dir().join(parent);
            if !made.contains(&full) {
                crate::fs::create_dirs_in(self.fs, &self.data, &full)?;
                made.insert(full);
            }
        }
        Ok(())
    }

    /// Writes a temporary beside `name`'s destination and flushes it, leaving
    /// nothing behind if that fails. See [`crate::walk::TEMP_PREFIX`].
    fn stage(
        &self,
        name: &str,
        fill: impl FnOnce(&mut FileHandle) -> Result<()>,
    ) -> Result<(PathBuf, FileHandle)> {
        let tmp = self
            .data_dir()
            .join(name)
            .with_file_name(crate::walk::temp_name(name));
        let mut h = self.fs.create(&tmp)?;
        match fill(&mut h).and_then(|()| self.fs.flush_file(&h)) {
            Ok(()) => Ok((tmp, h)),
            Err(e) => {
                if !e.is_simulated_crash() {
                    let _ = self.fs.close(h);
                    let _ = self.fs.remove(&tmp);
                }
                Err(e)
            }
        }
    }

    fn drop_temps(&self, renames: &[(usize, PathBuf, PathBuf)]) {
        for (_, tmp, _) in renames {
            let _ = self.fs.remove(tmp);
        }
    }

    /// Writes one file durably from a stream of chunks.
    ///
    /// The same sequence as [`Applier::write_batch`] for a single file, with one
    /// difference that is the entire reason it exists: **the content is never
    /// held whole.** A large file is rebuilt from its blocks one at a time, so
    /// assembling a 20 GiB file costs a block of memory rather than 20 GiB.
    ///
    /// One barrier still, because there is one file.
    pub fn write_streamed<I>(&self, name: &str, chunks: I) -> Result<()>
    where
        I: IntoIterator<Item = Result<Vec<u8>>>,
    {
        let data = self.data_dir();
        let mut dirs = BTreeSet::new();
        self.make_parent(name, &mut dirs)?;
        let (tmp, h) = self.stage(name, |h| {
            for chunk in chunks {
                self.fs.write_all(h, &chunk?)?;
            }
            Ok(())
        })?;
        self.fs.barrier(&h)?;
        self.fs.close(h)?;

        if let Err(e) = self.fs.rename(&tmp, &data.join(name)) {
            if !e.is_simulated_crash() {
                let _ = self.fs.remove(&tmp);
            }
            return Err(e);
        }
        self.fs.sync_dir(&data)?;
        for d in &dirs {
            self.fs.sync_dir(d)?;
        }
        Ok(())
    }

    /// Removes files, and makes the removals durable.
    ///
    /// A deletion is a directory-entry change like any other, so it needs the
    /// same `sync_dir` before anything may claim it happened.
    pub fn delete_batch(&self, paths: &[String]) -> Result<usize> {
        if paths.is_empty() {
            return Ok(0);
        }
        let data = self.data_dir();
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::from([data.clone()]);
        let mut removed = 0usize;

        for p in paths {
            let full = data.join(p);
            match self.fs.remove(&full) {
                Ok(()) => removed += 1,
                // Already gone is the desired state, not a failure.
                Err(e) if e.is_not_found() => {}
                Err(e) => return Err(e),
            }
            if let Some(parent) = full.parent() {
                dirs.insert(parent.to_path_buf());
            }
        }
        for d in &dirs {
            match self.fs.sync_dir(d) {
                Ok(()) => {}
                Err(e) if e.is_not_found() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(removed)
    }

    /// Applies every file, in batches. Safe to interrupt at any point: what the
    /// journal claims afterwards is always a prefix of what actually landed.
    pub fn apply(&self, files: &[FileSpec]) -> Result<()> {
        let mut claims = self.claims()?;

        for chunk in files.chunks(self.batch) {
            self.write_batch(chunk)?;
            // After, never before: the commit may only claim names that are
            // already durable. Swapping this with the `sync_dir` inside
            // `write_batch` makes the crash sweep fail at crash_at=31, which is
            // the point of having it.
            for spec in chunk {
                claims.insert(spec.name.clone(), hash_hex(&spec.content));
            }
            self.commit(&claims)?;
        }
        Ok(())
    }

    /// Checks every claim against the disk and sweeps up temporaries.
    ///
    /// Recovery never fails on an inconsistency — it reports one, so a caller
    /// can assert. Sweeping runs on every start rather than only after a
    /// detected crash: a single real power cut left 401 orphaned temporaries
    /// across three volumes (§4c), and there is no reliable "was I interrupted"
    /// flag to gate it on.
    pub fn recover(&self) -> Result<Recovery> {
        let mut rep = Recovery::default();
        let data = self.data_dir();

        for (name, want) in self.claims()? {
            let path = data.join(&name);
            match self.fs.read(&path) {
                Ok(bytes) if hash_hex(&bytes) == want => rep.verified += 1,
                Ok(_) => rep.corrupt.push(name),
                Err(e) if e.is_not_found() => rep.missing.push(name),
                Err(e) => return Err(e),
            }
        }

        for dir in [&data, &self.root] {
            let entries = match self.fs.read_dir(dir) {
                Ok(e) => e,
                Err(e) if e.is_not_found() => continue,
                Err(e) => return Err(e),
            };
            for p in entries {
                if is_temp(&p) {
                    match self.fs.remove(&p) {
                        Ok(()) => rep.swept += 1,
                        Err(e) if e.is_not_found() => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        Ok(rep)
    }
}

fn is_temp(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == JOURNAL_TMP || crate::walk::is_temp_path(n))
}

/// Convenience for callers that want to distinguish a simulated crash from a
/// genuine error.
pub fn is_crash<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::SimulatedCrash(_)))
}
