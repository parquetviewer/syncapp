//! In-memory filesystem that can be crashed at any operation.
//!
//! # The model
//!
//! After a power loss the disk holds a state consistent with *some* prefix of
//! the flushed operations, plus an arbitrary subset of the unflushed ones. Two
//! things are durable independently, and conflating them is the classic way to
//! lose data:
//!
//!   * **content**, durable after `flush_file` (one file) or `barrier` (all);
//!   * **directory entries**, durable only after the parent's `sync_dir`. On
//!     Unix a durable file does not imply a durable *name* — skip the directory
//!     fsync and a crash can leave a fully written file that nothing can open.
//!
//! So names are modelled as a separate mapping from path to content id, held in
//! two layers: `live` (what a running process sees) and `durable` (what comes
//! back). `sync_dir` promotes live entries to durable; a crash discards live and
//! reverts to durable. That makes atomic replacement — write `x.tmp`, rename
//! over `x` — behave correctly: until the directory is synced, a crash still
//! shows the *old* `x`.
//!
//! Every call increments an operation counter, and at `crash_at` the call
//! returns [`Error::SimulatedCrash`] without taking effect. Sweeping `crash_at`
//! over a workload enumerates every crash point: in memory, deterministic, and
//! reproducible by number.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{Error, FileHandle, FileSystem, HandleInner, Meta, Result};

/// How unflushed data behaves when the power goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TearMode {
    /// Unflushed content is lost entirely. The optimistic reading.
    #[default]
    Whole,
    /// Unflushed content survives sector by sector, as a real device would
    /// leave it. Catches code that assumes a file is either completely written
    /// or absent.
    Sectors,
}

const SECTOR: usize = 4096;

/// Where a run should diverge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CrashPoint {
    #[default]
    Never,
    /// Fail the operation with this 0-based index, and everything after it.
    At(u64),
}

type ContentId = u64;

#[derive(Default)]
struct State {
    /// Directory entries a running process sees.
    live: HashMap<PathBuf, ContentId>,
    /// Directory entries that survive a crash.
    durable_names: HashMap<PathBuf, ContentId>,

    /// Content that survives a crash.
    durable: HashMap<ContentId, Vec<u8>>,
    /// Content written but not yet flushed.
    pending: HashMap<ContentId, Vec<u8>>,

    /// Directories. The engine pre-creates its tree and never races on it, so
    /// these are treated as durable once created.
    dirs: HashSet<PathBuf>,

    /// handle id -> content id
    open: HashMap<u64, ContentId>,
    next_handle: u64,
    next_content: ContentId,

    ops: u64,
    crash_at: CrashPoint,
    crashed: bool,
    tear: TearMode,
    seed: u64,
}

pub struct SimFs {
    state: Mutex<State>,
}

impl Default for SimFs {
    fn default() -> Self {
        Self::new()
    }
}

impl SimFs {
    pub fn new() -> Self {
        Self::with_crash(CrashPoint::Never)
    }

    pub fn with_crash(crash_at: CrashPoint) -> Self {
        Self {
            state: Mutex::new(State {
                crash_at,
                seed: 0x9E37_79B9_7F4A_7C15,
                next_content: 1,
                ..Default::default()
            }),
        }
    }

    pub fn tear_mode(self, tear: TearMode) -> Self {
        self.state.lock().unwrap().tear = tear;
        self
    }

    pub fn seed(self, seed: u64) -> Self {
        self.state.lock().unwrap().seed = seed | 1;
        self
    }

    /// Operations performed so far. After a clean run this is the sweep bound.
    pub fn ops(&self) -> u64 {
        self.state.lock().unwrap().ops
    }

    pub fn crashed(&self) -> bool {
        self.state.lock().unwrap().crashed
    }

    /// The disk as it comes back after the power loss.
    ///
    /// Live directory entries that were never `sync_dir`ed are discarded, and
    /// unflushed content is dropped or torn per [`TearMode`]. The returned
    /// `SimFs` has a fresh counter and never crashes, so recovery can run
    /// against it.
    pub fn after_crash(&self) -> SimFs {
        let s = self.state.lock().unwrap();

        let mut durable = s.durable.clone();
        if s.tear == TearMode::Sectors {
            let mut rng = s.seed;
            for (id, buf) in &s.pending {
                // A device writes in sectors; what reached the platter is an
                // arbitrary subset of them, laid over whatever was there.
                let base = durable.entry(*id).or_default();
                if base.len() < buf.len() {
                    base.resize(buf.len(), 0);
                }
                for (i, chunk) in buf.chunks(SECTOR).enumerate() {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    if rng & 1 == 0 {
                        continue; // this sector never made it
                    }
                    let off = i * SECTOR;
                    base[off..off + chunk.len()].copy_from_slice(chunk);
                }
            }
        }

        // Content no name points at is unreachable.
        let reachable: HashSet<ContentId> = s.durable_names.values().copied().collect();
        durable.retain(|id, _| reachable.contains(id));

        SimFs {
            state: Mutex::new(State {
                live: s.durable_names.clone(),
                durable_names: s.durable_names.clone(),
                durable,
                dirs: s.dirs.clone(),
                next_content: s.next_content,
                seed: s.seed,
                tear: s.tear,
                crash_at: CrashPoint::Never,
                ..Default::default()
            }),
        }
    }

    /// Every file name currently visible, sorted. For assertions.
    pub fn list_files(&self) -> Vec<PathBuf> {
        let s = self.state.lock().unwrap();
        let mut v: Vec<PathBuf> = s.live.keys().cloned().collect();
        v.sort();
        v
    }
}

impl State {
    /// Counts an operation and reports whether this is the one that dies.
    fn step(&mut self) -> Result<()> {
        if self.crashed {
            return Err(Error::SimulatedCrash(self.ops));
        }
        let n = self.ops;
        self.ops += 1;
        if self.crash_at == CrashPoint::At(n) {
            self.crashed = true;
            return Err(Error::SimulatedCrash(n));
        }
        Ok(())
    }

    fn content_of(&self, p: &Path) -> Option<&Vec<u8>> {
        let id = self.live.get(p)?;
        self.pending.get(id).or_else(|| self.durable.get(id))
    }
}

impl FileSystem for SimFs {
    fn create(&self, path: &Path) -> Result<FileHandle> {
        let mut s = self.state.lock().unwrap();
        s.step()?;

        if let Some(parent) = path.parent()
            && !s.dirs.contains(parent)
        {
            return Err(Error::NotFound(parent.display().to_string()));
        }

        // Truncating create: a fresh content id, empty and not yet durable. The
        // name points at it immediately but does not survive until sync_dir.
        let id = s.next_content;
        s.next_content += 1;
        s.pending.insert(id, Vec::new());
        s.live.insert(path.to_path_buf(), id);

        let h = s.next_handle;
        s.next_handle += 1;
        s.open.insert(h, id);
        Ok(FileHandle {
            id: h,
            inner: HandleInner::Sim,
        })
    }

    fn write_all(&self, f: &mut FileHandle, buf: &[u8]) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        let id = *s
            .open
            .get(&f.id)
            .ok_or_else(|| Error::NotFound(format!("handle {}", f.id)))?;
        s.pending.entry(id).or_default().extend_from_slice(buf);
        Ok(())
    }

    fn flush_file(&self, f: &FileHandle) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        let id = *s
            .open
            .get(&f.id)
            .ok_or_else(|| Error::NotFound(format!("handle {}", f.id)))?;
        if let Some(buf) = s.pending.remove(&id) {
            s.durable.insert(id, buf);
        }
        Ok(())
    }

    fn barrier(&self, f: &FileHandle) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if !s.open.contains_key(&f.id) {
            return Err(Error::NotFound(format!("handle {}", f.id)));
        }
        // The device commits its whole cache, not this file's share of it.
        // Which descriptor asked is irrelevant — which is exactly why the
        // applier can hold one handle per batch rather than all of them.
        let drained: Vec<(ContentId, Vec<u8>)> = s.pending.drain().collect();
        for (id, buf) in drained {
            s.durable.insert(id, buf);
        }
        Ok(())
    }

    fn close(&self, f: FileHandle) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        s.open.remove(&f.id);
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        let id = *s
            .live
            .get(from)
            .ok_or_else(|| Error::NotFound(from.display().to_string()))?;
        // Atomic in the live view. Neither the new link nor the unlink of the
        // old one is durable until the parent directory is synced, so a crash
        // before that still shows the old contents of `to`.
        s.live.remove(from);
        s.live.insert(to.to_path_buf(), id);
        Ok(())
    }

    fn sync_dir(&self, path: &Path) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if !s.dirs.contains(path) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        // Promote every live entry in this directory, and drop durable entries
        // whose name is gone — the unlink half of a rename is durable too.
        let live_here: Vec<(PathBuf, ContentId)> = s
            .live
            .iter()
            .filter(|(p, _)| p.parent() == Some(path))
            .map(|(p, id)| (p.clone(), *id))
            .collect();
        let durable_here: Vec<PathBuf> = s
            .durable_names
            .keys()
            .filter(|p| p.parent() == Some(path))
            .cloned()
            .collect();
        for p in durable_here {
            if !s.live.contains_key(&p) {
                s.durable_names.remove(&p);
            }
        }
        for (p, id) in live_here {
            s.durable_names.insert(p, id);
        }
        Ok(())
    }

    fn remove(&self, path: &Path) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if s.live.remove(path).is_none() {
            return Err(Error::NotFound(path.display().to_string()));
        }
        Ok(())
    }

    fn create_dir(&self, path: &Path) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if path.parent().is_some_and(|p| !s.dirs.contains(p)) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        s.dirs.insert(path.to_path_buf());
        Ok(())
    }

    fn create_dir_all(&self, path: &Path) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        let mut cur = PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            s.dirs.insert(cur.clone());
        }
        Ok(())
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if !s.live.contains_key(path) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        Ok(s.content_of(path).cloned().unwrap_or_default())
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if !s.live.contains_key(path) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        let content = s.content_of(path).cloned().unwrap_or_default();
        let start = (offset as usize).min(content.len());
        let end = start.saturating_add(len).min(content.len());
        Ok(content[start..end].to_vec())
    }

    fn write_at(&self, path: &Path, offset: u64, buf: &[u8]) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;

        if let Some(parent) = path.parent()
            && !s.dirs.contains(parent)
        {
            return Err(Error::NotFound(parent.display().to_string()));
        }

        let id = match s.live.get(path) {
            Some(id) => *id,
            None => {
                let id = s.next_content;
                s.next_content += 1;
                s.pending.insert(id, Vec::new());
                s.live.insert(path.to_path_buf(), id);
                id
            }
        };

        // Not durable until a flush, like any other write — a partial file is
        // allowed to come back from a crash short, and the block hashes are what
        // notice.
        let mut content = s
            .pending
            .get(&id)
            .or_else(|| s.durable.get(&id))
            .cloned()
            .unwrap_or_default();
        let start = offset as usize;
        if content.len() < start + buf.len() {
            content.resize(start + buf.len(), 0);
        }
        content[start..start + buf.len()].copy_from_slice(buf);
        s.pending.insert(id, content);
        Ok(())
    }

    fn set_len(&self, path: &Path, len: u64) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        let Some(id) = s.live.get(path).copied() else {
            return Err(Error::NotFound(path.display().to_string()));
        };
        // Pending until a flush, like the writes it trims.
        let mut content = s
            .pending
            .get(&id)
            .or_else(|| s.durable.get(&id))
            .cloned()
            .unwrap_or_default();
        content.resize(len as usize, 0);
        s.pending.insert(id, content);
        Ok(())
    }

    fn metadata(&self, path: &Path) -> Result<Meta> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if s.dirs.contains(path) {
            return Ok(Meta {
                is_dir: true,
                ..Default::default()
            });
        }
        if !s.live.contains_key(path) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        // No clock and no inodes here: both are zero, which the index's
        // `looks_unchanged` already tolerates on either side.
        Ok(Meta {
            len: s.content_of(path).map(|c| c.len() as u64).unwrap_or(0),
            ..Default::default()
        })
    }

    fn exists(&self, path: &Path) -> bool {
        let s = self.state.lock().unwrap();
        s.live.contains_key(path) || s.dirs.contains(path)
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>> {
        let mut s = self.state.lock().unwrap();
        s.step()?;
        if !s.dirs.contains(path) {
            return Err(Error::NotFound(path.display().to_string()));
        }
        let mut out: Vec<PathBuf> = s
            .live
            .keys()
            .chain(s.dirs.iter())
            .filter(|p| p.parent() == Some(path))
            .cloned()
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }
}
