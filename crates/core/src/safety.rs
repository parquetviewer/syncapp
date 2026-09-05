//! The two things that stop a sync tool eating your files.
//!
//! Phase 0 was blunt about this: the stories all sound the same. A deletion
//! propagated across the mesh faster than the person understood what had
//! happened. Version vectors do not help — the deletion is *correct*, it is
//! simply unwanted, and correctness is not the property that was missing.
//!
//! So: a brake, and a net.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::fs::{FileSystem, Result};

// ---------------------------------------------------------------------------
// The brake
// ---------------------------------------------------------------------------

/// Refuses to carry out a deletion that looks like an accident.
///
/// A peer announcing that most of a folder is gone is indistinguishable, at the
/// protocol level, from a peer whose disk was unmounted, whose folder was moved,
/// or whose user made a mistake ten seconds ago. Pausing costs a confirmation.
/// Not pausing costs the folder, on every device.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeletionGuard {
    /// Absolute count above which a batch is held.
    pub max_files: u64,
    /// Share of the folder above which a batch is held, 0.0 to 1.0.
    pub max_fraction: f64,
}

impl Default for DeletionGuard {
    /// 10 000 files or half the folder, whichever comes first.
    ///
    /// The first defaults (100 files / 5%) were tuned for catching a wipe and
    /// caught ordinary life instead: deleting one `logs/` directory tripped
    /// them, and with no approve flow yet the hold read as "deletions do not
    /// work". The guard is a brake for accidents — an unmounted disk, a wrong
    /// path, a wipe — and those look like *most of the folder*, not like a
    /// directory of a few hundred files.
    fn default() -> Self {
        Self {
            max_files: 10_000,
            max_fraction: 0.5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Small enough to be ordinary.
    Proceed,
    /// Held for a human. Nothing has been deleted.
    Hold { reason: String },
}

impl Verdict {
    pub fn is_held(&self) -> bool {
        matches!(self, Verdict::Hold { .. })
    }
}

impl DeletionGuard {
    pub fn new(max_files: u64, max_fraction: f64) -> Self {
        Self {
            max_files,
            max_fraction,
        }
    }

    /// Never holds. For a caller that has already asked, or a folder where
    /// wholesale deletion is the normal traffic.
    pub fn disabled() -> Self {
        Self {
            max_files: u64::MAX,
            max_fraction: 1.1,
        }
    }

    pub fn check(&self, deletions: u64, folder_total: u64) -> Verdict {
        if deletions == 0 {
            return Verdict::Proceed;
        }
        if deletions >= self.max_files {
            return Verdict::Hold {
                reason: format!(
                    "{deletions} deletions in one sync, at or above the limit of {}",
                    self.max_files
                ),
            };
        }
        // An empty folder has no proportion to exceed; the count limit above is
        // the only meaningful check there.
        if folder_total > 0 {
            let fraction = deletions as f64 / folder_total as f64;
            if fraction >= self.max_fraction {
                return Verdict::Hold {
                    reason: format!(
                        "{deletions} of {folder_total} files ({:.1}%) in one sync, at or above the limit of {:.1}%",
                        fraction * 100.0,
                        self.max_fraction * 100.0
                    ),
                };
            }
        }
        Verdict::Proceed
    }
}

// ---------------------------------------------------------------------------
// The net
// ---------------------------------------------------------------------------

/// Where deleted files go instead of nowhere.
///
/// **On by default**, which is the whole point. Syncthing has versioning and it
/// is off and confusing, so nobody has it turned on until the day they needed
/// it. A safety net that has to be discovered first is not one.
///
/// Lives inside `.syncapp/` beside the conflict quarantine, which is outside
/// the synced tree — a trash folder that syncs would propagate the deletions it
/// exists to protect against.
pub struct Trash {
    root: PathBuf,
    pub retention: Duration,
    pub max_bytes: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TrashStats {
    pub entries: u64,
    pub bytes: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweepStats {
    pub expired: u64,
    pub over_cap: u64,
    pub bytes_freed: u64,
}

impl Trash {
    /// Thirty days or ten gigabytes, whichever runs out first.
    pub fn new(folder_root: &Path) -> Self {
        Self {
            root: folder_root.join(".syncapp").join("trash"),
            retention: Duration::from_secs(30 * 24 * 60 * 60),
            max_bytes: 10 * 1024 * 1024 * 1024,
        }
    }

    pub fn with_limits(mut self, retention: Duration, max_bytes: u64) -> Self {
        self.retention = retention;
        self.max_bytes = max_bytes;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.root
    }

    /// Moves a file into the trash, keeping its content.
    ///
    /// Flattened, and tagged with the time, so that two deletions of the same
    /// path over the folder's life do not overwrite each other — recovering the
    /// wrong one of two versions is barely better than recovering neither.
    ///
    /// Returns `false` if there was nothing there, which is not an error: the
    /// desired state has been reached by other means.
    pub fn put<F: FileSystem>(&self, fs: &F, folder_root: &Path, rel: &str) -> Result<bool> {
        let source = join(folder_root, rel);
        if !fs.exists(&source) {
            return Ok(false);
        }

        fs.create_dir_all(&self.root)?;
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let flat = rel.replace(['/', '\\'], "_");
        let target = self.root.join(format!("{stamp:013}.{flat}"));

        // Copied a chunk at a time — a deleted 20 GiB file must not become a
        // 20 GiB allocation on its way to the trash — and written through the
        // applier's primitives: a trash entry that is not durable is a trash
        // entry that will not be there after the crash that made you want it.
        const CHUNK: usize = 4 * 1024 * 1024;
        let mut h = fs.create(&target)?;
        let mut offset = 0u64;
        loop {
            let chunk = match fs.read_at(&source, offset, CHUNK) {
                Ok(c) => c,
                // Vanished mid-copy: keep the prefix; better than nothing.
                Err(e) if e.is_not_found() => break,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            fs.write_all(&mut h, &chunk)?;
        }
        fs.flush_file(&h)?;
        fs.barrier(&h)?;
        fs.close(h)?;
        fs.sync_dir(&self.root)?;

        match fs.remove(&source) {
            Ok(()) => {}
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(e),
        }
        if let Some(parent) = source.parent() {
            fs.sync_dir(parent)?;
        }
        Ok(true)
    }

    pub fn stats<F: FileSystem>(&self, fs: &F) -> Result<TrashStats> {
        let mut st = TrashStats::default();
        let entries = match fs.read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.is_not_found() => return Ok(st),
            Err(e) => return Err(e),
        };
        for p in entries {
            if let Ok(meta) = fs.metadata(&p)
                && !meta.is_dir
            {
                st.entries += 1;
                st.bytes += meta.len;
            }
        }
        Ok(st)
    }

    /// Drops entries past their retention, then the oldest until under the cap.
    ///
    /// Age comes from the filename rather than the filesystem: a trash entry's
    /// mtime is whenever it was written here, but copying or restoring a backup
    /// rewrites that, and the timestamp in the name does not move.
    pub fn sweep<F: FileSystem>(&self, fs: &F) -> Result<SweepStats> {
        let mut st = SweepStats::default();
        let entries = match fs.read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.is_not_found() => return Ok(st),
            Err(e) => return Err(e),
        };

        let now_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let cutoff = now_ms.saturating_sub(self.retention.as_millis());

        // (stamp, size, path), oldest first.
        let mut kept: Vec<(u128, u64, PathBuf)> = Vec::new();
        for p in entries {
            let Ok(meta) = fs.metadata(&p) else { continue };
            if meta.is_dir {
                continue;
            }
            let stamp = stamp_of(&p).unwrap_or(now_ms);
            if stamp < cutoff {
                fs.remove(&p)?;
                st.expired += 1;
                st.bytes_freed += meta.len;
            } else {
                kept.push((stamp, meta.len, p));
            }
        }

        kept.sort_by_key(|(stamp, _, _)| *stamp);
        let mut total: u64 = kept.iter().map(|(_, size, _)| *size).sum();
        for (_, size, path) in &kept {
            if total <= self.max_bytes {
                break;
            }
            fs.remove(path)?;
            st.over_cap += 1;
            st.bytes_freed += size;
            total = total.saturating_sub(*size);
        }

        if st.expired + st.over_cap > 0 {
            fs.sync_dir(&self.root)?;
        }
        Ok(st)
    }
}

fn stamp_of(path: &Path) -> Option<u128> {
    path.file_name()?.to_str()?.split('.').next()?.parse().ok()
}

fn join(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in rel.split('/') {
        p.push(c);
    }
    p
}
