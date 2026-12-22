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

/// The exact paths of a held batch, as something an approval can name.
///
/// An approval used to be a count — "the next session may delete up to N" —
/// and a count is not a batch. A person who read a list of eleven thousand
/// files and said yes has approved *those* files; a peer whose deletions had
/// meanwhile become different files of the same number would have been waved
/// through on an answer to a question nobody was asked. So the batch is named
/// exactly, and whatever lies outside it is judged by the guard as though no
/// approval existed.
///
/// Kept as 64-bit keys rather than paths. The set lives as long as the hold
/// does — days, on a machine nobody is looking at — and the hold this matters
/// most for, a wiped folder, is two hundred megabytes of paths and sixteen of
/// keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionSet {
    /// Sorted and deduplicated, for `binary_search`.
    keys: Vec<u64>,
    id: u64,
}

impl DeletionSet {
    pub fn new<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut keys: Vec<u64> = paths.into_iter().map(path_key).collect();
        keys.sort_unstable();
        keys.dedup();
        let mut h = blake3::Hasher::new();
        for k in &keys {
            h.update(&k.to_le_bytes());
        }
        Self {
            keys,
            id: first_u64(h.finalize().as_bytes()),
        }
    }

    pub fn contains(&self, path: &str) -> bool {
        self.keys.binary_search(&path_key(path)).is_ok()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Names this batch and no other: the same paths give the same id on
    /// every run, and any difference in them gives a different one. What the
    /// panel quotes back when a person approves, so the batch approved is the
    /// batch that was on their screen.
    pub fn id(&self) -> u64 {
        self.id
    }
}

/// Blake3 rather than the standard hasher: the key has to be the same in
/// every process, because the id built from it crosses from the daemon to a
/// page and back.
fn path_key(path: &str) -> u64 {
    first_u64(blake3::hash(path.as_bytes()).as_bytes())
}

fn first_u64(bytes: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(b)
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
        match fs.metadata(&source) {
            Ok(m) if !m.is_dir => {}
            Ok(_) => return Ok(false),
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(e),
        }

        crate::fs::create_dirs_in(fs, folder_root, &self.root)?;
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        // Room left for the stamp in front and a collision suffix behind,
        // under the 255 a file system allows.
        let name = format!("{stamp:013}.{}", crate::util::flat_name(rel, 200));
        // Two deletions in the same millisecond whose paths flatten alike —
        // `a/b_c` and `a_b/c` — must not land on one name, or the second
        // replaces the first and the trash keeps one of two files.
        let mut target = self.root.join(&name);
        let mut n = 1u32;
        while fs.exists(&target) {
            target = self.root.join(format!("{name}~{n}"));
            n += 1;
        }

        // Moved, when the disk can: one step that either happened or did not,
        // costing nothing however big the file is. It was a copy and then a
        // removal, and a file some program holds open can be copied and not
        // removed — so every sync left one more copy of it in the trash.
        match fs.rename(&source, &target) {
            Ok(()) => fs.sync_dir(&self.root)?,
            Err(e) if e.is_not_found() => return Ok(false),
            Err(crate::fs::Error::Io(e)) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                // Another volume under the folder. A chunk at a time, and
                // durable before the original goes: a trash entry that is not
                // durable is one that will not be there after the crash that
                // made you want it.
                if !crate::fs::copy_durably(fs, &source, &target)? {
                    return Ok(false);
                }
                match fs.remove(&source) {
                    Ok(()) => {}
                    Err(e) if e.is_simulated_crash() => return Err(e),
                    Err(e) => {
                        // Still where it was, or gone by other means. Either
                        // way this copy records a deletion that did not happen.
                        let _ = fs.remove(&target);
                        return if e.is_not_found() { Ok(false) } else { Err(e) };
                    }
                }
            }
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
            // A link moved here whole may lead nowhere now. It still ages out.
            let len = match fs.metadata(&p) {
                Ok(m) if m.is_dir => continue,
                Ok(m) => m.len,
                Err(_) => 0,
            };
            let stamp = stamp_of(&p).unwrap_or(now_ms);
            if stamp < cutoff {
                // One that will not go is no reason to keep all the others.
                if fs.remove(&p).is_ok() {
                    st.expired += 1;
                    st.bytes_freed += len;
                }
            } else {
                kept.push((stamp, len, p));
            }
        }

        kept.sort_by_key(|(stamp, _, _)| *stamp);
        let mut total: u64 = kept.iter().map(|(_, size, _)| *size).sum();
        for (_, size, path) in &kept {
            if total <= self.max_bytes {
                break;
            }
            if fs.remove(path).is_err() {
                continue;
            }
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
