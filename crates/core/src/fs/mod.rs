//! The filesystem seam.
//!
//! Every filesystem call the engine makes goes through [`FileSystem`]. That is
//! not an abstraction for its own sake: it is what makes crash injection
//! possible at all, and it has to exist before the applier does. Retrofitting
//! it later means auditing every call site.
//!
//! Two implementations:
//!
//!   * [`RealFs`] — the actual filesystem.
//!   * [`SimFs`] — an in-memory model that can diverge into a simulated crash at
//!     any operation, so every crash point in a workload can be enumerated
//!     deterministically. See [`sim`].
//!
//! # Why `flush_file` and `barrier` are separate
//!
//! They are different guarantees, and Phase 0 measured the difference as a
//! factor of 64 on APFS. `flush_file` gets data to the device; `barrier` makes
//! the device commit its own cache. On Apple platforms `barrier` is
//! `fcntl(F_FULLFSYNC)` and costs ~3 ms; on Windows both collapse to
//! `FlushFileBuffers` and the distinction is free. Conflating them is the
//! mistake Phase 0 made and had to correct, so the trait names the guarantee
//! rather than the syscall.

use std::path::Path;

pub mod real;
pub mod sim;

pub use real::RealFs;
pub use sim::{CrashPoint, SimFs};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The simulated crash. Not a failure — the signal that a `SimFs` run
    /// reached its crash point and everything after it did not happen.
    #[error("simulated crash at operation {0}")]
    SimulatedCrash(u64),
}

impl Error {
    pub fn is_not_found(&self) -> bool {
        match self {
            Error::NotFound(_) => true,
            Error::Io(e) => e.kind() == std::io::ErrorKind::NotFound,
            _ => false,
        }
    }

    pub fn is_simulated_crash(&self) -> bool {
        matches!(self, Error::SimulatedCrash(_))
    }
}

/// An open file. Deliberately opaque: `SimFs` hands out indices, `RealFs` hands
/// out OS handles, and callers may not care which.
#[derive(Debug)]
pub struct FileHandle {
    pub(crate) id: u64,
    pub(crate) inner: HandleInner,
}

#[derive(Debug)]
pub(crate) enum HandleInner {
    Real(std::fs::File),
    Sim,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Meta {
    pub len: u64,
    pub is_dir: bool,
    /// Nanoseconds since the epoch, 0 when unavailable.
    pub mtime_ns: i64,
    /// Inode on Unix, 0 on Windows and on `SimFs`. Same convention as
    /// [`crate::scanner::ScanEntry::file_id`], and
    /// [`crate::index::FileMeta::looks_unchanged`] tolerates a zero on either
    /// side.
    pub file_id: u64,
}

/// Every filesystem operation the engine is allowed to perform.
///
/// The set is deliberately small. Anything not here cannot be crash-tested, so
/// anything the applier needs belongs here rather than in a direct `std::fs`
/// call.
pub trait FileSystem: Send + Sync {
    fn create(&self, path: &Path) -> Result<FileHandle>;
    fn write_all(&self, f: &mut FileHandle, buf: &[u8]) -> Result<()>;

    /// Data has reached the device. The device's own cache may still hold it.
    /// Equivalent to Linux `fsync` and Windows `FlushFileBuffers`.
    fn flush_file(&self, f: &FileHandle) -> Result<()>;

    /// The device has committed everything, its cache included. One of these
    /// per batch is the point at which the index may be committed.
    fn barrier(&self, f: &FileHandle) -> Result<()>;

    fn close(&self, f: FileHandle) -> Result<()>;

    /// Atomic within a filesystem: after this returns, `to` names either the old
    /// contents or the new, never a mixture.
    fn rename(&self, from: &Path, to: &Path) -> Result<()>;

    /// Makes a directory's *entries* durable. On Unix a durable file does not
    /// imply a durable name; on Windows NTFS journals metadata and this is a
    /// no-op. Phase 0 measured the cost at 0.4% on APFS, so it is never worth
    /// skipping.
    fn sync_dir(&self, path: &Path) -> Result<()>;

    fn remove(&self, path: &Path) -> Result<()>;
    fn create_dir_all(&self, path: &Path) -> Result<()>;
    fn read(&self, path: &Path) -> Result<Vec<u8>>;

    /// Reads at most `len` bytes starting at `offset`. A short result means the
    /// file ended, which is not an error.
    ///
    /// This exists so a file can be served, hashed and rebuilt a block at a time.
    /// [`FileSystem::read`] is fine for the small files that dominate the corpus
    /// and hopeless for the large ones: a 20 GiB file served through it is a
    /// 20 GiB allocation, against a whole-process budget of 300 MiB.
    fn read_at(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>>;

    /// Writes at `offset`, creating the file if absent and zero-filling any gap.
    ///
    /// Used only for partially transferred files, which is why it makes no
    /// durability promise: a partial lost to a power cut costs a re-fetch, and
    /// paying for a flush per block to avoid that would be the wrong trade. The
    /// finished file goes through [`crate::applier::Applier`] like everything
    /// else.
    fn write_at(&self, path: &Path, offset: u64, buf: &[u8]) -> Result<()>;
    fn metadata(&self, path: &Path) -> Result<Meta>;
    fn exists(&self, path: &Path) -> bool;

    /// Every path directly under `path`. Order is unspecified.
    fn read_dir(&self, path: &Path) -> Result<Vec<std::path::PathBuf>>;
}
