//! The real filesystem, behind the same trait as [`super::SimFs`].
//!
//! Nothing here is clever; the point is that it is the *only* place in the
//! engine that touches `std::fs`, so `SimFs` can stand in for it completely.

use std::io::Write;
use std::path::{Path, PathBuf};

use super::{Error, FileHandle, FileSystem, HandleInner, Meta, Result};

#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl RealFs {
    pub fn new() -> Self {
        Self
    }

    fn file(f: &FileHandle) -> Result<&std::fs::File> {
        match &f.inner {
            HandleInner::Real(file) => Ok(file),
            HandleInner::Sim => Err(Error::NotFound("sim handle passed to RealFs".into())),
        }
    }
}

impl FileSystem for RealFs {
    fn create(&self, path: &Path) -> Result<FileHandle> {
        let file = std::fs::File::create(path)?;
        Ok(FileHandle {
            id: 0,
            inner: HandleInner::Real(file),
        })
    }

    fn write_all(&self, f: &mut FileHandle, buf: &[u8]) -> Result<()> {
        match &mut f.inner {
            HandleInner::Real(file) => {
                file.write_all(buf)?;
                Ok(())
            }
            HandleInner::Sim => Err(Error::NotFound("sim handle passed to RealFs".into())),
        }
    }

    /// Data to the device, without asking the device to commit its cache.
    #[cfg(unix)]
    fn flush_file(&self, f: &FileHandle) -> Result<()> {
        use std::os::fd::AsRawFd;
        let file = Self::file(f)?;
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(Error::Io(std::io::Error::last_os_error()))
        }
    }

    /// On Windows `FlushFileBuffers` is the only option, so this and `barrier`
    /// are the same call. Phase 0 measured them as indistinguishable (§4a).
    #[cfg(windows)]
    fn flush_file(&self, f: &FileHandle) -> Result<()> {
        Self::file(f)?.sync_all()?;
        Ok(())
    }

    /// `fcntl(F_FULLFSYNC)` on Apple, `FlushFileBuffers` on Windows. Rust's
    /// `sync_all` maps to both.
    fn barrier(&self, f: &FileHandle) -> Result<()> {
        Self::file(f)?.sync_all()?;
        Ok(())
    }

    fn close(&self, f: FileHandle) -> Result<()> {
        drop(f);
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<()> {
        std::fs::rename(from, to)?;
        Ok(())
    }

    #[cfg(unix)]
    fn sync_dir(&self, path: &Path) -> Result<()> {
        use std::os::fd::AsRawFd;
        let d = std::fs::File::open(path)?;
        if unsafe { libc::fsync(d.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(Error::Io(std::io::Error::last_os_error()))
        }
    }

    /// NTFS journals metadata and offers no directory fsync, so name durability
    /// is not a separate step here. Not an oversight — see §4b.
    #[cfg(windows)]
    fn sync_dir(&self, _path: &Path) -> Result<()> {
        Ok(())
    }

    fn remove(&self, path: &Path) -> Result<()> {
        std::fs::remove_file(path)?;
        Ok(())
    }

    fn create_dir(&self, path: &Path) -> Result<()> {
        match std::fs::create_dir(path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
            other => Ok(other?),
        }
    }

    fn create_dir_all(&self, path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)?;
        Ok(())
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>> {
        Ok(std::fs::read(path)?)
    }

    fn read_at(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(path)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        let mut filled = 0usize;
        while filled < len {
            match f.read(&mut buf[filled..])? {
                0 => break, // end of file: a short read, not a failure
                n => filled += n,
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    fn write_at(&self, path: &Path, offset: u64, buf: &[u8]) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        // Seeking past the end and writing leaves a zero-filled gap on both
        // platforms, which is what a partial file with holes in it should be.
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(buf)?;
        Ok(())
    }

    fn set_len(&self, path: &Path, len: u64) -> Result<()> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(len)?;
        Ok(())
    }

    fn metadata(&self, path: &Path) -> Result<Meta> {
        let m = std::fs::metadata(path)?;
        Ok(Meta {
            len: m.len(),
            is_dir: m.is_dir(),
            mtime_ns: crate::walk::mtime_ns(&m),
            file_id: crate::walk::file_id(&m),
        })
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(path)? {
            out.push(entry?.path());
        }
        out.sort();
        Ok(out)
    }
}
