//! Working out what a destination is missing, and saying so in one pass.
//!
//! Comparing two indexed folders is just two streamed passes and a point lookup
//! per entry — one pass over the source to find what has to arrive, one over the
//! destination to find what has to go. Neither materialises anything, because
//! collecting two million entries to compare two folders would spend exactly the
//! memory the index exists to save.
//!
//! # Content addressing pays for itself here
//!
//! The `byhash` table means a file that merely *moved* costs nothing to
//! transfer: if the destination already holds those bytes under some other
//! name, the operation is a local rename, not a copy. Phase 0 called this out
//! as the case Syncthing handles badly — moving a 20 GB folder should not cost
//! 20 GB of traffic — and here it falls out of the index for free.

use std::path::{Path, PathBuf};

use crate::applier::{Applier, FileSpec};
use crate::fs::FileSystem;
use crate::index::{FileMeta, FolderId, Index, Result};

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("{0}")]
    Fs(#[from] crate::fs::Error),
    #[error("{0}")]
    Index(#[from] crate::index::Error),
}

pub type SyncResult<T> = std::result::Result<T, SyncError>;

/// One thing that has to happen to the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// The destination does not have these bytes anywhere. They have to arrive
    /// from the source — over the network, in Phase 2.
    Transfer { path: String, meta: FileMeta },
    /// The destination already holds this content under `from`. Copying it
    /// locally beats transferring it, however far away the source is.
    Local {
        from: String,
        to: String,
        meta: FileMeta,
    },
    /// Present at the destination, gone from the source.
    Delete { path: String },
}

impl Op {
    pub fn path(&self) -> &str {
        match self {
            Op::Transfer { path, .. } => path,
            Op::Local { to, .. } => to,
            Op::Delete { path } => path,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PlanStats {
    pub source_files: u64,
    pub dest_files: u64,
    /// Already identical; nothing to do.
    pub unchanged: u64,
    pub transfers: u64,
    /// Satisfied from content the destination already had.
    pub local_copies: u64,
    pub deletes: u64,
    pub bytes_to_transfer: u64,
    /// What content addressing saved: bytes that would have been transferred
    /// had the destination not already held them under another name.
    pub bytes_saved: u64,
}

/// Streams the operations that would make `dst` match `src`.
///
/// `emit` sees each operation once, in two passes: transfers and local copies
/// first, deletions second. Nothing is collected, so a plan over a corpus of any
/// size costs a constant amount of memory.
pub fn plan<F>(
    src: &Index,
    src_folder: FolderId,
    dst: &Index,
    dst_folder: FolderId,
    mut emit: F,
) -> Result<PlanStats>
where
    F: FnMut(Op) -> Result<()>,
{
    let mut st = PlanStats::default();

    st.source_files = src.for_each(src_folder, |path, meta| {
        match dst.get(dst_folder, path)? {
            // Same content under the same name: nothing to do. This is the
            // overwhelmingly common case on every sync after the first.
            Some(have) if have.content_hash == meta.content_hash => {
                st.unchanged += 1;
                return Ok(());
            }
            _ => {}
        }

        // Does the destination already have these bytes somewhere else? A
        // rename, a copy, or a file that simply exists twice.
        let elsewhere = dst.by_hash(&meta.content_hash)?;
        if let Some((_, from)) = elsewhere.into_iter().find(|(f, _)| *f == dst_folder) {
            st.local_copies += 1;
            st.bytes_saved += meta.size;
            emit(Op::Local {
                from,
                to: path.to_string(),
                meta: *meta,
            })?;
            return Ok(());
        }

        st.transfers += 1;
        st.bytes_to_transfer += meta.size;
        emit(Op::Transfer {
            path: path.to_string(),
            meta: *meta,
        })
    })?;

    st.dest_files = dst.for_each(dst_folder, |path, _| {
        if src.get(src_folder, path)?.is_none() {
            st.deletes += 1;
            emit(Op::Delete {
                path: path.to_string(),
            })?;
        }
        Ok(())
    })?;

    Ok(st)
}

impl PlanStats {
    pub fn is_empty(&self) -> bool {
        self.transfers == 0 && self.local_copies == 0 && self.deletes == 0
    }

    pub fn total_ops(&self) -> u64 {
        self.transfers + self.local_copies + self.deletes
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExecStats {
    pub written: u64,
    pub deleted: u64,
    pub bytes_written: u64,
    /// Source files that vanished before they could be read. Routine on a live
    /// folder, and the next pass will notice they are gone.
    pub vanished: u64,
}

/// Carries out a plan, durably.
///
/// The ordering is the same one everything else in this crate follows and that
/// Phase 0 cut the power to check: write the batch, make it durable and visible,
/// **then** record it in the index. The index is therefore always a prefix of
/// what is on disk — it may under-claim, costing a re-verify, but it can never
/// claim a file that is not there.
pub struct Executor<'a, F: FileSystem> {
    fs: &'a F,
    src_root: PathBuf,
    dst_root: PathBuf,
    index: &'a Index,
    folder: FolderId,
    batch: usize,
}

impl<'a, F: FileSystem> Executor<'a, F> {
    pub fn new(
        fs: &'a F,
        src_root: impl Into<PathBuf>,
        dst_root: impl Into<PathBuf>,
        index: &'a Index,
        folder: FolderId,
    ) -> Self {
        Self {
            fs,
            src_root: src_root.into(),
            dst_root: dst_root.into(),
            index,
            folder,
            batch: 256,
        }
    }

    /// Operations per durable batch: one device barrier and one index commit
    /// each.
    pub fn batch(mut self, n: usize) -> Self {
        self.batch = n.max(1);
        self
    }

    pub fn run<I>(&self, ops: I) -> SyncResult<ExecStats>
    where
        I: IntoIterator<Item = Op>,
    {
        let applier = Applier::flat(self.fs, self.dst_root.clone(), self.batch);
        let mut st = ExecStats::default();
        let mut it = ops.into_iter();

        loop {
            let mut writes: Vec<FileSpec> = Vec::new();
            let mut metas: Vec<FileMeta> = Vec::new();
            let mut deletes: Vec<String> = Vec::new();
            let mut n = 0usize;

            for op in it.by_ref() {
                n += 1;
                match op {
                    Op::Transfer { path, meta } => {
                        match self.fs.read(&join(&self.src_root, &path)) {
                            Ok(content) => {
                                metas.push(meta);
                                writes.push(FileSpec::new(path, content));
                            }
                            Err(e) if e.is_not_found() => st.vanished += 1,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Op::Local { from, to, meta } => {
                        // The bytes are already here under another name. Reading
                        // them locally is what makes a moved 20 GB folder cost
                        // nothing to sync.
                        match self.fs.read(&join(&self.dst_root, &from)) {
                            Ok(content) => {
                                metas.push(meta);
                                writes.push(FileSpec::new(to, content));
                            }
                            // The local copy went away; fall back to the source.
                            Err(e) if e.is_not_found() => {
                                match self.fs.read(&join(&self.src_root, &to)) {
                                    Ok(content) => {
                                        metas.push(meta);
                                        writes.push(FileSpec::new(to, content));
                                    }
                                    Err(e) if e.is_not_found() => st.vanished += 1,
                                    Err(e) => return Err(e.into()),
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Op::Delete { path } => deletes.push(path),
                }
                if n >= self.batch {
                    break;
                }
            }

            if writes.is_empty() && deletes.is_empty() {
                break;
            }

            // Durable first.
            applier.write_batch(&writes)?;
            let removed = applier.delete_batch(&deletes)?;

            // Then, and only then, say so.
            let mut ing = self.index.ingest()?;
            for (spec, meta) in writes.iter().zip(&metas) {
                ing.put(self.folder, &spec.name, meta)?;
            }
            for path in &deletes {
                ing.remove(self.folder, path)?;
            }
            ing.commit()?;

            st.written += writes.len() as u64;
            st.bytes_written += writes.iter().map(|w| w.content.len() as u64).sum::<u64>();
            st.deleted += removed as u64;
        }

        Ok(st)
    }
}

fn join(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in rel.split('/') {
        p.push(c);
    }
    p
}
