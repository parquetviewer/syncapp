//! Moving the bytes, once reconciliation has said which ones.
//!
//! Two mechanisms, because the corpus has two very different populations and
//! Phase 0 measured both.
//!
//! # Small files are a latency problem, not a bandwidth one
//!
//! 89% of the real corpus is under 16 KiB. At one exchange per file and 1 ms
//! round trip, 500 000 of them is **eight minutes of pure waiting** before a
//! single byte moves — and that is independent of how fast the link is.
//! Bundling them into frames of a few megabytes turns that into a few hundred
//! exchanges. This is not an optimisation; without it the tool does not work.
//!
//! # Large files are a bandwidth problem
//!
//! Under 1% of files are over 256 KiB, but they hold a large share of the 69
//! GiB. For those, sending the whole file because one block changed is the
//! waste worth avoiding — so they are split, hashed per block, and only the
//! blocks that actually differ move.
//!
//! # What is deliberately not here yet
//!
//! Block dedup compares against **the previous version of the same path**,
//! which is the dominant case: a file was edited in one place. Finding a block
//! that exists in some *other* file needs a global block index, which is a real
//! cost in write amplification and is not obviously worth it — the `byhash`
//! table already catches whole-file duplicates and renames for free.
//!
//! # Large files are never held whole
//!
//! Every operation on a large file — hashing it into a block map, serving a
//! block, checking which blocks are already here, rebuilding it — goes through
//! [`FileSystem::read_at`] a block at a time. An earlier version read the whole
//! file for each of those, which was fine on the test corpus and would have
//! meant a 20 GiB allocation on a real one, against a whole-process budget of
//! 300 MiB.
//!
//! # Blocks that arrive are kept
//!
//! Arriving blocks are staged in a **partial file** under the control directory
//! rather than accumulated in memory, so an interrupted transfer resumes instead
//! of starting over. The partial needs no bookkeeping of its own: hashing its
//! blocks against the wanted map says exactly which ones are good, so a partial
//! left over from an older version of the file is not a special case — its
//! blocks simply do not match and are re-fetched.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::CONTROL_DIR;
use crate::applier::Applier;
use crate::fs::{FileSystem, Result};
use crate::index::ContentHash;
use crate::versions::VersionVector;

/// Files at or below this go whole, inside a bundle. Above it, block by block.
///
/// 64 KiB covers 95% of the real corpus, and a file this size is not worth the
/// bookkeeping of a block map.
pub const BUNDLE_MAX: u64 = 64 * 1024;

/// Bytes per bundle frame. Large enough that per-exchange latency disappears,
/// small enough to stay a reasonable unit of retry.
pub const BUNDLE_TARGET: usize = 4 * 1024 * 1024;

/// Block size for large files. Matches the granularity at which edits tend to
/// be localised without making the block map itself large.
pub const BLOCK: usize = 1024 * 1024;

/// One file inside a bundle, with the history needed to decide what to do
/// with it.
///
/// The version travels **with the content**, not with the reconciliation
/// summary. Putting it in `ItemRef` would fold it into the range fingerprints,
/// so two peers holding identical bytes under different histories would
/// summarise differently and re-exchange the whole range forever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundledFile {
    pub path: String,
    /// `None` means the peer deleted this path. A deletion travels the same road
    /// as an edit because it is the same kind of claim about the same path.
    pub content: Option<Vec<u8>>,
    /// For a deletion: the hash of the content it removed. What lets "I deleted
    /// exactly the bytes you hold" win even when the histories have diverged.
    pub was: Option<ContentHash>,
    pub version: VersionVector,
}

/// A frame of small files, sent as one message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub files: Vec<BundledFile>,
}

impl Bundle {
    pub fn bytes(&self) -> usize {
        self.files
            .iter()
            .map(|f| f.content.as_ref().map_or(0, |c| c.len()))
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// How a file should travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Small enough to go whole, inside a bundle.
    Bundled,
    /// Large enough to be worth a block map.
    Blocks,
}

pub fn route_for(size: u64) -> Route {
    if size <= BUNDLE_MAX {
        Route::Bundled
    } else {
        Route::Blocks
    }
}

/// The hash of one block of a large file.
///
/// Not a content hash, and its own type so it cannot be used as one: a hash
/// derived from block hashes once stood in for a file's content hash in a
/// conflict, and both machines won it. See [`crate::index::ContentHash`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BlockHash([u8; 32]);

impl BlockHash {
    /// The hash of one block's bytes.
    pub fn of(block: &[u8]) -> Self {
        Self(*blake3::hash(block).as_bytes())
    }

    /// Bytes this program stored as a block hash, read back as one.
    pub fn from_stored(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for BlockHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let short: String = self.0[..4].iter().map(|b| format!("{b:02x}")).collect();
        write!(f, "block#{short}")
    }
}

/// Splits a buffer into block hashes.
pub fn block_map(content: &[u8]) -> Vec<BlockHash> {
    content.chunks(BLOCK).map(BlockHash::of).collect()
}

fn join(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in rel.split('/') {
        p.push(c);
    }
    p
}

/// Where a partly transferred file is staged.
///
/// Named by the hash of the relative path rather than by the path itself, so a
/// nested path needs no directory tree here and no path of any length or shape
/// can escape the directory.
pub fn partial_path(root: &Path, rel: &str) -> PathBuf {
    let name = blake3::hash(rel.as_bytes()).to_hex().to_string();
    root.join(CONTROL_DIR).join("partial").join(name)
}

/// Hashes one block of a file without reading the rest of it.
///
/// `None` when the file ends before the block starts — which is the ordinary
/// answer for a partial file that has not received this block yet, not an error.
fn hash_block_at<F: FileSystem>(fs: &F, path: &Path, index: u32) -> Result<Option<BlockHash>> {
    let buf = match fs.read_at(path, index as u64 * BLOCK as u64, BLOCK) {
        Ok(b) => b,
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e),
    };
    if buf.is_empty() {
        return Ok(None);
    }
    Ok(Some(BlockHash::of(&buf)))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TransferStats {
    pub bundles: u64,
    pub bundled_files: u64,
    pub bundled_bytes: u64,
    pub block_files: u64,
    pub blocks_sent: u64,
    pub block_bytes: u64,
    /// Blocks the receiver already had, so they never crossed the wire. This is
    /// the number that says whether block-level transfer is earning its keep.
    pub blocks_skipped: u64,
    /// Files that disappeared before they could be read. Routine on a live
    /// folder; the next pass will notice.
    pub vanished: u64,
}

impl TransferStats {
    /// Bytes that would have moved had whole files been sent instead.
    pub fn bytes_saved_by_blocks(&self) -> u64 {
        self.blocks_skipped * BLOCK as u64
    }
}

/// What [`Sender::bundle`] read: paths and their contents, versions not yet
/// attached.
pub type BundleRead = Vec<(String, Vec<u8>)>;

/// The side that has the bytes.
pub struct Sender<'a, F: FileSystem> {
    fs: &'a F,
    root: PathBuf,
}

impl<'a, F: FileSystem> Sender<'a, F> {
    pub fn new(fs: &'a F, root: impl Into<PathBuf>) -> Self {
        Self {
            fs,
            root: root.into(),
        }
    }

    /// Reads files until the budget is reached.
    ///
    /// Returns the contents and how many of `paths` were consumed, so the caller
    /// can keep going from there. A file that vanished is skipped, not fatal.
    ///
    /// Contents only — the caller attaches each file's version, because that
    /// lives in the index and this type deliberately knows nothing about it.
    pub fn bundle(&self, paths: &[String], budget: usize) -> Result<(BundleRead, usize, u64)> {
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut used = 0usize;
        let mut taken = 0usize;
        let mut vanished = 0u64;

        for path in paths {
            taken += 1;
            let full = join(&self.root, path);
            // The index said this file was small, and it may since have grown:
            // a log indexed at ten kilobytes is not read whole into memory at
            // ten gigabytes on the strength of that. Skipped like a file that
            // vanished — the next scan records its size, and the session after
            // sends it by block map.
            match self.fs.metadata(&full) {
                Ok(m) if m.len > budget.max(BUNDLE_TARGET) as u64 => {
                    vanished += 1;
                    continue;
                }
                Ok(_) => {}
                Err(e) if e.is_not_found() => {
                    vanished += 1;
                    continue;
                }
                Err(e) => return Err(e),
            }
            let content = match self.fs.read(&full) {
                Ok(c) => c,
                Err(e) if e.is_not_found() => {
                    vanished += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };
            used += content.len();
            files.push((path.clone(), content));
            // Checked after pushing, so a single file larger than the budget
            // still travels rather than wedging the loop.
            if used >= budget {
                break;
            }
        }
        Ok((files, taken, vanished))
    }

    /// The block hashes of a large file, for the receiver to compare against.
    pub fn block_map_of(&self, path: &str) -> Result<Vec<BlockHash>> {
        Ok(self.block_map_and_hash(path)?.0)
    }

    /// The block hashes of a large file and the content hash of the same bytes.
    ///
    /// Read a block at a time. Hashing a 20 GiB file must not cost 20 GiB of
    /// memory, and this is called on every large file that differs.
    ///
    /// The content hash comes from the same reads as the blocks, so it is the
    /// hash of exactly what the map describes, even when the file changes
    /// while it is being read. It is the number reconciliation and conflict
    /// resolution speak in; nothing derived from the block hashes is.
    pub fn block_map_and_hash(&self, path: &str) -> Result<(Vec<BlockHash>, ContentHash)> {
        let full = join(&self.root, path);
        let len = self.fs.metadata(&full)?.len;
        let count = len.div_ceil(BLOCK as u64);

        let mut out = Vec::with_capacity(count as usize);
        let mut whole = blake3::Hasher::new();
        for i in 0..count {
            let buf = self.fs.read_at(&full, i * BLOCK as u64, BLOCK)?;
            if buf.is_empty() {
                // Truncated under us between the stat and the read. The map
                // describes what is there now; the peer's hash check is what
                // notices, and the next session re-reconciles.
                break;
            }
            out.push(BlockHash::of(&buf));
            whole.update(&buf);
        }
        Ok((out, ContentHash::finish(&whole)))
    }

    /// The requested blocks, by index. Every one of them in memory at once, so
    /// for a handful — a session serves a peer's requests through
    /// [`Sender::block`], one at a time.
    pub fn blocks(&self, path: &str, indices: &[u32]) -> Result<Vec<(u32, Vec<u8>)>> {
        let mut out = Vec::with_capacity(indices.len());
        for &i in indices {
            if let Some(buf) = self.block(path, i)? {
                out.push((i, buf));
            }
        }
        Ok(out)
    }

    /// One block of a file, or `None` past its end — or once the file has gone,
    /// which on a live folder is routine between a block map and the request
    /// that follows it. The peer's own check notices what never arrived.
    pub fn block(&self, path: &str, index: u32) -> Result<Option<Vec<u8>>> {
        match self
            .fs
            .read_at(&join(&self.root, path), index as u64 * BLOCK as u64, BLOCK)
        {
            Ok(buf) if buf.is_empty() => Ok(None),
            Ok(buf) => Ok(Some(buf)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// The side that wants them.
pub struct Receiver<'a, F: FileSystem> {
    fs: &'a F,
    root: PathBuf,
}

impl<'a, F: FileSystem> Receiver<'a, F> {
    pub fn new(fs: &'a F, root: impl Into<PathBuf>) -> Self {
        Self {
            fs,
            root: root.into(),
        }
    }

    /// Which of a file's blocks this side does not already have.
    ///
    /// Two places count as having it. The **destination** covers the dominant
    /// case, a file edited in one place keeping every other block. The
    /// **partial** covers the other one: a transfer that was cut off last time
    /// and should not start over.
    pub fn missing_blocks(&self, path: &str, want: &[BlockHash]) -> Result<Vec<u32>> {
        Ok(self
            .locate(path, want)?
            .into_iter()
            .enumerate()
            .filter(|(_, src)| src.is_none())
            .map(|(i, _)| i as u32)
            .collect())
    }

    /// Records arriving blocks, so an interrupted transfer resumes rather than
    /// restarting.
    ///
    /// Written straight through to the partial file: holding them in memory
    /// until the file is complete is what made a 20 GiB transfer a 20 GiB
    /// allocation, and losing them on a dropped connection is what made it start
    /// from zero.
    pub fn stage(&self, path: &str, blocks: &[(u32, Vec<u8>)]) -> Result<()> {
        if blocks.is_empty() {
            return Ok(());
        }
        let part = partial_path(&self.root, path);
        if let Some(parent) = part.parent() {
            crate::fs::create_dirs_in(self.fs, &self.root, parent)?;
        }
        for (index, data) in blocks {
            let at = *index as u64 * BLOCK as u64;
            self.fs.write_at(&part, at, data)?;
            // A short block is the file's last, so the partial ends with it.
            // Left longer — staged for an older, bigger version of the file —
            // the last block read back would run on into that version's bytes,
            // never match its hash, and be fetched again every session: measured
            // live as a 335 MB .pdb stuck at "осталось 1" for hours.
            if data.len() < BLOCK {
                self.fs.set_len(&part, at + data.len() as u64)?;
            }
        }
        Ok(())
    }

    /// Bytes already staged towards `want`. What a resumed transfer will not
    /// ask for again.
    pub fn staged_bytes(&self, path: &str, want: &[BlockHash]) -> Result<u64> {
        let part = partial_path(&self.root, path);
        let mut total = 0u64;
        for (i, h) in want.iter().enumerate() {
            if hash_block_at(self.fs, &part, i as u32)?.as_ref() == Some(h) {
                total += self
                    .fs
                    .read_at(&part, i as u64 * BLOCK as u64, BLOCK)?
                    .len() as u64;
            }
        }
        Ok(total)
    }

    /// Writes the finished file into place through the applier, one block at a
    /// time, and clears the partial.
    ///
    /// `false` means a block is still missing — the transfer is incomplete, and
    /// saying so beats writing a file with a hole in it and recording it as
    /// done. Nothing is touched in that case, so the next session simply
    /// continues.
    pub fn finish(&self, path: &str, want: &[BlockHash], applier: &Applier<'_, F>) -> Result<bool> {
        let located = self.locate(path, want)?;
        if located.iter().any(|s| s.is_none()) {
            return Ok(false);
        }

        let dest = join(&self.root, path);
        let part = partial_path(&self.root, path);
        let fs = self.fs;
        let wanted: Vec<BlockHash> = want.to_vec();

        // Lazily consumed inside `write_streamed`, so the file passes through
        // one block at a time and never exists whole in memory.
        let chunks = located.into_iter().enumerate().map(move |(i, src)| {
            let from = match src.expect("checked above") {
                Source::Destination => &dest,
                Source::Partial => &part,
            };
            let buf = fs.read_at(from, i as u64 * BLOCK as u64, BLOCK)?;
            // Re-checked here, not only in `locate`. The source can change
            // between the two, and a wrong byte written under the right name is
            // the one failure this whole design exists to prevent.
            if BlockHash::of(&buf) != wanted[i] {
                return Err(crate::fs::Error::Io(std::io::Error::other(format!(
                    "block {i} changed under the transfer"
                ))));
            }
            Ok(buf)
        });

        applier.write_streamed(path, chunks)?;
        // The file is in place. A partial that will not go is clutter, and
        // reporting it as a failure left a finished file unrecorded.
        match self.discard(path) {
            Err(e) if e.is_simulated_crash() => Err(e),
            _ => Ok(true),
        }
    }

    /// Drops a partial file. Absent is the desired state, not a failure.
    pub fn discard(&self, path: &str) -> Result<()> {
        match self.fs.remove(&partial_path(&self.root, path)) {
            Ok(()) => Ok(()),
            Err(e) if e.is_not_found() => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Where each wanted block can be found, or `None` where it cannot.
    ///
    /// Everything is decided by hashing what is on disk against the wanted map,
    /// so a partial left over from an older version of the file needs no
    /// special handling — its blocks simply do not match and are re-fetched.
    fn locate(&self, path: &str, want: &[BlockHash]) -> Result<Vec<Option<Source>>> {
        let dest = join(&self.root, path);
        let part = partial_path(&self.root, path);
        let mut out = Vec::with_capacity(want.len());
        for (i, h) in want.iter().enumerate() {
            let i = i as u32;
            if hash_block_at(self.fs, &dest, i)?.as_ref() == Some(h) {
                out.push(Some(Source::Destination));
            } else if hash_block_at(self.fs, &part, i)?.as_ref() == Some(h) {
                out.push(Some(Source::Partial));
            } else {
                out.push(None);
            }
        }
        Ok(out)
    }
}

/// Where a block of a file being rebuilt can be read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The version already on disk under its final name — the block was not
    /// edited, so it never had to cross the wire.
    Destination,
    /// Staged by this or an earlier session.
    Partial,
}

/// Splits a set of paths into the two routes, given their sizes.
///
/// Sizes come from the index rather than the filesystem: reconciliation already
/// knows them, and asking the disk again would be one stat per file for nothing.
pub fn route_all<'a, I>(paths: I) -> (Vec<String>, Vec<String>)
where
    I: IntoIterator<Item = (&'a str, u64)>,
{
    let mut small = Vec::new();
    let mut large = Vec::new();
    for (path, size) in paths {
        match route_for(size) {
            Route::Bundled => small.push(path.to_string()),
            Route::Blocks => large.push(path.to_string()),
        }
    }
    (small, large)
}
