//! The on-disk index.
//!
//! Phase 0 measured 398 MiB just to hold 2M paths in a `Vec` (§3), so an
//! in-memory index was never an option. Everything here is built around
//! streaming entries to disk as the scanner produces them.
//!
//! # Schema
//!
//! ```text
//! files:    (folder, path)      → FileMeta          primary, ordered for prefix scans
//! byid:     (folder, file_id)   → path              deletions and renames
//! byhash:   (hash, folder, path) → ()               rename detection, dedup,
//!                                                    "is this file anywhere else"
//! versions: (folder, path)      → VersionVector     who edited what, and when
//! ```
//!
//! # Deletions are rows, not absences
//!
//! A deleted path keeps its row, with [`FileMeta::DELETED`] set, and claims
//! [`Claim::Deleted`] for it. That is what lets a deletion cross
//! the wire at all: reconciliation compares fingerprints over (path, hash), so a
//! peer that deleted a file and a peer that never had it now summarise
//! differently, and the difference is found by the same machinery as any other.
//!
//! Removing the row instead — which is what the first version did — makes those
//! two peers indistinguishable, and the only safe reading of that is "the file
//! has not arrived yet". Deletions would never propagate, which is exactly the
//! state this was in.
//!
//! Tombstones are not kept forever; see [`Index::sweep_tombstones`].
//!
//! # Version vectors live beside the meta, not inside it
//!
//! [`FileMeta`] is a fixed 80 bytes and a vector is not fixed-size. Putting it
//! in a second table keeps the primary record compact — the thing that lets 2M
//! files fit — and keeps the scanner's hot path, which does not care about
//! vectors, reading the same bytes it always did.
//!
//! `byid` is not an optimisation. Phase 0 arrived at it from two directions:
//! the unprivileged USN journal omits filenames, so a deletion can only be
//! identified by file reference number (§1); and FSEvents delivers renames as
//! two unlinked events that can only be rejoined by inode (§2). Neither
//! platform's change feed is self-describing, and both need a stable id.
//!
//! `byhash` makes rename detection free: a file that vanishes and reappears
//! with the same content hash transfers zero bytes.
//!
//! # Why no storage trait
//!
//! [`crate::fs::FileSystem`] earns its indirection by making crash injection
//! possible. A store abstraction would not: an embedded database does its own
//! filesystem calls, below our seam, so the crash sweep cannot reach inside it
//! and we simply rely on its ACID guarantees. What the sweep *does* cover is the
//! interaction — that the index is committed only after the data it describes is
//! durable. Swapping engines means rewriting this one file.
//!
//! # Key encoding
//!
//! Keys are byte strings, encoded by hand rather than through a derive: the
//! ordering is load-bearing. `folder` is big-endian so that keys sort by folder
//! first and then bytewise by path, which is what makes a prefix range scan
//! return exactly one folder's subtree.

use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition};

use crate::net::PeerId;
use crate::versions::VersionVector;

pub type FolderId = u64;
/// FRN on Windows, inode on macOS. 0 means "unknown".
pub type FileId = u64;

/// The BLAKE3 hash of a file's bytes, and nothing else.
///
/// Its own type because "a 32-byte hash" meant three things in this engine —
/// a file's content, a block's, and the all-zero stand-in a deletion
/// reconciles as — and two bugs that each cost the live pair its convergence
/// came from passing one where another was meant. The stand-in was recorded as
/// a live file's content, and 297 identical files were re-fetched every
/// session (2026-09-11). A hash of block hashes was compared as one, and a
/// conflict over a 68 KB file was won by both machines at once (2026-10-12).
/// A value of this type is made by hashing bytes, or read back from where
/// this program stored one; nothing else converts into it, so neither
/// mistake compiles:
///
/// ```compile_fail
/// use syncapp_core::index::{Claim, ContentHash};
/// fn record(_: ContentHash) {}
/// record(Claim::Deleted); // a deletion has no bytes to record
/// ```
///
/// ```compile_fail
/// use syncapp_core::index::ContentHash;
/// use syncapp_core::transfer::BlockHash;
/// fn record(_: ContentHash) {}
/// record(BlockHash::of(b"one block")); // a block is not the file
/// ```
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    std::hash::Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(transparent)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// The hash of these bytes.
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// The hash of everything fed to `hasher`.
    pub fn finish(hasher: &blake3::Hasher) -> Self {
        Self(*hasher.finalize().as_bytes())
    }

    /// Bytes this program stored as a content hash — an index row, a frame
    /// from a peer — read back as one.
    pub fn from_stored(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Short form for logs. Never for comparison.
    pub fn short(&self) -> String {
        self.0[..4].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// All zeros: no hash of real bytes, the empty input included. Only a
    /// damaged or very old row reads back this way. See
    /// [`FileMeta::looks_unchanged`].
    pub(crate) fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }
}

impl std::fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.short())
    }
}

/// What one machine says it holds at one path, for reconciliation: a live
/// file with these bytes, or a deletion.
///
/// A deletion has to be *something* rather than an absence, because
/// reconciliation summarises what each side claims and a deletion only
/// travels if it changes that summary. It used to be a content hash of all
/// zeros, which any code holding a "hash" could record as a file's content —
/// and did. As its own variant it can only be turned into a content hash by
/// asking, and the answer for a deletion is `None`.
///
/// The order is not arbitrary. [`crate::versions::resolve`] breaks a genuinely
/// concurrent conflict by keeping the larger claim, and a deletion is smaller
/// than any content, so an edit beats a delete whenever the two happened
/// without knowledge of each other — the safe direction.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum Claim {
    Deleted,
    Live(ContentHash),
}

impl Claim {
    /// The bytes claimed, unless the claim is a deletion.
    pub fn content(&self) -> Option<ContentHash> {
        match self {
            Claim::Live(h) => Some(*h),
            Claim::Deleted => None,
        }
    }

    pub fn is_deleted(&self) -> bool {
        matches!(self, Claim::Deleted)
    }

    /// What the claim contributes to a fingerprint. A deletion is all zeros,
    /// which the hash of real bytes never is, so summaries written before this
    /// type existed are the summaries written now.
    pub fn fingerprint_bytes(&self) -> [u8; 32] {
        match self {
            Claim::Live(h) => h.0,
            Claim::Deleted => [0u8; 32],
        }
    }
}

impl PartialOrd for Claim {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Claim {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.fingerprint_bytes().cmp(&other.fingerprint_bytes())
    }
}

const FILES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("files");
const BYID: TableDefinition<&[u8], &[u8]> = TableDefinition::new("byid");
const BYHASH: TableDefinition<&[u8], ()> = TableDefinition::new("byhash");
/// Encoded [`crate::versions::VersionVector`] per path. Absent means empty.
const VERSIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("versions");
/// Small counters, currently just the scan generation per folder.
const STATE: TableDefinition<&[u8], u64> = TableDefinition::new("state");
/// Opaque per-folder blobs, currently the watcher's saved position.
const STATE_BLOB: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state_blob");
/// What a receiving session is about to write, declared before the bytes land.
/// Empty except while a receive is in flight — see [`Intent`].
const INTENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("intents");

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("index: {0}")]
    Db(String),
    #[error("index: corrupt record: {0}")]
    Corrupt(&'static str),
    /// The folder, or its `.syncignore`, cannot be read right now. Nothing was
    /// concluded and nothing was recorded; ask again when it can.
    #[error("the folder cannot be read right now: {0}")]
    Unreachable(String),
}

macro_rules! db_err {
    ($e:expr) => {
        $e.map_err(|e| Error::Db(e.to_string()))
    };
}

/// What the index records about one file.
///
/// Encoded as a fixed 80 bytes, which keeps the store compact: at 2M files the
/// values alone are 160 MB, and there is no serialisation format to version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub size: u64,
    /// For a live file, its modification time. For a tombstone, **when it was
    /// deleted** — which is what [`Index::sweep_tombstones`] ages them out on.
    pub mtime_ns: i64,
    pub file_id: FileId,
    /// The file's bytes; for a tombstone, the bytes the deletion removed.
    pub content_hash: ContentHash,
    /// The local edit counter. The full history is in the `versions` table;
    /// this is kept because the scanner writes it without needing to read one.
    pub version: u64,
    /// Which scan last saw this file. See [`Index::sweep_stale`].
    pub generation: u64,
    /// Currently only [`FileMeta::DELETED`].
    pub flags: u64,
}

pub const META_BYTES: usize = 80;
/// What the record was before flags were added. Decoding accepts it and reads
/// the flags as zero, so an index written by an older build opens rather than
/// reporting itself corrupt.
const META_BYTES_V1: usize = 72;

impl FileMeta {
    /// The path was deleted. The row survives so the deletion can propagate.
    pub const DELETED: u64 = 1 << 0;

    pub fn is_deleted(&self) -> bool {
        self.flags & Self::DELETED != 0
    }

    /// The tombstone for a path, recording when it went and **what** went.
    ///
    /// `was` is the hash of the content the deletion removed, and it is what
    /// lets a deletion beat a stale copy even when the version vectors have
    /// diverged: "I deleted exactly these bytes" is decidable without trusting
    /// either history. The row still *claims* a deletion — see
    /// [`FileMeta::claim`] — or the deletion would be invisible on the wire.
    pub fn tombstone(at_ns: i64, generation: u64, was: ContentHash) -> Self {
        FileMeta {
            size: 0,
            mtime_ns: at_ns,
            file_id: 0,
            content_hash: was,
            version: 0,
            generation,
            flags: Self::DELETED,
        }
    }

    /// What this row claims in reconciliation: the content for a live file, a
    /// deletion for a deleted one. A tombstone remembers the hash it deleted in
    /// `content_hash`, and claiming *that* would make the deletion
    /// indistinguishable from the file it deleted.
    pub fn claim(&self) -> Claim {
        if self.is_deleted() {
            Claim::Deleted
        } else {
            Claim::Live(self.content_hash)
        }
    }

    fn encode(&self) -> [u8; META_BYTES] {
        let mut b = [0u8; META_BYTES];
        b[0..8].copy_from_slice(&self.size.to_le_bytes());
        b[8..16].copy_from_slice(&self.mtime_ns.to_le_bytes());
        b[16..24].copy_from_slice(&self.file_id.to_le_bytes());
        b[24..56].copy_from_slice(self.content_hash.as_bytes());
        b[56..64].copy_from_slice(&self.version.to_le_bytes());
        b[64..72].copy_from_slice(&self.generation.to_le_bytes());
        b[72..80].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < META_BYTES_V1 {
            return Err(Error::Corrupt("meta too short"));
        }
        let mut content_hash = [0u8; 32];
        content_hash.copy_from_slice(&b[24..56]);
        Ok(FileMeta {
            size: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            mtime_ns: i64::from_le_bytes(b[8..16].try_into().unwrap()),
            file_id: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            content_hash: ContentHash::from_stored(content_hash),
            version: u64::from_le_bytes(b[56..64].try_into().unwrap()),
            generation: u64::from_le_bytes(b[64..72].try_into().unwrap()),
            flags: if b.len() >= META_BYTES {
                u64::from_le_bytes(b[72..80].try_into().unwrap())
            } else {
                0
            },
        })
    }

    /// Whether the file looks unchanged since this was recorded.
    ///
    /// Phase 0's rule: never rehash unless this tuple moved (§3). Reading a
    /// cold small file costs ~190 µs against ~0.9 µs to stat it, so the whole
    /// scanner design rests on this comparison being trusted.
    ///
    /// A tombstone never looks unchanged: a file that exists at a path the
    /// index has as deleted is a revival, however its stat tuple compares to
    /// the moment of the deletion, and it has to be read and versioned as one.
    ///
    /// Neither does a live row whose hash is all zeros. Blake3 of real
    /// content is never all zeros, so such a row is not a content hash at all —
    /// it is damage, and the only way back is to read the file. Trusting the
    /// stat tuple here is what would make the damage permanent: the bytes on
    /// disk never move again, so nothing else would ever reread them, and the
    /// row would reconcile as zeros against a peer's real hash for ever. Seen
    /// live on 297 rows that a mid-session revival had written this way; the
    /// two folders were byte-for-byte identical and still re-fetched every
    /// one of them every session. Rehashing costs one read, once.
    pub fn looks_unchanged(&self, size: u64, mtime_ns: i64, file_id: FileId) -> bool {
        !self.is_deleted()
            && !self.content_hash.is_zero()
            && self.size == size
            && self.mtime_ns == mtime_ns
            && (self.file_id == file_id || self.file_id == 0 || file_id == 0)
    }
}

/// What a receiving session is about to do to a path, written down before it
/// does it.
///
/// A receive is durable-first: the bytes are flushed and renamed into place,
/// and only then is the hash recorded. A daemon killed between those two — a
/// `taskkill /F`, a power cut, a session abandoned on an error — leaves the
/// file new on disk and old in the index. The next scan rehashes it, finds a
/// hash the index does not know, and records a **local edit** for content the
/// peer authored. Nothing rewrites that counter afterwards, and reconciliation
/// compares only `(path, hash)` — version vectors never cross the wire — so the
/// invented history cannot be noticed or healed. It waits until the peer's next
/// real edit, which then reads as concurrent: a conflict settled by the larger
/// hash, which is recency-blind and can hand the older file back. Measured live
/// on 2026-09-14: four files written on one machine, four conflicts, two of them
/// resolved to the stale copy.
///
/// An intent closes that. A scan finding a row whose declared hash is exactly
/// what it just read off the disk *finishes* the interrupted receive — adopting
/// the peer's history — instead of misreading it as local work.
///
/// It is never a claim about content. Nothing that answers "what do you have" —
/// not [`Index::get`], not `recon_hash`, not a fingerprint — reads this table.
/// It is consulted only after the real bytes have been hashed, and honoured
/// only on an exact match, so a wrong or stale intent can do nothing but fail
/// to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// What is about to be there: the bytes the peer said it was sending, or
    /// a deletion being applied on its say-so.
    pub claim: Claim,
    /// The history to adopt once that is confirmed on disk.
    pub version: VersionVector,
    /// When it was declared, for the sweep that drops the ones nothing finished.
    pub at_ns: i64,
}

impl Intent {
    /// Flag byte (1 for a deletion), then the timestamp, then the hash —
    /// zeros for a deletion — then the vector. Fixed prefix so a truncated row
    /// is detectably short rather than silently misread.
    pub fn encode(&self) -> Vec<u8> {
        let vv = self.version.encode();
        let mut out = Vec::with_capacity(41 + vv.len());
        out.push(u8::from(self.claim.is_deleted()));
        out.extend_from_slice(&self.at_ns.to_le_bytes());
        out.extend_from_slice(&self.claim.fingerprint_bytes());
        out.extend_from_slice(&vv);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 41 {
            return None;
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&bytes[9..41]);
        let claim = if bytes[0] != 0 {
            Claim::Deleted
        } else {
            Claim::Live(ContentHash::from_stored(raw))
        };
        Some(Self {
            claim,
            version: VersionVector::decode(&bytes[41..])?,
            at_ns: i64::from_le_bytes(bytes[1..9].try_into().ok()?),
        })
    }
}

fn key_path(folder: FolderId, path: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(8 + path.len());
    k.extend_from_slice(&folder.to_be_bytes());
    k.extend_from_slice(path.as_bytes());
    k
}

fn key_id(folder: FolderId, id: FileId) -> [u8; 16] {
    let mut k = [0u8; 16];
    k[0..8].copy_from_slice(&folder.to_be_bytes());
    k[8..16].copy_from_slice(&id.to_be_bytes());
    k
}

fn gen_key(folder: FolderId) -> Vec<u8> {
    let mut k = b"gen:".to_vec();
    k.extend_from_slice(&folder.to_be_bytes());
    k
}

fn watch_key(folder: FolderId) -> Vec<u8> {
    let mut k = b"watch:".to_vec();
    k.extend_from_slice(&folder.to_be_bytes());
    k
}

fn key_hash(hash: &ContentHash, folder: FolderId, path: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(32 + 8 + path.len());
    k.extend_from_slice(hash.as_bytes());
    k.extend_from_slice(&folder.to_be_bytes());
    k.extend_from_slice(path.as_bytes());
    k
}

/// Upper bound for a prefix range scan: the prefix with its last byte bumped.
/// `None` when every byte is 0xFF, meaning the scan runs to the end.
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xFF {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

/// Page cache size. Measured at 2M entries: resident memory tracks this almost
/// exactly, at roughly cache + 40 MiB, while ingest rate barely moves —
/// 37 k/sec at 32 MiB against 43 k/sec at 128 MiB. 64 MiB lands at ~100 MiB
/// resident, which leaves most of the 200 MiB process budget for the scanner
/// and hasher rather than spending it here.
pub const DEFAULT_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Entries per write transaction during a bulk scan.
///
/// The number of commits is what matters, not the batch size: at 2M entries,
/// twenty commits ingest at 26 k/sec and two at 40 k/sec. Commits are where a
/// copy-on-write B-tree pays, because the previous root has to stay alive until
/// the new one is durable — which is also why any run with two or more commits
/// occupies twice the disk of a single-transaction run.
///
/// Larger is faster, and the cost of going too large is only lost progress: an
/// interrupted scan rolls its batch back and rescans it. It is never incorrect.
pub const DEFAULT_INGEST_BATCH: usize = 500_000;

/// How long a tombstone is kept.
///
/// The number is a trade with one bad side. Too short and a peer that was away
/// longer than this reconnects, finds no record of the deletion, and offers the
/// file back as new — a deleted file returning from the dead, which is the
/// failure people actually notice. Too long and the index carries rows for files
/// nobody remembers. Ninety days is longer than a laptop is plausibly shut in a
/// drawer and short enough that a churning folder does not accumulate forever.
pub const DEFAULT_TOMBSTONE_TTL: std::time::Duration =
    std::time::Duration::from_secs(90 * 24 * 60 * 60);

/// Wall-clock nanoseconds. Used only for ageing tombstones out, never for
/// deciding which version of a file is newer — that is what version vectors are
/// for, and Phase 0 was explicit that clocks on three machines do not agree.
pub fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// See [`Index::totals`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    pub files: u64,
    /// Of the live files.
    pub bytes: u64,
    pub tombstones: u64,
}

pub struct Index {
    db: Database,
}

impl Index {
    /// Opens or creates the index with [`DEFAULT_CACHE_BYTES`].
    pub fn open_default(path: &Path) -> Result<Self> {
        Self::open(path, DEFAULT_CACHE_BYTES)
    }

    /// Opens or creates the index.
    ///
    /// `cache_bytes` caps the page cache, which is what keeps resident memory
    /// under control on a large corpus. Phase 1 targets under 200 MiB at 2M
    /// files — below what Phase 0 spent on the path list alone.
    pub fn open(path: &Path, cache_bytes: usize) -> Result<Self> {
        let db = db_err!(Database::builder().set_cache_size(cache_bytes).create(path))?;
        // Create the tables up front so readers never race a missing table.
        let txn = db_err!(db.begin_write())?;
        {
            db_err!(txn.open_table(FILES))?;
            db_err!(txn.open_table(BYID))?;
            db_err!(txn.open_table(BYHASH))?;
            db_err!(txn.open_table(VERSIONS))?;
            db_err!(txn.open_table(STATE))?;
            db_err!(txn.open_table(STATE_BLOB))?;
            db_err!(txn.open_table(INTENTS))?;
        }
        db_err!(txn.commit())?;
        Ok(Self { db })
    }

    /// Starts a write batch. Nothing is visible or durable until
    /// [`Ingest::commit`].
    pub fn ingest(&self) -> Result<Ingest> {
        Ok(Ingest {
            txn: Some(db_err!(self.db.begin_write())?),
            n: 0,
        })
    }

    pub fn get(&self, folder: FolderId, path: &str) -> Result<Option<FileMeta>> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let key = key_path(folder, path);
        match db_err!(table.get(key.as_slice()))? {
            Some(v) => Ok(Some(FileMeta::decode(v.value())?)),
            None => Ok(None),
        }
    }

    /// A path's edit history. An absent row is an empty vector: a file nobody
    /// has recorded an edit to has no history, which is the same thing.
    pub fn version_of(&self, folder: FolderId, path: &str) -> Result<VersionVector> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(VERSIONS))?;
        let key = key_path(folder, path);
        Ok(match db_err!(table.get(key.as_slice()))? {
            Some(v) => VersionVector::decode(v.value())
                .ok_or(Error::Corrupt("version vector does not decode"))?,
            None => VersionVector::new(),
        })
    }

    /// The path a file id currently occupies. This is how a deletion reported
    /// by the change feed — which carries an id and no name — becomes a path.
    pub fn path_of(&self, folder: FolderId, id: FileId) -> Result<Option<String>> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(BYID))?;
        match db_err!(table.get(key_id(folder, id).as_slice()))? {
            Some(v) => Ok(Some(
                String::from_utf8(v.value().to_vec())
                    .map_err(|_| Error::Corrupt("path is not utf-8"))?,
            )),
            None => Ok(None),
        }
    }

    /// Everything already known to have this content. A non-empty answer means
    /// a rename or a duplicate, and nothing needs transferring.
    pub fn by_hash(&self, hash: &ContentHash) -> Result<Vec<(FolderId, String)>> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(BYHASH))?;
        let start = hash.as_bytes().to_vec();
        let mut out = Vec::new();
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        for row in iter {
            let (k, _) = db_err!(row)?;
            let k = k.value();
            if k.len() < 40 {
                return Err(Error::Corrupt("byhash key too short"));
            }
            let folder = u64::from_be_bytes(k[32..40].try_into().unwrap());
            let path = String::from_utf8(k[40..].to_vec())
                .map_err(|_| Error::Corrupt("path is not utf-8"))?;
            out.push((folder, path));
        }
        Ok(out)
    }

    /// Removes every entry under `prefix` outright, tombstones included.
    ///
    /// For rows that should never have been there — not for deleting files. A
    /// tombstone *announces* a deletion, and announcing one for a path the
    /// folder never legitimately held makes the peer delete its own copy of
    /// something it was right to keep. The honest repair for an entry that was a
    /// mistake is that it never existed.
    ///
    /// Written for exactly one such mistake: the change feed indexed the
    /// engine's own control directory (see [`crate::walk::is_control_path`]),
    /// and the rows outlive the fix.
    pub fn forget_prefix(&self, folder: FolderId, prefix: &str) -> Result<u64> {
        let rows = self.scan_prefix(folder, prefix)?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut ing = self.ingest()?;
        for (path, _) in &rows {
            ing.remove(folder, path)?;
        }
        ing.commit()?;
        Ok(rows.len() as u64)
    }

    /// Removes every entry — tombstones included — whose path the predicate
    /// matches, outright.
    ///
    /// The same repair as [`Index::forget_prefix`] for rows that are scattered
    /// rather than under one prefix: entries that should never have been there.
    /// Not tombstoned, deliberately — a tombstone announces a deletion, and the
    /// peer would delete a file it was right to keep and carry the announcement
    /// onward. A row that was a mistake is repaired by having never existed.
    pub fn forget_matching<F>(&self, folder: FolderId, matches: F) -> Result<u64>
    where
        F: Fn(&str) -> bool,
    {
        // Streamed: every row of the folder held at once, to find the handful
        // that match, was over a hundred megabytes on every scan.
        let mut doomed: Vec<String> = Vec::new();
        self.for_each(folder, |p, _| {
            if matches(p) {
                doomed.push(p.to_string());
            }
            Ok(())
        })?;
        if doomed.is_empty() {
            return Ok(0);
        }
        let mut ing = self.ingest()?;
        for path in &doomed {
            ing.remove(folder, path)?;
        }
        ing.commit()?;
        Ok(doomed.len() as u64)
    }

    /// Every path in a folder under `prefix`, in order.
    pub fn scan_prefix(&self, folder: FolderId, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let start = key_path(folder, prefix);
        let mut out = Vec::new();
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        for row in iter {
            let (k, v) = db_err!(row)?;
            let k = k.value();
            let path = String::from_utf8(k[8..].to_vec())
                .map_err(|_| Error::Corrupt("path is not utf-8"))?;
            out.push((path, FileMeta::decode(v.value())?));
        }
        Ok(out)
    }

    /// What lies directly in directory `dir` — empty for the folder root: the
    /// rows of the files there, tombstones included, and the names of the
    /// subdirectories that hold any row at all.
    ///
    /// A skip-scan rather than a prefix scan. Keys sort by path, so a
    /// subdirectory's whole subtree sits between two of the directory's own
    /// files; reading it only to throw it away made "what was directly in the
    /// root" cost a pass over two million rows held in memory at once. Each
    /// subdirectory is stepped over with one seek instead.
    #[allow(clippy::type_complexity)]
    pub fn children(
        &self,
        folder: FolderId,
        dir: &str,
    ) -> Result<(Vec<(String, FileMeta)>, Vec<String>)> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let prefix = if dir.is_empty() {
            key_path(folder, "")
        } else {
            key_path(folder, &format!("{dir}/"))
        };
        let end = prefix_end(&prefix);
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let mut from = prefix.clone();
        loop {
            let iter = match &end {
                Some(e) => db_err!(table.range(from.as_slice()..e.as_slice()))?,
                None => db_err!(table.range(from.as_slice()..))?,
            };
            let mut skip_to = None;
            for row in iter {
                let (k, v) = db_err!(row)?;
                let key = k.value();
                let rest = &key[prefix.len()..];
                match rest.iter().position(|b| *b == b'/') {
                    None => {
                        let path = std::str::from_utf8(&key[8..])
                            .map_err(|_| Error::Corrupt("path is not utf-8"))?;
                        files.push((path.to_string(), FileMeta::decode(v.value())?));
                    }
                    Some(slash) => {
                        let name = std::str::from_utf8(&rest[..slash])
                            .map_err(|_| Error::Corrupt("path is not utf-8"))?;
                        dirs.push(name.to_string());
                        // Past everything under `name/`: the same bytes with
                        // the slash bumped to the next byte up.
                        let mut next = key[..prefix.len() + slash].to_vec();
                        next.push(b'/' + 1);
                        skip_to = Some(next);
                        break;
                    }
                }
            }
            match skip_to {
                Some(next) => from = next,
                None => break,
            }
        }
        Ok((files, dirs))
    }

    /// Streams every entry in a folder, in path order.
    ///
    /// The streaming form exists because the materialising one does not scale:
    /// [`Index::scan_prefix`] is fine for a subtree but collecting two million
    /// entries to compare two folders would spend the memory the index was
    /// built to save.
    pub fn for_each<F>(&self, folder: FolderId, mut f: F) -> Result<u64>
    where
        F: FnMut(&str, &FileMeta) -> Result<()>,
    {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let start = folder.to_be_bytes().to_vec();
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        let mut n = 0u64;
        for row in iter {
            let (k, v) = db_err!(row)?;
            let key = k.value();
            let path =
                std::str::from_utf8(&key[8..]).map_err(|_| Error::Corrupt("path is not utf-8"))?;
            f(path, &FileMeta::decode(v.value())?)?;
            n += 1;
        }
        Ok(n)
    }

    /// Streams one half-open range of paths, `lo` included and `hi` excluded.
    ///
    /// A real range scan, not a filtered full scan. Reconciliation asks about
    /// ranges constantly and its entire value is being cheaper than reading
    /// everything — doing this by scanning the folder and discarding would make
    /// each step O(files) and the algorithm pointless.
    pub fn for_range<F>(&self, folder: FolderId, lo: &str, hi: Option<&str>, mut f: F) -> Result<()>
    where
        F: FnMut(&str, &FileMeta) -> Result<()>,
    {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let start = key_path(folder, lo);
        // Without an upper bound the scan still has to stop at the folder's end,
        // or it would run into the next folder's keys.
        let end = match hi {
            Some(h) => Some(key_path(folder, h)),
            None => prefix_end(&folder.to_be_bytes()),
        };
        let iter = match &end {
            Some(e) => db_err!(table.range(start.as_slice()..e.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        for row in iter {
            let (k, v) = db_err!(row)?;
            let key = k.value();
            let path =
                std::str::from_utf8(&key[8..]).map_err(|_| Error::Corrupt("path is not utf-8"))?;
            f(path, &FileMeta::decode(v.value())?)?;
        }
        Ok(())
    }

    /// Files, bytes and tombstones in one pass: what the panel shows, asked for
    /// after every change. Three passes over the same rows cost three times as
    /// much and could disagree with each other.
    pub fn totals(&self, folder: FolderId) -> Result<Totals> {
        let mut t = Totals::default();
        self.for_each(folder, |_, m| {
            if m.is_deleted() {
                t.tombstones += 1;
            } else {
                t.files += 1;
                t.bytes = t.bytes.saturating_add(m.size);
            }
            Ok(())
        })?;
        Ok(t)
    }

    /// Live files in a folder. **Tombstones are not files** — counting them
    /// would inflate the denominator the deletion guard divides by, which is
    /// exactly the direction that makes the guard let a folder-wipe through.
    pub fn count(&self, folder: FolderId) -> Result<u64> {
        self.count_where(folder, |m| !m.is_deleted())
    }

    /// Deleted paths still remembered. See [`Index::sweep_tombstones`].
    pub fn count_tombstones(&self, folder: FolderId) -> Result<u64> {
        self.count_where(folder, |m| m.is_deleted())
    }

    fn count_where(&self, folder: FolderId, keep: impl Fn(&FileMeta) -> bool) -> Result<u64> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let start = folder.to_be_bytes().to_vec();
        let mut n = 0u64;
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        for row in iter {
            let (_, v) = db_err!(row)?;
            if keep(&FileMeta::decode(v.value())?) {
                n += 1;
            }
        }
        Ok(n)
    }

    /// Total size of the live files in a folder.
    ///
    /// A full range scan like [`Index::count`], so it belongs where that one
    /// does — computed when something changes, not per panel request.
    ///
    /// Worth having because file counts alone hide the shape of a transfer: a
    /// folder of a few large files moves gigabytes while its count sits still
    /// for minutes, since a file exists only once its last block lands.
    pub fn total_bytes(&self, folder: FolderId) -> Result<u64> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(FILES))?;
        let start = folder.to_be_bytes().to_vec();
        let mut total = 0u64;
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        for row in iter {
            let (_, v) = db_err!(row)?;
            let meta = FileMeta::decode(v.value())?;
            if !meta.is_deleted() {
                total = total.saturating_add(meta.size);
            }
        }
        Ok(total)
    }

    /// Bytes the index occupies on disk.
    pub fn size_on_disk(&self, path: &Path) -> u64 {
        std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    }

    /// Allocates the next scan generation for a folder and records it.
    ///
    /// Persisted rather than derived, so a scan started after a restart cannot
    /// reuse a number an earlier scan already wrote.
    pub fn next_generation(&self, folder: FolderId) -> Result<u64> {
        let txn = db_err!(self.db.begin_write())?;
        let next;
        {
            let mut state = db_err!(txn.open_table(STATE))?;
            let key = gen_key(folder);
            let cur = db_err!(state.get(key.as_slice()))?
                .map(|v| v.value())
                .unwrap_or(0);
            next = cur + 1;
            db_err!(state.insert(key.as_slice(), next))?;
        }
        db_err!(txn.commit())?;
        Ok(next)
    }

    /// The generation the last full scan used, without allocating a new one.
    ///
    /// An incremental update stamps entries with this rather than bumping it:
    /// bumping would make every file the update did not touch look stale, and
    /// the next sweep would delete the folder.
    pub fn current_generation(&self, folder: FolderId) -> Result<u64> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(STATE))?;
        Ok(db_err!(table.get(gen_key(folder).as_slice()))?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    /// Stores an opaque watcher position for a folder.
    ///
    /// Save this **after** the changes it covers are in the index, never
    /// before. Losing a position costs a rescan; advancing past unapplied
    /// changes loses them silently — the same ordering rule the applier
    /// follows, for the same reason.
    pub fn set_watch_position(&self, folder: FolderId, pos: &[u8]) -> Result<()> {
        let txn = db_err!(self.db.begin_write())?;
        {
            let mut state = db_err!(txn.open_table(STATE_BLOB))?;
            db_err!(state.insert(watch_key(folder).as_slice(), pos))?;
        }
        db_err!(txn.commit())?;
        Ok(())
    }

    pub fn watch_position(&self, folder: FolderId) -> Result<Option<Vec<u8>>> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(STATE_BLOB))?;
        Ok(db_err!(table.get(watch_key(folder).as_slice()))?.map(|v| v.value().to_vec()))
    }

    /// Turns every entry a scan did not touch into a tombstone, and reports how
    /// many.
    ///
    /// This is how deletions are found. The obvious alternative — remember every
    /// path the walk saw and diff it against the index — is exactly the 398 MiB
    /// that Phase 0 measured and this design exists to avoid (§3). Marking each
    /// entry with the scan that last saw it turns the problem into a streaming
    /// range scan at constant memory.
    ///
    /// **A tombstone, not a removal.** Removing the row leaves this peer looking
    /// exactly like one that never had the file, and no peer can tell those
    /// apart — so the deletion would never travel. `device` is bumped in the
    /// path's vector, which is what makes the deletion win over the copies that
    /// have not heard about it yet, and lose to an edit made concurrently.
    ///
    /// Stale paths are collected in bounded chunks and written in their own
    /// transactions, so neither the scan nor the write holds the whole set.
    ///
    /// Only call this after a scan that completed. A scan interrupted halfway
    /// would leave most of the folder stale, and sweeping then would delete
    /// files that are still there.
    pub fn sweep_stale(&self, folder: FolderId, generation: u64, device: PeerId) -> Result<u64> {
        self.sweep_stale_where(folder, generation, device, |_| Ok(true))
    }

    /// [`Index::sweep_stale`], asking `gone` about each path before burying it.
    ///
    /// What a walk did not list is only a *candidate*. A symlink, a directory
    /// that would not open for a moment, a file under a mount the walk does
    /// not cross: all of those are missing from the walk and present on disk.
    /// Live, seventy-eight links were buried by every hourly scan and dug up
    /// again by the next sync, for eleven days.
    ///
    /// An error from `gone` stops the sweep with that chunk untouched.
    pub fn sweep_stale_where(
        &self,
        folder: FolderId,
        generation: u64,
        device: PeerId,
        mut gone: impl FnMut(&str) -> Result<bool>,
    ) -> Result<u64> {
        const CHUNK: usize = 10_000;
        let now = now_ns();
        let mut removed = 0u64;
        let mut resume: Option<Vec<u8>> = None;

        loop {
            let mut stale: Vec<(String, ContentHash)> = Vec::new();
            let mut last_key: Option<Vec<u8>> = None;
            {
                let txn = db_err!(self.db.begin_read())?;
                let table = db_err!(txn.open_table(FILES))?;
                let start = resume
                    .clone()
                    .unwrap_or_else(|| folder.to_be_bytes().to_vec());
                let folder_prefix = folder.to_be_bytes().to_vec();
                let iter = match prefix_end(&folder_prefix) {
                    Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
                    None => db_err!(table.range(start.as_slice()..))?,
                };
                for row in iter {
                    let (k, v) = db_err!(row)?;
                    let key = k.value().to_vec();
                    // `resume` is inclusive, so skip the row we stopped on.
                    if resume.as_deref() == Some(key.as_slice()) {
                        continue;
                    }
                    let meta = FileMeta::decode(v.value())?;
                    // An existing tombstone is always "stale" — no scan will
                    // ever see the file again. Re-tombstoning it would bump its
                    // vector on every scan, so it would look freshly deleted
                    // forever and never age out.
                    if meta.generation < generation && !meta.is_deleted() {
                        stale.push((
                            String::from_utf8(key[8..].to_vec())
                                .map_err(|_| Error::Corrupt("path is not utf-8"))?,
                            meta.content_hash,
                        ));
                    }
                    last_key = Some(key);
                    if stale.len() >= CHUNK {
                        break;
                    }
                }
            }

            if stale.is_empty() && last_key.is_none() {
                break;
            }
            let mut confirmed = Vec::with_capacity(stale.len());
            for (p, was) in stale {
                if gone(&p)? {
                    confirmed.push((p, was));
                }
            }
            let stale = confirmed;
            if !stale.is_empty() {
                let mut ing = self.ingest()?;
                for (p, was) in &stale {
                    let mut vv = ing.get_version(folder, p)?;
                    vv.bump_over(device, was);
                    ing.tombstone(folder, p, now, generation, *was, &vv)?;
                }
                ing.commit()?;
                removed += stale.len() as u64;
            }
            match last_key {
                Some(k) => resume = Some(k),
                None => break,
            }
        }
        Ok(removed)
    }

    /// Drops tombstones older than `before_ns`, for good.
    ///
    /// They cannot be kept forever — a folder that has churned for years would
    /// carry a row for every file it ever held. The retention has to outlast the
    /// longest a peer can plausibly be away, because a peer that reconnects
    /// after the tombstone is gone will offer the file back as though it were
    /// new. [`DEFAULT_TOMBSTONE_TTL`] picks that trade.
    pub fn sweep_tombstones(&self, folder: FolderId, before_ns: i64) -> Result<u64> {
        const CHUNK: usize = 10_000;
        let mut removed = 0u64;

        loop {
            let mut expired: Vec<String> = Vec::new();
            {
                let txn = db_err!(self.db.begin_read())?;
                let table = db_err!(txn.open_table(FILES))?;
                let start = folder.to_be_bytes().to_vec();
                let iter = match prefix_end(&start) {
                    Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
                    None => db_err!(table.range(start.as_slice()..))?,
                };
                for row in iter {
                    let (k, v) = db_err!(row)?;
                    let meta = FileMeta::decode(v.value())?;
                    if meta.is_deleted() && meta.mtime_ns < before_ns {
                        expired.push(
                            String::from_utf8(k.value()[8..].to_vec())
                                .map_err(|_| Error::Corrupt("path is not utf-8"))?,
                        );
                    }
                    if expired.len() >= CHUNK {
                        break;
                    }
                }
            }
            if expired.is_empty() {
                break;
            }
            let mut ing = self.ingest()?;
            for p in &expired {
                ing.remove(folder, p)?;
            }
            ing.commit()?;
            removed += expired.len() as u64;
        }
        Ok(removed)
    }

    /// Whether this folder holds any outstanding write intent.
    ///
    /// One range probe, so a scan can skip the per-path lookup entirely on the
    /// overwhelmingly common path where no receive was interrupted. That lookup
    /// is the cost [`Ingest::get_many`] exists to avoid — 22 µs apiece, minutes
    /// across a folder this size — and it must not come back by the side door.
    pub fn has_intents(&self, folder: FolderId) -> Result<bool> {
        let txn = db_err!(self.db.begin_read())?;
        let table = db_err!(txn.open_table(INTENTS))?;
        let start = folder.to_be_bytes().to_vec();
        let mut iter = match prefix_end(&start) {
            Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(table.range(start.as_slice()..))?,
        };
        Ok(iter.next().is_some())
    }

    /// Drops intents older than `before_ns`.
    ///
    /// One is left behind whenever a receive died before the write it
    /// announced: the declaration is durable, the bytes never arrived. Such a
    /// row matches nothing on disk and is inert — but it would keep
    /// [`Index::has_intents`] true for ever, and that costs every later scan a
    /// lookup per file.
    pub fn sweep_intents(&self, folder: FolderId, before_ns: i64) -> Result<u64> {
        const CHUNK: usize = 10_000;
        let mut removed = 0u64;

        loop {
            let mut expired: Vec<Vec<u8>> = Vec::new();
            {
                let txn = db_err!(self.db.begin_read())?;
                let table = db_err!(txn.open_table(INTENTS))?;
                let start = folder.to_be_bytes().to_vec();
                let iter = match prefix_end(&start) {
                    Some(end) => db_err!(table.range(start.as_slice()..end.as_slice()))?,
                    None => db_err!(table.range(start.as_slice()..))?,
                };
                for row in iter {
                    let (k, v) = db_err!(row)?;
                    // Undecodable counts as expired: it can only ever fail to
                    // match, so keeping it buys nothing.
                    let stale = Intent::decode(v.value()).is_none_or(|i| i.at_ns < before_ns);
                    if stale {
                        expired.push(k.value().to_vec());
                    }
                    if expired.len() >= CHUNK {
                        break;
                    }
                }
            }
            if expired.is_empty() {
                break;
            }
            {
                let txn = db_err!(self.db.begin_write())?;
                {
                    let mut table = db_err!(txn.open_table(INTENTS))?;
                    for k in &expired {
                        db_err!(table.remove(k.as_slice()))?;
                    }
                }
                db_err!(txn.commit())?;
            }
            removed += expired.len() as u64;
        }
        Ok(removed)
    }

    /// Reclaims space left behind by copy-on-write.
    ///
    /// redb never overwrites a page in place, so a bulk ingest leaves the file
    /// far larger than the data in it — pages freed by one commit are only
    /// reusable after the transactions that could still see them are gone.
    /// Returns whether anything moved.
    ///
    /// This is not free and holds an exclusive lock, so it belongs after a bulk
    /// scan rather than in the steady state.
    pub fn compact(&mut self) -> Result<bool> {
        db_err!(self.db.compact())
    }

    /// [`Index::compact`], when the file has grown to more than four times the
    /// pages in use. Returns its size before and after, or `None` when it was
    /// left alone.
    ///
    /// For the start of a process, the one moment nothing else has the index
    /// open. Measured live: a 4.3 GB file with half a gigabyte in use, brought
    /// down to 1.0 GB in ten seconds. Four times and not two, because two is
    /// what compaction itself leaves, and it would run again at every start.
    pub fn compact_if_bloated(&mut self, path: &Path) -> Result<Option<(u64, u64)>> {
        // Below this the space is not worth the wait, nor the question.
        const WORTH_IT: u64 = 1 << 30;
        let before = self.size_on_disk(path);
        if before < WORTH_IT {
            return Ok(None);
        }
        let used = {
            let txn = db_err!(self.db.begin_write())?;
            let st = db_err!(txn.stats())?;
            // Not `fragmented_bytes`: that counts the empty part of the file too.
            let used = st.allocated_pages() * st.page_size() as u64;
            db_err!(txn.abort())?;
            used
        };
        if before <= used.saturating_mul(4) {
            return Ok(None);
        }
        self.compact()?;
        Ok(Some((before, self.size_on_disk(path))))
    }

    /// One read transaction for many lookups in a row.
    ///
    /// [`Index::get`] opens a fresh transaction per call — 22 µs, which is
    /// nothing once and most of the cost ten thousand times over. Questions
    /// asked about a whole batch of paths at once go through this instead,
    /// and see the index as it stood when the snapshot was taken.
    pub fn snapshot(&self) -> Result<Snapshot> {
        let txn = db_err!(self.db.begin_read())?;
        Ok(Snapshot {
            files: db_err!(txn.open_table(FILES))?,
            byhash: db_err!(txn.open_table(BYHASH))?,
        })
    }
}

/// A read-only view of the index at one moment. See [`Index::snapshot`].
pub struct Snapshot {
    files: redb::ReadOnlyTable<&'static [u8], &'static [u8]>,
    byhash: redb::ReadOnlyTable<&'static [u8], ()>,
}

impl Snapshot {
    pub fn get(&self, folder: FolderId, path: &str) -> Result<Option<FileMeta>> {
        match db_err!(self.files.get(key_path(folder, path).as_slice()))? {
            Some(v) => Ok(Some(FileMeta::decode(v.value())?)),
            None => Ok(None),
        }
    }

    /// Up to `limit` paths in `folder` that `byhash` lists under `hash`.
    ///
    /// Candidates, not answers: the table is maintained alongside the primary
    /// rows but not in lockstep with every overwrite, so whoever acts on one
    /// confirms it against [`Snapshot::get`] first.
    pub fn paths_with_hash(
        &self,
        folder: FolderId,
        hash: &ContentHash,
        limit: usize,
    ) -> Result<Vec<String>> {
        let mut start = hash.as_bytes().to_vec();
        start.extend_from_slice(&folder.to_be_bytes());
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(self.byhash.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(self.byhash.range(start.as_slice()..))?,
        };
        let mut out = Vec::new();
        for row in iter {
            if out.len() >= limit {
                break;
            }
            let (k, _) = db_err!(row)?;
            let k = k.value();
            if k.len() < 40 {
                return Err(Error::Corrupt("byhash key too short"));
            }
            let path =
                std::str::from_utf8(&k[40..]).map_err(|_| Error::Corrupt("path is not utf-8"))?;
            out.push(path.to_string());
        }
        Ok(out)
    }

    /// Streams every entry under directory `dir` — `dir/` and below, or the
    /// whole folder when `dir` is empty.
    pub fn for_each_under<F>(&self, folder: FolderId, dir: &str, mut f: F) -> Result<()>
    where
        F: FnMut(&str, &FileMeta),
    {
        let start = if dir.is_empty() {
            folder.to_be_bytes().to_vec()
        } else {
            key_path(folder, &format!("{dir}/"))
        };
        let iter = match prefix_end(&start) {
            Some(end) => db_err!(self.files.range(start.as_slice()..end.as_slice()))?,
            None => db_err!(self.files.range(start.as_slice()..))?,
        };
        for row in iter {
            let (k, v) = db_err!(row)?;
            let key = k.value();
            let path =
                std::str::from_utf8(&key[8..]).map_err(|_| Error::Corrupt("path is not utf-8"))?;
            f(path, &FileMeta::decode(v.value())?);
        }
        Ok(())
    }
}

/// Drops `byid`'s row for `id`, but only while it still names `path`.
///
/// A file keeps its id when it moves, so by the time the path it left is
/// tombstoned or rewritten the row may already belong to the path it went to
/// — a full scan writes the new path first and sweeps the old one after. An
/// unconditional removal took the moved file's row with it.
fn remove_id_if_ours(
    byid: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    folder: FolderId,
    id: FileId,
    path: &str,
) -> Result<()> {
    let key = key_id(folder, id);
    let ours = db_err!(byid.get(key.as_slice()))?.is_some_and(|v| v.value() == path.as_bytes());
    if ours {
        db_err!(byid.remove(key.as_slice()))?;
    }
    Ok(())
}

/// A write batch. Dropping it without committing discards everything, which is
/// what makes an interrupted scan leave no partial state.
pub struct Ingest {
    txn: Option<redb::WriteTransaction>,
    n: u64,
}

impl Ingest {
    /// Reads through the batch's own transaction.
    ///
    /// The scanner needs one lookup per file to decide whether to rehash, and
    /// going through [`Index::get`] would open a fresh read transaction each
    /// time — measured at 22 µs, which is 44 seconds across a 2M-file corpus,
    /// more than the scan it is supposed to be accelerating. Reusing the open
    /// write transaction avoids that entirely.
    pub fn get(&self, folder: FolderId, path: &str) -> Result<Option<FileMeta>> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let table = db_err!(txn.open_table(FILES))?;
        let key = key_path(folder, path);
        match db_err!(table.get(key.as_slice()))? {
            Some(v) => Ok(Some(FileMeta::decode(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn put(&mut self, folder: FolderId, path: &str, meta: &FileMeta) -> Result<()> {
        self.put_many(folder, std::slice::from_ref(&(path, *meta)))
    }

    /// A path's history, through this batch's own transaction.
    pub fn get_version(&self, folder: FolderId, path: &str) -> Result<VersionVector> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let table = db_err!(txn.open_table(VERSIONS))?;
        let key = key_path(folder, path);
        Ok(match db_err!(table.get(key.as_slice()))? {
            Some(v) => VersionVector::decode(v.value())
                .ok_or(Error::Corrupt("version vector does not decode"))?,
            None => VersionVector::new(),
        })
    }

    /// Histories for a whole chunk through one table handle. See
    /// [`Ingest::put_many`] for why opening once per chunk matters.
    pub fn get_versions_many(
        &self,
        folder: FolderId,
        paths: &[&str],
    ) -> Result<Vec<VersionVector>> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let table = db_err!(txn.open_table(VERSIONS))?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let key = key_path(folder, p);
            out.push(match db_err!(table.get(key.as_slice()))? {
                Some(v) => VersionVector::decode(v.value())
                    .ok_or(Error::Corrupt("version vector does not decode"))?,
                None => VersionVector::new(),
            });
        }
        Ok(out)
    }

    pub fn put_version(&mut self, folder: FolderId, path: &str, vv: &VersionVector) -> Result<()> {
        self.put_versions_many(folder, std::slice::from_ref(&(path, vv.clone())))
    }

    pub fn put_versions_many(
        &mut self,
        folder: FolderId,
        items: &[(&str, VersionVector)],
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let txn = self.txn.as_ref().expect("ingest already committed");
        let mut table = db_err!(txn.open_table(VERSIONS))?;
        for (path, vv) in items {
            // An empty vector is the default, so storing it would be a row that
            // says nothing. At 2M files that is the difference between a table
            // and no table.
            if vv.is_empty() {
                db_err!(table.remove(key_path(folder, path).as_slice()))?;
            } else {
                db_err!(table.insert(key_path(folder, path).as_slice(), vv.encode().as_slice()))?;
            }
        }
        Ok(())
    }

    /// Outstanding intents for a whole chunk, through one table handle. Only
    /// called when [`Index::has_intents`] said there is something to find.
    pub fn get_intents_many(
        &self,
        folder: FolderId,
        paths: &[&str],
    ) -> Result<Vec<Option<Intent>>> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let table = db_err!(txn.open_table(INTENTS))?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let key = key_path(folder, p);
            out.push(match db_err!(table.get(key.as_slice()))? {
                // A row that does not decode is treated as absent: the scanner
                // then takes its ordinary path, which is the safe one.
                Some(v) => Intent::decode(v.value()),
                None => None,
            });
        }
        Ok(out)
    }

    pub fn put_intents_many(&mut self, folder: FolderId, items: &[(&str, Intent)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let txn = self.txn.as_ref().expect("ingest already committed");
        let mut table = db_err!(txn.open_table(INTENTS))?;
        for (path, intent) in items {
            db_err!(table.insert(
                key_path(folder, path).as_slice(),
                intent.encode().as_slice()
            ))?;
        }
        Ok(())
    }

    /// Forgets intents, once the receive they described has been recorded — or
    /// once the scanner has finished one on its behalf.
    pub fn clear_intents_many(&mut self, folder: FolderId, paths: &[&str]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let txn = self.txn.as_ref().expect("ingest already committed");
        let mut table = db_err!(txn.open_table(INTENTS))?;
        for path in paths {
            db_err!(table.remove(key_path(folder, path).as_slice()))?;
        }
        Ok(())
    }

    /// Marks a path deleted, keeping the row so the deletion can travel.
    ///
    /// The secondary tables are cleared as if it were removed — a tombstone has
    /// no file id and no content — but the primary row and the version stay.
    pub fn tombstone(
        &mut self,
        folder: FolderId,
        path: &str,
        at_ns: i64,
        generation: u64,
        was: ContentHash,
        vv: &VersionVector,
    ) -> Result<()> {
        self.clear_secondary(folder, path)?;
        let meta = FileMeta::tombstone(at_ns, generation, was);
        {
            let txn = self.txn.as_ref().expect("ingest already committed");
            let mut files = db_err!(txn.open_table(FILES))?;
            let encoded = meta.encode();
            db_err!(files.insert(key_path(folder, path).as_slice(), encoded.as_slice()))?;
        }
        self.put_version(folder, path, vv)?;
        self.n += 1;
        Ok(())
    }

    /// Drops a path's rows in `byid` and `byhash`, leaving the primary alone.
    fn clear_secondary(&mut self, folder: FolderId, path: &str) -> Result<()> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let old = {
            let files = db_err!(txn.open_table(FILES))?;
            match db_err!(files.get(key_path(folder, path).as_slice()))? {
                Some(v) => Some(FileMeta::decode(v.value())?),
                None => None,
            }
        };
        if let Some(meta) = old {
            if meta.file_id != 0 {
                let mut byid = db_err!(txn.open_table(BYID))?;
                remove_id_if_ours(&mut byid, folder, meta.file_id, path)?;
            }
            let mut byhash = db_err!(txn.open_table(BYHASH))?;
            db_err!(byhash.remove(key_hash(&meta.content_hash, folder, path).as_slice()))?;
        }
        Ok(())
    }

    /// Writes a whole chunk through one set of table handles.
    ///
    /// `open_table` is not free, and the per-file version pays for four of them
    /// — three to write, one to read. Across a 1.67M-file scan that is 6.7
    /// million table opens, which measured as most of the index's ~120 µs per
    /// file. Opening once per chunk instead of once per file removes it.
    pub fn put_many(&mut self, folder: FolderId, items: &[(&str, FileMeta)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let txn = self.txn.as_ref().expect("ingest already committed");
        // What each row held before, read off the insert itself: an edit
        // changes a path's hash, and the `byhash` row for the old one would
        // otherwise stay for ever — a table growing by a row per edit, and
        // every "where else are these bytes" answered partly with paths that
        // no longer hold them.
        let mut before: Vec<Option<FileMeta>> = Vec::with_capacity(items.len());
        {
            let mut files = db_err!(txn.open_table(FILES))?;
            for (path, meta) in items {
                let encoded = meta.encode();
                let old =
                    db_err!(files.insert(key_path(folder, path).as_slice(), encoded.as_slice()))?;
                before.push(match old {
                    Some(v) => Some(FileMeta::decode(v.value())?),
                    None => None,
                });
            }
        }
        {
            let mut byid = db_err!(txn.open_table(BYID))?;
            for ((path, meta), old) in items.iter().zip(&before) {
                if let Some(old) = old
                    && old.file_id != 0
                    && old.file_id != meta.file_id
                {
                    remove_id_if_ours(&mut byid, folder, old.file_id, path)?;
                }
                if meta.file_id != 0 {
                    db_err!(byid.insert(key_id(folder, meta.file_id).as_slice(), path.as_bytes()))?;
                }
            }
        }
        {
            let mut byhash = db_err!(txn.open_table(BYHASH))?;
            for ((path, meta), old) in items.iter().zip(&before) {
                if let Some(old) = old
                    && old.content_hash != meta.content_hash
                {
                    db_err!(byhash.remove(key_hash(&old.content_hash, folder, path).as_slice()))?;
                }
                db_err!(byhash.insert(key_hash(&meta.content_hash, folder, path).as_slice(), ()))?;
            }
        }
        self.n += items.len() as u64;
        Ok(())
    }

    /// Looks up a whole chunk through one table handle. See [`Ingest::put_many`].
    pub fn get_many(&self, folder: FolderId, paths: &[&str]) -> Result<Vec<Option<FileMeta>>> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let table = db_err!(txn.open_table(FILES))?;
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let key = key_path(folder, p);
            out.push(match db_err!(table.get(key.as_slice()))? {
                Some(v) => Some(FileMeta::decode(v.value())?),
                None => None,
            });
        }
        Ok(out)
    }

    pub fn remove(&mut self, folder: FolderId, path: &str) -> Result<()> {
        let txn = self.txn.as_ref().expect("ingest already committed");
        let old = {
            let mut files = db_err!(txn.open_table(FILES))?;
            let key = key_path(folder, path);
            let prev = db_err!(files.remove(key.as_slice()))?;
            match prev {
                Some(v) => Some(FileMeta::decode(v.value())?),
                None => None,
            }
        };
        if let Some(meta) = old {
            if meta.file_id != 0 {
                let mut byid = db_err!(txn.open_table(BYID))?;
                remove_id_if_ours(&mut byid, folder, meta.file_id, path)?;
            }
            let mut byhash = db_err!(txn.open_table(BYHASH))?;
            db_err!(byhash.remove(key_hash(&meta.content_hash, folder, path).as_slice()))?;
        }
        {
            let mut versions = db_err!(txn.open_table(VERSIONS))?;
            db_err!(versions.remove(key_path(folder, path).as_slice()))?;
        }
        {
            // Or `forget_prefix`, `forget_matching` and the tombstone sweep
            // would leave an intent behind with no row to belong to.
            let mut intents = db_err!(txn.open_table(INTENTS))?;
            db_err!(intents.remove(key_path(folder, path).as_slice()))?;
        }
        Ok(())
    }

    pub fn staged(&self) -> u64 {
        self.n
    }

    /// Makes the batch visible and durable. This is the point the applier must
    /// not reach until the files it describes are on stable storage.
    pub fn commit(mut self) -> Result<u64> {
        let txn = self.txn.take().expect("ingest already committed");
        db_err!(txn.commit())?;
        Ok(self.n)
    }
}
