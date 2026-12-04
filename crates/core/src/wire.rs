//! Protocol messages as bytes.
//!
//! Everything the two peers say to each other passes through here. Until now
//! the reconciliation and transfer types were Rust values that had never been
//! serialised, which is a comfortable place to be and not a shippable one.
//!
//! # A version byte, deliberately
//!
//! The encoding itself is `postcard`, which is compact and not self-describing:
//! it will happily decode the wrong struct into plausible nonsense if the two
//! ends disagree about the shape. That is the right trade for a LAN protocol
//! where both ends are the same program, **provided** a mismatch is caught
//! rather than guessed at. So every frame is prefixed with a version, and a
//! peer speaking a version this build does not know is refused with a clear
//! error instead of being misread.
//!
//! Changing a protocol type without bumping [`VERSION`] is therefore a real
//! bug, not a style question.

use serde::{Deserialize, Serialize};

use crate::index::ContentHash;
use crate::recon;
use crate::transfer;

/// Bumped whenever any type below changes shape.
///
/// 2 added version vectors and deletions to `Bundle` and `BlockMap`; 3 added
/// the deleted-content hash to `BundledFile`; 4 added the sender's file count
/// and total size to `Hello`; 5 added [`Frame::Folder`], the answer to it; 6
/// added [`Frame::Audit`]; 7 gave it a `prefix`, so a check can be aimed at one
/// subfolder; 8 added [`Frame::Held`], so the side whose deletions were refused
/// is told; 9 made a check's `files` the live count, as the greeting's is —
/// the shape did not change, the meaning did, and two builds comparing a row
/// count against a file count would call identical folders different; 10
/// added [`Frame::Locate`], the check that says where; 11 gave
/// [`Frame::Held`] the paths, so the side whose deletions were refused can
/// see which; 12 gave [`Frame::BlockMap`] the content hash, so a conflict
/// over a large file is decided on the same number by both sides; 13 gave
/// every version vector the hash of the bytes it was edited from, so an edit
/// of exactly what the other side holds is not mistaken for a rival. A peer
/// speaking an older version would decode the new shapes as plausible
/// nonsense, which is exactly what the version byte exists to prevent.
pub const VERSION: u8 = 13;

/// Refuses to allocate for a length a peer merely claims.
///
/// A bundle targets 4 MiB and `QuicNode` already caps a message at 64 MiB; this
/// is the same ceiling enforced a layer up, where the frame is understood.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wire: empty frame")]
    Empty,
    #[error("wire: peer speaks protocol version {theirs}, this build speaks {VERSION}")]
    Version { theirs: u8 },
    #[error("wire: frame of {0} bytes exceeds the {MAX_FRAME} byte limit")]
    TooLarge(usize),
    #[error("wire: malformed frame: {0}")]
    Malformed(String),
}

/// Everything one peer can say to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// Opening move: which folder this session is about.
    ///
    /// Folders are named by a stable id agreed at pairing rather than by path,
    /// because the same folder is `D:\photos` on one machine and
    /// `/Users/x/photos` on the other.
    /// Opens a conversation, and says how big the sender's folder is.
    ///
    /// Neither figure can be worked out from anywhere else until reconciliation
    /// has walked the whole folder, which on a large one takes long enough that
    /// this is exactly when someone wants to know the size of the job.
    ///
    /// **Both counts, because either alone misleads.** A folder of many small
    /// files moves the file count and barely the bytes; a folder of a few large
    /// ones moves gigabytes while the file count sits still for minutes,
    /// because a file appears only when its last block lands. Watching just one
    /// of them, a transfer at full speed is indistinguishable from a dead one.
    Hello {
        folder: u64,
        protocol: u8,
        files: u64,
        bytes: u64,
    },

    /// A reconciliation exchange.
    Recon(recon::Msg),

    /// "Send me these files." Small ones come back bundled.
    Want { paths: Vec<String> },

    /// Small files, whole, in one frame.
    Bundle(transfer::Bundle),

    /// The block hashes of a large file, so the receiver can ask for what it
    /// lacks rather than the whole thing.
    ///
    /// Carries the version for the same reason a bundle does: the receiver has
    /// to decide whether it wants this file before it spends a round trip on
    /// the blocks.
    ///
    /// And the content hash, read in the same pass as the blocks, because that
    /// decision compares content hashes. A bundle's receiver hashes the bytes
    /// it was given; a block map's receiver has no bytes yet.
    BlockMap {
        path: String,
        blocks: Vec<transfer::BlockHash>,
        hash: ContentHash,
        version: crate::versions::VersionVector,
    },

    /// "Send me these blocks of that file."
    WantBlocks { path: String, indices: Vec<u32> },

    /// Block payloads.
    Blocks {
        path: String,
        blocks: Vec<(u32, Vec<u8>)>,
    },

    /// How big the sender's folder is, in reply to a [`Frame::Hello`].
    ///
    /// The same two numbers the greeting carries, and it needs a frame of its
    /// own rather than a greeting back. `Hello` *opens a conversation* — the hub
    /// retires a finished session when one arrives — and making it also mean "I
    /// heard you" cost a stall every 120 seconds on a converged pair before it
    /// was found. This says only the second thing.
    ///
    /// Without it the side that dialled has no denominator: it knows its own
    /// folder and nothing about the other, so "1 879 950 files of ?" is all its
    /// panel can honestly draw, on exactly the machine whose button started the
    /// sync and whose owner is watching it.
    Folder { files: u64, bytes: u64 },

    /// "Here is my whole folder in one summary. Is yours the same?"
    ///
    /// A count of live files and a 256-bit sum over every entry's path and
    /// content — tombstones included, so two folders match on it exactly when
    /// they hold the same files *and* agree on what was deleted. It exists so the
    /// question "are these actually in sync" has an answer that does not depend
    /// on either side's bookkeeping: not a file count, which agrees by
    /// coincidence; not the tail of a session, which describes a moment already
    /// past; not a peer's greeting, which is older still.
    ///
    /// `answer` is false for the asking and true for the reply, so one exchange
    /// settles it rather than two sides summarising at each other forever.
    Audit {
        /// Which subtree was summarised. Empty is the whole folder.
        ///
        /// Carried rather than assumed, because both sides have to summarise
        /// the *same* range or the comparison is meaningless — and the peer has
        /// no other way to know which one was asked about.
        prefix: String,
        files: u64,
        bytes: u64,
        fingerprint: recon::Fingerprint,
        answer: bool,
    },

    /// "Here is one summary per subfolder of this prefix. Which of yours differ?"
    ///
    /// The whole-folder check says *that* two folders differ and nothing about
    /// where, and checking subfolders one at a time costs a round trip each —
    /// 510 at the root of the folder that motivated this. One pass over the
    /// range yields a summary for every immediate child at once; one exchange
    /// per level names the children that differ, and the next level is asked
    /// about only those. Same shape as a check: `answer` is false for the
    /// asking, true for the reply, and both sides keep the comparison.
    Locate {
        prefix: String,
        children: Vec<recon::ChildClaim>,
        answer: bool,
    },

    /// "I refused to apply this many of your deletions." Nothing was deleted.
    ///
    /// The deletion guard holds a batch that looks like an accident, and it
    /// holds it on the machine whose files would go — which is the machine
    /// *not* being watched: the button was pressed on the other one, and its
    /// panel could only report that the folders still differ. Measured live as
    /// "различаются" after every sync, with the reason sitting in a log on the
    /// other side of the room. Sent with the running total whenever it grows.
    ///
    /// `paths` names them — every one up to
    /// [`crate::session::HELD_PATHS_SENT`], an even sample past that — because
    /// a count told the person who did the deleting nothing they could check.
    Held {
        deletions: u64,
        reason: String,
        paths: Vec<String>,
    },

    /// Nothing further from this side.
    Done,

    /// Something went wrong here. Sent so the other end stops waiting rather
    /// than timing out and guessing why.
    Error(String),
}

impl Frame {
    /// A short label for logs. Never for dispatch.
    pub fn kind(&self) -> &'static str {
        match self {
            Frame::Hello { .. } => "hello",
            Frame::Recon(_) => "recon",
            Frame::Want { .. } => "want",
            Frame::Bundle(_) => "bundle",
            Frame::BlockMap { .. } => "blockmap",
            Frame::WantBlocks { .. } => "wantblocks",
            Frame::Blocks { .. } => "blocks",
            Frame::Folder { .. } => "folder",
            Frame::Audit { .. } => "audit",
            Frame::Locate { .. } => "locate",
            Frame::Held { .. } => "held",
            Frame::Done => "done",
            Frame::Error(_) => "error",
        }
    }
}

/// Encodes a frame: one version byte, then the body.
pub fn encode(frame: &Frame) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(frame).map_err(|e| Error::Malformed(e.to_string()))?;
    if body.len() + 1 > MAX_FRAME {
        return Err(Error::TooLarge(body.len() + 1));
    }
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes a frame, refusing anything this build does not understand.
pub fn decode(bytes: &[u8]) -> Result<Frame> {
    let (&version, body) = bytes.split_first().ok_or(Error::Empty)?;
    if version != VERSION {
        // Caught rather than guessed at: postcard is not self-describing, so a
        // mismatched version decoded anyway would produce plausible nonsense.
        return Err(Error::Version { theirs: version });
    }
    if bytes.len() > MAX_FRAME {
        return Err(Error::TooLarge(bytes.len()));
    }
    postcard::from_bytes(body).map_err(|e| Error::Malformed(e.to_string()))
}

impl From<Frame> for crate::net::Message {
    /// Panics only if the frame cannot be encoded, which for these types means
    /// a bug rather than a runtime condition.
    fn from(frame: Frame) -> Self {
        crate::net::Message::new(encode(&frame).expect("frame encoding"))
    }
}

impl TryFrom<&crate::net::Message> for Frame {
    type Error = Error;
    fn try_from(msg: &crate::net::Message) -> Result<Self> {
        decode(&msg.payload)
    }
}
