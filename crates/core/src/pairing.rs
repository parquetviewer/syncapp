//! Opening the closed-by-default door, deliberately.
//!
//! Every node refuses strangers ([`crate::net::quic::PeerPolicy`] is closed
//! unless opened), which leaves the question of how two devices ever start
//! trusting each other. This is that conversation, and the store that makes
//! its outcome survive a restart.
//!
//! # What the messages do and do not prove
//!
//! Nothing in these messages is load-bearing for identity. The TLS layer has
//! already authenticated both ends by the time a byte of this protocol moves:
//! the dialler pinned the id it was given out of band, and the listener reads
//! the dialler's id off its certificate. What travels here is a request, a
//! human answer, and cosmetic names — the ids worth storing come from the
//! connection, never from the payload, so a lying payload gains nothing.
//!
//! # A separate protocol, not more session frames
//!
//! Pairing happens **before trust**; sessions happen after. Folding these into
//! [`crate::wire::Frame`] would mean the session state machine has to consider
//! pre-trust messages, and every version bump of one protocol would drag the
//! other along. The version bytes are deliberately far apart, so a frame of
//! either protocol fed to the other's decoder is refused as a version mismatch
//! rather than misread.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::net::PeerId;

/// First byte of every pairing message. Far from [`crate::wire::VERSION`] on
/// purpose: the two protocols share a transport, and confusing them must fail
/// loudly at the first byte.
pub const PAIR_VERSION: u8 = 0xA1;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("pairing: empty message")]
    Empty,
    #[error("pairing: not a pairing message (version byte {0:#04x})")]
    Version(u8),
    #[error("pairing: malformed: {0}")]
    Malformed(String),
    #[error("pairing: {0}")]
    Io(#[from] std::io::Error),
}

/// The whole conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairMsg {
    /// "May this device pair with you?" The name is cosmetic, for the human
    /// who has to answer; the asking device's id comes off the connection.
    Request { name: String },
    /// A human said yes. Carries the accepting side's name, same caveat.
    Accept { name: String },
    /// A human said no. Sent so the asker stops waiting rather than timing out
    /// into ambiguity.
    Reject,
}

pub fn encode(msg: &PairMsg) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(msg).map_err(|e| Error::Malformed(e.to_string()))?;
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(PAIR_VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode(bytes: &[u8]) -> Result<PairMsg> {
    let (&version, body) = bytes.split_first().ok_or(Error::Empty)?;
    if version != PAIR_VERSION {
        return Err(Error::Version(version));
    }
    postcard::from_bytes(body).map_err(|e| Error::Malformed(e.to_string()))
}

/// The devices this one trusts, on disk.
///
/// A plain text file, one peer per line — `<64-hex id> <name>` — because the
/// manual fallback matters: pairing is a convenience, and a peers file a human
/// can read, diff and edit by hand is the escape hatch when it is not
/// convenient. Comments and blank lines are ignored on exactly that theory.
pub struct PeerStore {
    path: PathBuf,
}

impl PeerStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            path: state_dir.join("peers.txt"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every paired device. A missing file is an empty list, not an error —
    /// that is what a device that has never paired looks like.
    pub fn load(&self) -> Result<Vec<(PeerId, String)>> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out: Vec<(PeerId, String)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (hex, name) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            // A line that does not parse is skipped rather than fatal: one
            // hand-edited typo must not take every other pairing down with it.
            if let Some(id) = PeerId::from_hex(hex)
                && !out.iter().any(|(existing, _)| *existing == id)
            {
                out.push((id, name.trim().to_string()));
            }
        }
        Ok(out)
    }

    /// Records a pairing. Idempotent: pairing twice with the same device
    /// updates the name rather than duplicating the line.
    pub fn add(&self, id: PeerId, name: &str) -> Result<()> {
        let mut peers = self.load()?;
        peers.retain(|(existing, _)| *existing != id);
        peers.push((id, name.to_string()));
        self.write(&peers)
    }

    /// Unpairs a device. Removing an id that is not there is the desired
    /// state, not an error.
    pub fn remove(&self, id: &PeerId) -> Result<()> {
        let mut peers = self.load()?;
        peers.retain(|(existing, _)| existing != id);
        self.write(&peers)
    }

    fn write(&self, peers: &[(PeerId, String)]) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut body = String::from(
            "# Devices this one trusts: one per line, `<64-hex id> <name>`.\n\
             # Written by `syncapp pair`; safe to edit by hand.\n",
        );
        for (id, name) in peers {
            body.push_str(&id.to_hex());
            if !name.is_empty() {
                body.push(' ');
                body.push_str(name);
            }
            body.push('\n');
        }
        // Replaced atomically, so a crash mid-write cannot leave a truncated
        // list that silently unpairs half the mesh.
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// This machine's name, for the human on the other end. Cosmetic only.
pub fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unnamed device".to_string())
}
