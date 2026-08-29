//! The network seam.
//!
//! Same discipline as [`crate::fs`], and for a sharper reason. Distributed bugs
//! are timing-dependent, rare, and unreproducible unless the network is
//! deterministic — so the simulator exists before any protocol code does, and
//! every message the engine sends goes through this trait.
//!
//! # Messages, not streams
//!
//! QUIC streams map onto messages easily; simulating stream semantics
//! deterministically is a great deal of work for no benefit, because the
//! protocol above needs its own request/response correlation regardless.
//!
//! # What the transport does not promise
//!
//! Delivery, ordering, and non-duplication are all the protocol's problem. That
//! is not laziness — it is what makes [`sim::SimNet`] able to drop, reorder and
//! duplicate freely, and a protocol that survives that will survive a real
//! network.

use std::fmt;

pub mod discovery;
pub mod quic;
pub mod sim;
pub mod tls;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("net: no such peer")]
    UnknownPeer,
    #[error("net: transport closed")]
    Closed,
    #[error("net: {0}")]
    Io(String),
}

/// A device's identity: the BLAKE3 hash of its ed25519 public key.
///
/// The same model Syncthing and Tailscale use, and it is the right one — the id
/// is self-authenticating, so a peer cannot claim to be someone else without the
/// corresponding private key.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Short form for logs and tests. Never for comparison.
    pub fn short(&self) -> String {
        self.0[..4].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The full id, as pairing exchanges it: 64 hex characters.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Parses what [`PeerId::to_hex`] produced. `None` for anything else —
    /// a truncated id must not quietly become a different id.
    pub fn from_hex(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.len() != 64 || !s.is_ascii() {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            let hi = (chunk[0] as char).to_digit(16)?;
            let lo = (chunk[1] as char).to_digit(16)?;
            out[i] = ((hi << 4) | lo) as u8;
        }
        Some(PeerId(out))
    }

    #[cfg(test)]
    pub fn test(n: u8) -> Self {
        let mut b = [0u8; 32];
        b[0] = n;
        PeerId(b)
    }

    /// Deterministic id for simulations, where real keys would only be noise.
    pub fn synthetic(n: u8) -> Self {
        let mut b = [0u8; 32];
        b[0] = n;
        PeerId(b)
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer:{}", self.short())
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.short())
    }
}

/// One unit of protocol traffic.
///
/// Deliberately opaque at this layer: the transport moves bytes and knows
/// nothing about what they mean, so the protocol can change without the
/// simulator or the QUIC implementation noticing.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    pub payload: Vec<u8>,
}

impl Message {
    pub fn new(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            payload: payload.into(),
        }
    }

    pub fn len(&self) -> usize {
        self.payload.len()
    }

    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "msg[{}B]", self.payload.len())
    }
}

pub trait Transport: Send + Sync {
    fn local_id(&self) -> PeerId;

    /// Peers currently believed reachable. A peer listed here may still be
    /// unreachable; a peer missing from it may still answer.
    fn peers(&self) -> Vec<PeerId>;

    /// Best effort. May be dropped, delayed, reordered or duplicated.
    fn send(&self, to: &PeerId, msg: Message) -> Result<()>;

    /// Blocks until a message arrives. `None` means the transport is closed and
    /// nothing further will arrive.
    fn recv(&self) -> Result<Option<(PeerId, Message)>>;

    /// Non-blocking. `None` means nothing is waiting *right now*, which is not
    /// the same as closed.
    fn try_recv(&self) -> Result<Option<(PeerId, Message)>>;
}
