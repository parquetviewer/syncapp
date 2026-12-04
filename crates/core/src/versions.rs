//! Deciding which version of a file is newer, and what to do when neither is.
//!
//! # Why a vector and not a timestamp
//!
//! Wall clocks on three machines do not agree, and a sync tool that trusts them
//! silently picks the wrong file. A version vector records what each device
//! knows: A is newer than B only when it has seen everything B has and more.
//! When neither has seen everything the other has, they are **concurrent** —
//! two people edited the same file without knowing about each other, and no
//! amount of clock reading turns that into an ordering.
//!
//! # What happens to the loser
//!
//! Phase 0 was explicit about this, and it is the difference between a tool
//! people trust and one they do not: **a conflict never goes into the synced
//! tree**. Writing `file.sync-conflict-20260811.txt` next to the original means
//! that file syncs too, and now every device has a conflict copy, and the copies
//! themselves conflict. The losing version goes to a local quarantine outside
//! the folder, and nothing about it propagates.
//!
//! Nothing is deleted. Losing means "not the one on disk", not "gone".

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::index::{Claim, ContentHash};
use crate::net::PeerId;

/// What each device has contributed to a file's history.
///
/// A missing device is a zero: a device that never touched a file has seen
/// nothing of it, which is the same as counter zero and saves storing it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionVector {
    entries: BTreeMap<PeerId, u64>,
    /// The bytes this version was made from, when it was made by editing a
    /// file that held them. Not part of the history's identity — two vectors
    /// are equal when their counters are — but what lets a conflict that is
    /// not one be told apart. See [`resolve`].
    parent: Option<ContentHash>,
}

impl PartialEq for VersionVector {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for VersionVector {}

/// How two vectors relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// Identical histories.
    Equal,
    /// This one has seen everything the other has, and more.
    Newer,
    /// The other has seen everything this one has, and more.
    Older,
    /// Neither has seen everything the other has. A real conflict, and no
    /// clock anywhere will resolve it.
    Concurrent,
}

impl VersionVector {
    pub fn new() -> Self {
        Self::default()
    }

    /// A vector with one device's first edit recorded.
    pub fn first(device: PeerId) -> Self {
        let mut v = Self::new();
        v.bump(device);
        v
    }

    pub fn get(&self, device: &PeerId) -> u64 {
        self.entries.get(device).copied().unwrap_or(0)
    }

    /// Records an edit by this device.
    pub fn bump(&mut self, device: PeerId) {
        *self.entries.entry(device).or_insert(0) += 1;
    }

    /// Records an edit by this device to a file that held `prior`.
    ///
    /// A file with no history yet stands for its bytes — see [`origin`] —
    /// and the edit is made to *that*, so the result still descends from
    /// whatever another machine holding the same bytes calls the file.
    pub fn bump_over(&mut self, device: PeerId, prior: &ContentHash) {
        if self.is_empty() {
            self.set(origin(prior), 1);
        }
        self.bump(device);
        self.parent = Some(*prior);
    }

    /// What this version was edited from, if it is known.
    pub fn parent(&self) -> Option<&ContentHash> {
        self.parent.as_ref()
    }

    pub fn set_parent(&mut self, parent: Option<ContentHash>) {
        self.parent = parent;
    }

    /// The history to compare with: an empty one is the history of the bytes
    /// it describes. See [`origin`].
    pub fn or_origin(&self, claim: &Claim) -> Self {
        match claim {
            Claim::Live(hash) if self.is_empty() => Self::first(origin(hash)),
            _ => self.clone(),
        }
    }

    pub fn set(&mut self, device: PeerId, counter: u64) {
        if counter == 0 {
            self.entries.remove(&device);
        } else {
            self.entries.insert(device, counter);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn devices(&self) -> impl Iterator<Item = (&PeerId, &u64)> {
        self.entries.iter()
    }

    pub fn compare(&self, other: &Self) -> Order {
        let mut self_ahead = false;
        let mut other_ahead = false;

        // Every device either side has heard of. A device in one and not the
        // other counts as zero there, which is why the union matters rather
        // than the intersection.
        for device in self.entries.keys().chain(other.entries.keys()) {
            let mine = self.get(device);
            let theirs = other.get(device);
            if mine > theirs {
                self_ahead = true;
            } else if theirs > mine {
                other_ahead = true;
            }
            if self_ahead && other_ahead {
                return Order::Concurrent;
            }
        }

        match (self_ahead, other_ahead) {
            (false, false) => Order::Equal,
            (true, false) => Order::Newer,
            (false, true) => Order::Older,
            (true, true) => Order::Concurrent,
        }
    }

    /// Absorbs another history: the per-device maximum.
    ///
    /// Used when two versions turn out to hold identical content — the
    /// histories differ but the outcome does not, so there is nothing to
    /// resolve and both sides should stop disagreeing about it.
    pub fn merge(&mut self, other: &Self) {
        for (device, counter) in &other.entries {
            let slot = self.entries.entry(*device).or_insert(0);
            if *counter > *slot {
                *slot = *counter;
            }
        }
    }

    /// Drops devices whose contribution every peer has already seen.
    ///
    /// Vectors otherwise grow forever with the number of devices that ever
    /// touched a folder. `common` is the per-device minimum across every peer:
    /// anything at or below it is agreed by all and carries no information.
    pub fn collapse(&mut self, common: &VersionVector) {
        self.entries
            .retain(|device, counter| *counter > common.get(device));
    }

    /// Compact encoding for storage: a count, then device and counter pairs.
    /// The counters, then the parent's 32 bytes when there is one. A row
    /// written before parents existed simply ends after the counters, and a
    /// build from before reads a new row's counters and ignores the rest.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.entries.len() * 40 + 32);
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for (device, counter) in &self.entries {
            out.extend_from_slice(&device.0);
            out.extend_from_slice(&counter.to_le_bytes());
        }
        if let Some(p) = &self.parent {
            out.extend_from_slice(p.as_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 2 {
            return None;
        }
        let n = u16::from_le_bytes(bytes[0..2].try_into().ok()?) as usize;
        let mut entries = BTreeMap::new();
        let mut off = 2usize;
        for _ in 0..n {
            if off + 40 > bytes.len() {
                return None;
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&bytes[off..off + 32]);
            let counter = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().ok()?);
            entries.insert(PeerId(id), counter);
            off += 40;
        }
        let parent = (bytes.len() == off + 32).then(|| {
            let mut p = [0u8; 32];
            p.copy_from_slice(&bytes[off..]);
            ContentHash::from_stored(p)
        });
        Some(Self { entries, parent })
    }
}

/// One side of a disagreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Ours,
    Theirs,
}

/// What to do about two versions of one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Nothing to do.
    Unchanged,
    /// Ours has seen everything theirs has; keep ours.
    KeepOurs,
    /// Theirs has seen everything ours has; take theirs.
    TakeTheirs,
    /// The histories do not say so, but theirs is an edit of exactly the
    /// bytes we hold: take it, keeping both histories. See [`resolve`].
    Descends(VersionVector),
    /// The histories differ but the bytes do not. Merge the vectors and stop
    /// disagreeing — this is the case that otherwise produces endless spurious
    /// conflicts from files touched but not changed.
    SameContent(VersionVector),
    /// Genuinely concurrent. The winner goes on disk, the loser goes to a local
    /// quarantine outside the synced folder.
    Conflict { winner: Side, merged: VersionVector },
}

/// Where a file nobody has edited came from, as far as anyone can know: its
/// bytes.
///
/// A file seen for the first time gets no history, and rightly — bumping on
/// first sight gave two machines holding the identical file two different
/// histories, and the first real edit then conflicted with a file nobody had
/// touched. But an empty history compared as *older than everything*, and so
/// a file one machine had never seen lost to anything the other sent: a new
/// file at a path the other had deleted something else from went to the
/// trash; a new file at a path the other had created and edited was
/// overwritten. Two losses the convergence fuzzer found in its first hour.
///
/// So an empty history stands for one edit by a pseudo-device named after the
/// content. The same bytes on two machines get the same origin — identical
/// files still agree, and an edit to either descends from both. Different
/// bytes get different origins — concurrent, as they truly are, so a
/// deletion of other bytes is not a deletion of these and an edit of other
/// bytes is a conflict, with the loser kept. Computed when needed rather than
/// stored, so every existing index already means the right thing.
pub fn origin(hash: &ContentHash) -> PeerId {
    let mut h = blake3::Hasher::new();
    h.update(b"syncapp origin v1");
    h.update(hash.as_bytes());
    PeerId(*h.finalize().as_bytes())
}

/// Decides between two versions of the same path.
///
/// The conflict winner is chosen by content hash, which is arbitrary but
/// **identical on every device** — the property that actually matters. A rule
/// based on modification time would have three machines picking three different
/// winners, which is worse than an arbitrary rule everybody agrees on. Nothing
/// is lost either way: the loser is quarantined, not deleted.
pub fn resolve(ours: (&VersionVector, &Claim), theirs: (&VersionVector, &Claim)) -> Resolution {
    let (our_vec, our_claim) = ours;
    let (their_vec, their_claim) = theirs;
    let (our_vec, their_vec) = (
        &our_vec.or_origin(our_claim),
        &their_vec.or_origin(their_claim),
    );

    if our_claim == their_claim {
        // Same bytes. Whatever the histories say, there is no disagreement
        // about the file, so merge and move on.
        let mut merged = our_vec.clone();
        merged.merge(their_vec);
        return if merged == *our_vec && our_vec == their_vec {
            Resolution::Unchanged
        } else {
            Resolution::SameContent(merged)
        };
    }

    match our_vec.compare(their_vec) {
        Order::Newer => Resolution::KeepOurs,
        Order::Older => Resolution::TakeTheirs,
        // Equal: identical histories but different bytes — someone edited
        // without recording it, or a vector was lost. Concurrent: neither has
        // seen the other's edit. Both a conflict, rather than a silent pick —
        // unless one side's edit was made to exactly the other side's bytes.
        //
        // That happens without any conflict at all. Two machines arrive at the
        // same bytes on their own — the same `git pull`, the same build — and
        // record them as two different edits; the bytes agree, so nothing ever
        // compares the histories, and they stay concurrent. The next edit on
        // either side then met the other's identical copy as a rival, and the
        // copy could win the tiebreak: the edit went to the conflict folder
        // and the file showed the version it had replaced. The parent says
        // what an edit was made *from*, and an edit of the bytes the other side
        // holds is simply newer than them.
        Order::Equal | Order::Concurrent => {
            let mut merged = our_vec.clone();
            merged.merge(their_vec);
            if let (Some(ours), Some(theirs)) = (our_claim.content(), their_claim.content()) {
                if their_vec.parent() == Some(&ours) {
                    merged.set_parent(their_vec.parent().copied());
                    return Resolution::Descends(merged);
                }
                if our_vec.parent() == Some(&theirs) {
                    return Resolution::KeepOurs;
                }
            }
            Resolution::Conflict {
                winner: winner_by_hash(our_claim, their_claim),
                merged,
            }
        }
    }
}

fn winner_by_hash(ours: &Claim, theirs: &Claim) -> Side {
    if ours >= theirs {
        Side::Ours
    } else {
        Side::Theirs
    }
}

/// Whether a path is something a tool rebuilds rather than something a person
/// wrote.
///
/// A conflict on one of these is noise of the worst kind: guaranteed, frequent,
/// and it buries the conflicts that matter. Python writes a `.pyc` from the
/// `.py` beside it, on each machine independently, and the two are never
/// byte-identical — the header records the source file's mtime, which differs
/// the moment the source is copied. So every machine that has run the code
/// disagrees with every other about every cached module, forever.
///
/// The verdict is unchanged: both sides still pick the same winner by the same
/// rule, or the folders would not converge. What changes is the bookkeeping —
/// nothing is counted and nothing is quarantined, because the copy that lost is
/// not a version of anyone's work and keeping it helps nobody.
///
/// Deliberately narrow. A `.pyc` *inside* a `__pycache__` directory is a shape
/// with no other meaning; one somewhere else might be somebody's artefact, and
/// a general ignore list is a different feature that has to be configurable
/// rather than guessed at.
pub fn is_regenerable(rel: &str) -> bool {
    rel.rsplit(SEPARATORS)
        .next()
        .is_some_and(|n| n.ends_with(".pyc"))
        && rel.split(SEPARATORS).any(|c| c == "__pycache__")
}

/// Path separators as either platform writes them. An index path uses forward
/// slashes, but a caller holding a native path should get the same answer.
const SEPARATORS: [char; 2] = ['/', '\\'];

/// Where a losing version goes.
///
/// Outside the synced folder, deliberately. A conflict copy written *inside* it
/// is itself synced, so every device ends up with one, and those copies then
/// conflict with each other. Phase 0 named this as the thing that makes
/// conflict handling feel like a mess rather than a safety net.
pub fn quarantine_path(
    root: &std::path::Path,
    rel: &str,
    hash: &ContentHash,
) -> std::path::PathBuf {
    root.join(".syncapp")
        .join("conflicts")
        .join(quarantine_name(rel, hash))
}

/// The same location written relative to the folder, for showing a human.
///
/// "Nothing is deleted" is only true to someone who can find the copy, so the
/// panel has to be able to name it exactly. Built from the same pieces as
/// [`quarantine_path`] rather than beside it: two spellings of one path drift,
/// and the one on screen would be the one nobody tests.
pub fn quarantine_rel(rel: &str, hash: &ContentHash) -> String {
    format!(".syncapp/conflicts/{}", quarantine_name(rel, hash))
}

/// Flattened path plus a hash prefix: unique per losing version, and readable
/// enough that the original path can be recognised. Bounded like a trash
/// entry's name — see [`crate::util::flat_name`] — or a deep enough path could
/// not be quarantined at all, and the conflict could not be settled.
fn quarantine_name(rel: &str, hash: &ContentHash) -> String {
    let short: String = hash.as_bytes()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let flat = crate::util::flat_name(rel, 200);
    format!("{flat}.{short}")
}
