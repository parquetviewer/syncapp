//! Taking two peers from "connected" to "these folders agree".
//!
//! One state machine, run identically on both ends: hello, reconcile, ask for
//! what is missing, receive it, apply it durably, record it. It consumes and
//! produces [`Frame`]s and touches no socket, so it runs on `SimNet` under
//! reordering and partitions long before it runs on QUIC.
//!
//! # Restartability instead of retransmission
//!
//! The [`Transport`](crate::net::Transport) trait promises nothing about
//! delivery, and `SimNet` takes that literally. QUIC, the real transport, is
//! reliable within a connection — so the loss that actually happens is not a
//! dropped message but a **dropped connection**, and the answer to that is not
//! per-message retries.
//!
//! The answer is that a session is disposable. Everything it learns is derived
//! from the two indexes, so an interrupted session leaves no state to repair:
//! reconnect, start a fresh one, and it re-derives exactly what is still
//! missing. Whatever arrived before the interruption is already durable and
//! recorded, so the second session simply has less to do. That property is
//! tested by killing a session halfway and running another.
//!
//! # Deletions, and the brake on them
//!
//! A deleted file is a tombstone row, so "this peer deleted it" and "this peer
//! has not received it yet" are different claims, and a deletion travels the
//! same road as an edit. What it does not do is apply the moment it lands:
//! deletions wait for the end of the session and go before the
//! [`DeletionGuard`] as one batch, so a peer whose folder was emptied cannot
//! empty this one a wave at a time. A batch the guard holds stays held, path
//! by path, until a person approves exactly that batch — see
//! [`crate::held`] for how the panel shows them what they are approving.
//!
//! # Nothing from the wire is trusted with a path
//!
//! Every path a peer names is checked before it is read, written or deleted
//! here — see [`crate::walk::is_safe_rel`] — and blocks are served only for
//! files the index holds. Pairing trusts a device with a folder, not with the
//! machine the folder is on.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::applier::{Applier, FileSpec};
use crate::fs::FileSystem;
use crate::index::{Claim, ContentHash, FileMeta, FolderId, Index, Intent};
use crate::net::{PeerId, Transport};
use crate::recon::{self, Divergence, Reconciler};
use crate::safety::{DeletionGuard, DeletionSet, Trash, Verdict as GuardVerdict};
use crate::transfer::{self, BUNDLE_TARGET, Receiver, Route, Sender, route_for};
use crate::versions::{self, Resolution, Side, VersionVector};
use crate::wire::Frame;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("session: {0}")]
    Fs(#[from] crate::fs::Error),
    #[error("session: {0}")]
    Index(#[from] crate::index::Error),
    #[error("session: {0}")]
    Net(#[from] crate::net::Error),
    #[error("session: {0}")]
    Wire(#[from] crate::wire::Error),
    #[error("session: peer reported: {0}")]
    Peer(String),
    #[error("session: peer speaks folder {theirs}, this session is folder {ours}")]
    WrongFolder { ours: u64, theirs: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Greeting,
    Reconciling,
    Fetching,
}

/// Paths per `Want` frame. Bounds the frame itself and, more importantly, the
/// peer's working set while serving it: at 64 KiB per bundled file the worst
/// answer to one wave is ~64 MiB of reads, not the folder.
pub const FETCH_WAVE: usize = 1_000;

/// Reconciliation frames allowed in flight at once.
///
/// Splitting a reconciliation answer is safe in any proportion — each piece
/// covers its own sub-range and is compared on its own — but *sending* all the
/// pieces at once is not. Reconciling 1.7 million paths produced 946 frames of
/// roughly 440 KB from one side, some 400 MB pushed into a 2.5 MB/s link in one
/// go. The link then had no room left for anything else: the peer's dial could
/// not complete inside its timeout, it opened a fresh session, and the frames
/// of the old one were lost. Measured on that run: 946 frames sent, 500
/// arrived, and reconciliation never finished on any attempt.
///
/// So the pieces leave in a window, and the rest wait. Each frame arriving from
/// the peer releases one more — a peer that is answering is a peer that has
/// room. Total bytes are unchanged; what changes is that a folder of any size
/// now takes longer rather than saturating the link and destroying itself.
pub const RECON_WINDOW: usize = 8;

/// Held paths named in a [`Frame::Held`], at most.
///
/// Enough for the other machine to show what it deleted that this one is
/// holding, and how much of it was really a move; bounded, because the batch
/// this matters most for — a wiped folder — is two million paths. Past this
/// the frame carries an evenly spaced sample, which keeps the directory
/// breakdown honest in proportion if not in count.
pub const HELD_PATHS_SENT: usize = 50_000;

/// Items per reconciliation frame. One exchange can legitimately carry the
/// whole difference — a first sync against an empty peer lists *everything* —
/// and at ~110 bytes per item the real corpus would be a ~180 MB frame against
/// a 64 MiB cap. Splitting is protocol-safe because each piece covers its own
/// sub-range: both sides compare per range, so a partitioned listing reaches
/// the same conclusions as the whole one.
pub const RECON_MAX_ITEMS: usize = 4_000;

/// What to do with a version of a path the peer is offering.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// Ours already knows everything theirs does. Nothing to write, nothing to
    /// record.
    Skip,
    /// Ours stays on disk, but the history moves on — either the bytes agreed
    /// all along, or ours won a conflict. Recording the merged vector is what
    /// stops the two sides rediscovering the same disagreement forever.
    Keep(VersionVector),
    /// Theirs replaces ours. `quarantine` when ours was a real version that lost
    /// a conflict, rather than something simply out of date.
    Take {
        merged: VersionVector,
        quarantine: bool,
    },
}

/// A large file this side has decided to take, waiting on its blocks.
///
/// The decision is made when the block map arrives and has to survive until the
/// last block does — possibly several frames later.
struct Incoming {
    version: VersionVector,
    quarantine: bool,
    /// The content hash the peer read alongside the block map: what the file
    /// will hash to once assembled, and what the index records for it.
    hash: ContentHash,
}

/// Blocks of large files asked for at once, across every file in the session.
///
/// The peer reads each requested block into memory before it can send it, so
/// this is what bounds its memory, and it is a bound worth having: the first
/// version asked for every missing block of a file in one request, and a file
/// missing entirely is every block — a 20 GiB video became a 20 GiB
/// allocation on the machine serving it, and a wave of large files the sum of
/// them. Each arriving block buys the next one, so the window never empties
/// while the link is moving.
pub const BLOCKS_IN_FLIGHT: usize = 64;

/// A large file's block map, and which of its blocks are still to come.
struct Pending {
    map: Vec<transfer::BlockHash>,
    /// Missing and not yet asked for.
    queued: std::collections::BTreeSet<u32>,
    /// Asked for and not yet arrived.
    asked: std::collections::BTreeSet<u32>,
}

/// One path where both sides edited and a winner had to be picked.
///
/// The count on its own is not something a human can act on: "конфликтов 8"
/// says something happened and nothing about what, where, or whether anything
/// is at risk. Nothing is ever lost to a conflict, but that is only true to
/// someone who can find the copy that lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictNote {
    /// Relative to the folder, as everything else in the index is.
    pub path: String,
    /// True when this machine's copy is the one left on disk. The loser is
    /// then on the *peer's* machine: both sides run the same rule and reach
    /// the same verdict, so each quarantines its own loser and neither fetches
    /// the other's just to throw it away.
    pub we_kept: bool,
    /// Where the losing copy was set aside here, when it was ours to set
    /// aside. Relative to the folder. `None` means our copy won, or the losing
    /// side held a deletion and there were no bytes to keep.
    pub set_aside: Option<String>,
    /// The two versions that met, as this side saw them. The same pair meeting
    /// again in the next sync is never two people: see
    /// [`crate::hub::repeated_conflicts`].
    pub ours: Claim,
    pub theirs: Claim,
}

/// What an audit found: whether the two folders actually hold the same files,
/// and the numbers behind the answer.
///
/// Recorded rather than merely returned, because the thing that asks — a button
/// on a panel — is not the thing that runs the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    /// Which subtree was compared. Empty is the whole folder — worth showing,
    /// because "совпадают" about one directory and about everything are
    /// different claims.
    pub scope: String,
    /// Same count *and* same 256-bit summary. Anything else is `false`.
    pub agree: bool,
    pub ours_files: u64,
    pub ours_bytes: u64,
    pub theirs_files: u64,
    pub theirs_bytes: u64,
}

/// What the peer said when it refused this side's deletions.
///
/// Kept beside the audit for the same reason: the thing that shows it — a
/// panel on the machine whose button started the sync — is not the thing that
/// ran the conversation, and without this it can only say the folders differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHold {
    /// How many of our deletions the peer has refused so far.
    pub deletions: u64,
    /// The guard's own words for why.
    pub reason: String,
    /// Which paths, up to [`HELD_PATHS_SENT`] of them. Behind an `Arc`
    /// because stats are cloned every tick and this can be fifty thousand
    /// strings.
    pub paths: Arc<Vec<String>>,
    /// Names those paths, as [`DeletionSet::id`] does — the same id the
    /// holding side shows whenever every path was sent.
    pub id: u64,
}

/// Where two folders differ, one level at a time: the children of a prefix
/// whose summaries disagree.
///
/// Kept beside the audit for the same reason: the thing that asks is a page,
/// and the thing that answers is a conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locate {
    /// Which prefix was compared. Empty is the whole folder.
    pub scope: String,
    /// Children whose summaries differ, by name. Empty name: the files lying
    /// directly in the prefix.
    pub differing: Vec<LocateEntry>,
    /// Children that agreed.
    pub same: u64,
}

/// One child that differs: a subfolder, or a file lying directly in the
/// prefix (`file`). A side that has no entry at all for the child — not even a
/// tombstone — has `None` for its counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocateEntry {
    pub name: String,
    pub file: bool,
    pub ours_files: Option<u64>,
    pub theirs_files: Option<u64>,
    pub ours_bytes: Option<u64>,
    pub theirs_bytes: Option<u64>,
}

/// How many differing children a [`Locate`] lists. Enough to act on, bounded
/// so a folder of ten thousand differing subfolders cannot grow a frame
/// without limit.
pub const LOCATE_SAMPLE: usize = 200;

impl Locate {
    /// Compares two lists of children, both sorted by name.
    pub fn compare(scope: &str, ours: &[recon::ChildClaim], theirs: &[recon::ChildClaim]) -> Self {
        let mut differing = Vec::new();
        let mut same = 0u64;
        let (mut i, mut j) = (0usize, 0usize);
        loop {
            let (o, t) = (ours.get(i), theirs.get(j));
            let entry = match (o, t) {
                (None, None) => break,
                (Some(o), Some(t)) if o.name == t.name => {
                    i += 1;
                    j += 1;
                    if o.fingerprint == t.fingerprint && o.files == t.files {
                        same += 1;
                        continue;
                    }
                    LocateEntry {
                        name: o.name.clone(),
                        file: o.file || t.file,
                        ours_files: Some(o.files),
                        theirs_files: Some(t.files),
                        ours_bytes: Some(o.bytes),
                        theirs_bytes: Some(t.bytes),
                    }
                }
                (Some(o), t) if t.is_none_or(|t| o.name < t.name) => {
                    i += 1;
                    LocateEntry {
                        name: o.name.clone(),
                        file: o.file,
                        ours_files: Some(o.files),
                        theirs_files: None,
                        ours_bytes: Some(o.bytes),
                        theirs_bytes: None,
                    }
                }
                (_, Some(t)) => {
                    j += 1;
                    LocateEntry {
                        name: t.name.clone(),
                        file: t.file,
                        ours_files: None,
                        theirs_files: Some(t.files),
                        ours_bytes: None,
                        theirs_bytes: Some(t.bytes),
                    }
                }
                (Some(_), None) => unreachable!("covered by the arm above"),
            };
            if differing.len() < LOCATE_SAMPLE {
                differing.push(entry);
            }
        }
        Locate {
            scope: scope.to_string(),
            differing,
            same,
        }
    }
}

/// How many conflicting paths a session remembers. The counter keeps counting
/// past this; the list is a sample large enough to act on and bounded so a
/// pathological session cannot grow the panel without limit.
pub(crate) const CONFLICT_SAMPLE: usize = 100;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionStats {
    pub frames_in: u64,
    pub frames_out: u64,
    /// Paths reconciliation found the peer has and this side does not.
    pub wanted: u64,
    pub files_received: u64,
    pub bytes_received: u64,
    /// Files served to the peer.
    pub files_sent: u64,
    /// Blocks the peer already had, so they never crossed.
    pub blocks_skipped: u64,
    /// Deletions announced to the peer.
    pub deletions_sent: u64,
    /// Deletions applied here: files moved to the trash. A tombstone recorded
    /// for a path that held nothing here is not counted.
    pub deletions_applied: u64,
    /// Deletions the guard refused to apply. Nothing was removed.
    pub deletions_held: u64,
    /// Deletions of ours the *peer's* guard refused, and why — from its
    /// [`Frame::Held`]. Carried, not summed: it describes the peer's answer to
    /// the batch it last saw.
    pub peer_held: Option<PeerHold>,
    /// Paths where neither side's history dominated and a winner had to be
    /// picked. The number worth watching: a healthy folder produces none.
    pub conflicts: u64,
    /// Which paths those were, up to [`CONFLICT_SAMPLE`] of them.
    pub conflict_paths: Vec<ConflictNote>,
    /// The answer to "are these two folders the same", when one was asked for.
    /// Carried rather than summed: it describes one exchange, not a total.
    pub audit: Option<Audit>,
    /// Where the two folders differ, one level of the tree at a time, when
    /// that was asked. Carried like the audit: it describes one exchange.
    pub locate: Option<Locate>,
    /// Reconciliation has compared the whole folder, so `remaining` counts down
    /// rather than up. Carried, not summed.
    pub recon_done: bool,
    /// Losing versions set aside in the control directory rather than lost.
    pub quarantined: u64,
    /// Paths reconciliation knows the peer has and this side has not yet
    /// received. A snapshot of the current wave, not a total: it rises and
    /// falls as reconciliation works through the folder.
    pub remaining: u64,
    /// How many files the peer holds, from its greeting. Zero means it has not
    /// greeted yet, not that it is empty.
    ///
    /// The only honest answer to "how much of this job is left" before
    /// reconciliation has walked the whole folder, which on a large one takes
    /// long enough to matter to whoever is watching.
    pub peer_files: u64,
    /// The same for total size, and the reason both are carried: a folder of a
    /// few large files moves gigabytes while its file count stands still for
    /// minutes, because a file exists only once its last block lands.
    pub peer_bytes: u64,
    /// Content that was dropped rather than applied: because the folder is
    /// send-only, because it arrived before any greeting, or because its path
    /// would land outside the folder. Should stay at zero — anything counted
    /// here is the other side sending what nobody asked for, or what nobody
    /// may write.
    pub refused_incoming: u64,
    /// Paths that met the same two versions in conflict in two syncs running.
    /// Set by the hub, which is what sees one sync after another. See
    /// [`crate::hub::repeated_conflicts`].
    pub repeated_conflicts: Vec<String>,
}

/// One side of a sync conversation.
pub struct Session<'a, F: FileSystem> {
    fs: &'a F,
    index: &'a Index,
    folder: FolderId,
    root: PathBuf,
    phase: Phase,
    recon: Reconciler<'a>,
    /// What this conversation is about: the whole folder, or one subtree.
    ///
    /// Scoping costs nothing because reconciliation was already range-based —
    /// the opening claim names a range and every step below stays inside it.
    /// The peer never sends an opening claim of its own, so naming the range on
    /// this side scopes both.
    scope: recon::Range,
    /// What the peer holds that this side lacks and this wave has asked for.
    need: BTreeMap<String, Claim>,
    /// Every path any wave has asked for, so the next wave never re-asks.
    requested: std::collections::BTreeSet<String>,
    /// Large files asked for and not yet complete: their block maps, and which
    /// blocks are still to come.
    ///
    /// Only that. The blocks themselves go straight into a partial file on
    /// disk, so they survive the session that fetched them — and which ones
    /// have landed is tracked here rather than re-derived from the disk. The
    /// first version re-hashed the whole partial on every arriving frame,
    /// which is quadratic in the size of the file: a gigabyte took some 130
    /// gigabytes of hashing to receive, and a file of several never finished.
    pending_blocks: BTreeMap<String, Pending>,
    /// Blocks asked for across all of them. See [`BLOCKS_IN_FLIGHT`].
    blocks_asked: usize,
    /// Decisions already made about those files, waiting on their blocks.
    incoming: BTreeMap<String, Incoming>,
    /// How much deletion is too much to apply without asking.
    guard: DeletionGuard,
    /// Serve, never receive: this folder is a source and nothing the peer says
    /// may touch it.
    ///
    /// For pointing a daemon at a working directory that must not change
    /// underneath its owner. The guard above bounds the damage of a deletion;
    /// this removes the possibility of one. Two layers, because they fail
    /// differently: nothing is asked for, *and* anything that arrives anyway is
    /// dropped before it reaches the disk.
    send_only: bool,
    /// Reconciliation frames generated but not yet sent, oldest first.
    ///
    /// See [`RECON_WINDOW`]. Holding them here rather than handing them to the
    /// transport is the whole mechanism: the transport would take all of them
    /// and then drop what it could not carry.
    backlog: std::collections::VecDeque<Frame>,
    /// Why a batch of deletions was refused, if one was.
    held: Option<String>,
    /// Which paths were refused, all of them, in the order they arrived. The
    /// count alone gave a person nothing to decide with.
    held_paths: Vec<String>,
    /// The held count the peer has been told, so it hears each increase once.
    announced_held: u64,
    /// A batch a person read and approved, path by path. Deletions in it go
    /// through whatever the guard thinks; the rest are judged as usual.
    approved: Option<Arc<DeletionSet>>,
    /// How many deletions this session applied on the strength of that
    /// approval, which is what spends it.
    approved_applied: u64,
    /// Files this session removed on the guard's say-so rather than a
    /// person's: what the guard counts a later batch in this session with.
    unasked_removed: u64,
    /// Deletions the peer has propagated and this side has agreed to, waiting
    /// for the end of the session to be applied as one. See
    /// [`Session::apply_deletions`] for why none of them goes early.
    deferred_deletions: Vec<(String, VersionVector)>,
    stats: SessionStats,
    greeted: bool,
    /// This side has nothing further to ask for and has said so.
    local_done: bool,
    /// How many files the peer said it holds, from its `Hello`.
    ///
    /// The only figure available before reconciliation finishes that says how
    /// big the job is. Zero until the greeting lands — and a greeting can
    /// arrive after the reconciliation it was sent with, so a panel should
    /// treat zero as "not yet known" rather than as an empty folder.
    peer_files: u64,
    /// How many bytes the peer's folder holds, from the same greeting.
    peer_bytes: u64,
    /// The peer has said the same.
    ///
    /// Both are needed. `Done` means "nothing more *from me*", not "we are
    /// finished" — an earlier version treated it as the latter, so whichever
    /// peer spoke first silenced the other halfway through its own fetching and
    /// only one folder converged.
    peer_done: bool,
    /// The folder's `.syncignore`, loaded once per session so both directions
    /// of the exchange agree with the scanner about what does not exist.
    rules: Option<crate::ignore_rules::IgnoreRules>,
    /// This machine's id, for recording an edit the index has not seen yet.
    /// See [`Session::freshen`].
    device: Option<PeerId>,
}

impl<'a, F: FileSystem> Session<'a, F> {
    pub fn new(fs: &'a F, index: &'a Index, folder: FolderId, root: impl Into<PathBuf>) -> Self {
        let root: PathBuf = root.into();
        // Loaded here rather than handed in: every caller would pass the same
        // thing, and the one that forgot would accept paths the scanner
        // refuses — exactly the asymmetry the rules exist to close.
        let rules = crate::ignore_rules::IgnoreRules::load(&root);
        Self {
            fs,
            index,
            folder,
            root,
            phase: Phase::Greeting,
            recon: Reconciler::new(index, folder),
            scope: recon::Range::all(),
            need: BTreeMap::new(),
            requested: std::collections::BTreeSet::new(),
            pending_blocks: BTreeMap::new(),
            blocks_asked: 0,
            incoming: BTreeMap::new(),
            guard: DeletionGuard::default(),
            send_only: false,
            backlog: std::collections::VecDeque::new(),
            held: None,
            held_paths: Vec::new(),
            announced_held: 0,
            approved: None,
            approved_applied: 0,
            unasked_removed: 0,
            deferred_deletions: Vec::new(),
            stats: SessionStats::default(),
            greeted: false,
            local_done: false,
            peer_files: 0,
            peer_bytes: 0,
            peer_done: false,
            rules,
            device: None,
        }
    }

    fn ignored(&self, rel: &str) -> bool {
        self.rules.as_ref().is_some_and(|r| r.matches(rel))
    }

    pub fn stats(&self) -> SessionStats {
        let mut out = self.stats.clone();
        // Known from the divergence: everything of theirs, minus what earlier
        // waves already satisfied (requested and no longer outstanding).
        let satisfied = (self.requested.len() - self.need.len()) as u64;
        out.remaining = (self.recon.divergence().theirs.len() as u64).saturating_sub(satisfied);
        // Whether `remaining` is a countdown yet. Until reconciliation has
        // walked the whole folder it is a running tally of what has been found
        // so far, and it *rises* — which reads as a countdown going backwards
        // to anyone watching it.
        out.recon_done = self.recon.is_done();
        out.peer_files = self.peer_files;
        out.peer_bytes = self.peer_bytes;
        out
    }

    /// How aggressive a deletion has to be before it is held for a human.
    pub fn deletion_guard(mut self, guard: DeletionGuard) -> Self {
        self.guard = guard;
        self
    }

    /// The guard this session runs under.
    pub fn guard(&self) -> DeletionGuard {
        self.guard
    }

    /// Lets through exactly these deletions, whatever the guard makes of
    /// them: a person has read the batch and said it is meant. Anything the
    /// peer wants deleted outside it is judged as though there were no
    /// approval at all.
    pub fn approved_deletions(mut self, set: Arc<DeletionSet>) -> Self {
        self.approved = Some(set);
        self
    }

    /// The approval this session carries, if any. For the hub, which spends
    /// an approval only on the session it was given to.
    pub fn approval(&self) -> Option<&Arc<DeletionSet>> {
        self.approved.as_ref()
    }

    /// Deletions applied because they were approved, rather than because the
    /// guard let them through.
    pub fn approved_applied(&self) -> u64 {
        self.approved_applied
    }

    /// Serve this folder and never write to it.
    ///
    /// The peer still reconciles and still fetches whatever it lacks — this
    /// side simply stops being a destination. Nothing is requested, so nothing
    /// is normally sent; and a `Bundle`, `BlockMap` or `Blocks` arriving anyway
    /// is counted and dropped rather than applied, which is what makes this a
    /// guarantee about the disk rather than about the protocol behaving.
    pub fn send_only(mut self) -> Self {
        self.send_only = true;
        self
    }

    /// This machine's device id. With it, a file whose disk no longer matches
    /// the index is indexed before anything is decided about it — see
    /// [`Session::freshen`]. Every daemon sets it; without it the session
    /// trusts the index as it stands.
    pub fn device(mut self, device: PeerId) -> Self {
        self.device = Some(device);
        self
    }

    /// Why deletions were refused, if they were. `None` when nothing was held.
    pub fn held_reason(&self) -> Option<&str> {
        self.held.as_deref()
    }

    /// Which paths were refused — every one, as many as `deletions_held`.
    pub fn held_paths(&self) -> &[String] {
        &self.held_paths
    }

    /// Both sides have run out of things to say.
    pub fn is_done(&self) -> bool {
        self.local_done && self.peer_done
    }

    /// This side has nothing outstanding, whatever the peer is still doing.
    pub fn is_satisfied(&self) -> bool {
        self.local_done
    }

    pub fn divergence(&self) -> &Divergence {
        self.recon.divergence()
    }

    /// The opening frames, sent by whichever side dialled.
    /// Reconciles one subfolder instead of everything.
    ///
    /// Same conversation, smaller range: the opening claim names it and the
    /// peer answers about that and nothing else, because every step below works
    /// per range already.
    pub fn start_in(&mut self, prefix: &str) -> Result<Vec<Frame>> {
        self.scope = recon::Range::under(prefix);
        self.start()
    }

    /// Opens the conversation, over `scope` — the whole folder unless
    /// [`Session::start_in`] narrowed it.
    pub fn start(&mut self) -> Result<Vec<Frame>> {
        self.greeted = true;
        self.phase = Phase::Reconciling;
        let hello = Frame::Hello {
            folder: self.folder,
            protocol: crate::wire::VERSION,
            files: self.index.count(self.folder).unwrap_or(0),
            bytes: self.index.total_bytes(self.folder).unwrap_or(0),
        };
        let opening = self.recon.start_in(self.scope.clone())?;
        self.backlog.extend(recon_frames(opening));
        // The one place the window is opened rather than merely refilled.
        let queued = self.release(RECON_WINDOW);
        let mut frames = vec![hello];
        frames.extend(queued);
        Ok(self.out(frames))
    }

    /// Opens an audit instead of a sync: one summary each way, no files, no
    /// reconciliation.
    ///
    /// Deliberately not a sync that happens to report at the end. A sync
    /// describes the moment it started and takes minutes to say so; this asks
    /// the only question that has a present-tense answer, and both sides pay one
    /// pass over their index for it.
    pub fn start_audit(&mut self) -> Result<Vec<Frame>> {
        self.start_audit_in("")
    }

    /// The same check aimed at one subfolder.
    ///
    /// For the case the whole-folder answer cannot serve: a folder that is
    /// never quiet reports a difference forever, and the question a person
    /// actually has is about the part they were just working in.
    pub fn start_audit_in(&mut self, prefix: &str) -> Result<Vec<Frame>> {
        let frame = self.audit_frame(prefix, false)?;
        Ok(self.out(vec![frame]))
    }

    /// This folder as one number the peer can compare against its own.
    fn audit_frame(&self, prefix: &str, answer: bool) -> Result<Frame> {
        let range = recon::Range::under(prefix);
        let claim = recon::claim_in(self.index, self.folder, range.clone())?;
        let (files, bytes) = recon::live_in(self.index, self.folder, &range)?;
        Ok(Frame::Audit {
            prefix: prefix.to_string(),
            files,
            bytes,
            fingerprint: claim.fingerprint,
            answer,
        })
    }

    /// Opens the check that says where: one summary per child of `prefix`
    /// goes out, the peer answers with its own, and both sides keep the
    /// children whose summaries disagree. See [`Frame::Locate`].
    pub fn start_locate_in(&mut self, prefix: &str) -> Result<Vec<Frame>> {
        let frame = self.locate_frame(prefix, false)?;
        Ok(self.out(vec![frame]))
    }

    fn locate_frame(&self, prefix: &str, answer: bool) -> Result<Frame> {
        let range = recon::Range::under(prefix);
        Ok(Frame::Locate {
            prefix: prefix.to_string(),
            children: recon::children_in(self.index, self.folder, &range)?,
            answer,
        })
    }

    /// This folder's size, as the peer's progress display needs it.
    fn folder_frame(&self) -> Frame {
        Frame::Folder {
            files: self.index.count(self.folder).unwrap_or(0),
            bytes: self.index.total_bytes(self.folder).unwrap_or(0),
        }
    }

    /// Handles one frame and produces whatever should go back.
    pub fn handle(&mut self, frame: Frame) -> Result<Vec<Frame>> {
        self.stats.frames_in += 1;
        let out = match frame {
            Frame::Error(msg) => return Err(Error::Peer(msg)),

            // **One-way, and only at the start of a conversation.** The side
            // that was dialled does *not* greet back. That reply carried no
            // information the initiator lacked — it already knows its own
            // folder — and it made `Hello` mean two different things: "I am
            // opening a conversation" and "I heard you". A hub cannot tell
            // those apart, so it could not use an arriving `Hello` to retire a
            // stale session without risking an infinite exchange of
            // greetings. Now it can, which is what stops two conversations
            // being multiplexed into one session when both peers dial at once.
            Frame::Hello {
                folder,
                files,
                bytes,
                ..
            } => {
                self.peer_files = files;
                self.peer_bytes = bytes;
                if folder != self.folder {
                    return Err(Error::WrongFolder {
                        ours: self.folder,
                        theirs: folder,
                    });
                }
                self.greeted = true;
                if self.phase == Phase::Greeting {
                    self.phase = Phase::Reconciling;
                    // The greeting can arrive *behind* the reconciliation it
                    // was sent with — same instant, separate QUIC streams — and
                    // that reconciliation may already have settled. Fetching is
                    // driven by receiving a Recon, so with none left to come
                    // there was nothing to drive it: the session sat greeted,
                    // reconciled and idle, never asking for a file and never
                    // saying Done.
                    //
                    // Deliberately here rather than in the Recon arm, where the
                    // same test would be simpler. Reconciliation only compares;
                    // fetching writes. Doing it on the greeting keeps every
                    // write behind the folder check above, which is the whole
                    // reason the Hello carries a folder id.
                    if self.recon.is_done() {
                        let mut out = vec![self.folder_frame()];
                        out.extend(self.begin_fetch()?);
                        return Ok(self.out(out));
                    }
                }
                // Receiving a greeting means this side was the one dialled, and
                // the caller has no way to learn how big this folder is. Answer
                // with the size and nothing else — see `Frame::Folder` for why
                // it is not a greeting back.
                vec![self.folder_frame()]
            }

            Frame::Folder { files, bytes } => {
                self.peer_files = files;
                self.peer_bytes = bytes;
                Vec::new()
            }

            // The peer's guard refused some of our deletions. Nothing to do
            // about it here — the decision is the other machine's to make —
            // but it is the answer to "why do the folders still differ", and
            // it has to reach the panel on this side.
            Frame::Held {
                deletions,
                reason,
                paths,
            } => {
                let id = DeletionSet::new(paths.iter().map(String::as_str)).id();
                self.stats.peer_held = Some(PeerHold {
                    deletions,
                    reason,
                    paths: Arc::new(paths),
                    id,
                });
                Vec::new()
            }

            Frame::Audit {
                prefix,
                files,
                bytes,
                fingerprint,
                answer,
            } => {
                // Summarise the range the *peer* named, or the two sides would
                // be comparing different questions and calling it an answer.
                let range = recon::Range::under(&prefix);
                let mine = recon::claim_in(self.index, self.folder, range.clone())?;
                let (mine_files, mine_bytes) = recon::live_in(self.index, self.folder, &range)?;
                // The same figure the greeting carries, so the card's "files
                // here / files there" stays comparable after a check.
                if prefix.is_empty() {
                    self.peer_files = files;
                    self.peer_bytes = bytes;
                }
                self.stats.audit = Some(Audit {
                    scope: prefix.clone(),
                    // Both halves, because either alone can agree by accident:
                    // two folders of the same size are common, two folders with
                    // the same 256-bit sum of every path and hash are not. The
                    // sum covers tombstones too; the count is of live files.
                    agree: mine_files == files && mine.fingerprint == fingerprint,
                    ours_files: mine_files,
                    ours_bytes: mine_bytes,
                    theirs_files: files,
                    theirs_bytes: bytes,
                });
                if answer {
                    // Our own asking has been answered; nothing more to say.
                    self.say_done()
                } else {
                    let mut out = vec![self.audit_frame(&prefix, true)?];
                    out.extend(self.say_done());
                    out
                }
            }

            Frame::Locate {
                prefix,
                children,
                answer,
            } => {
                let range = recon::Range::under(&prefix);
                let mine = recon::children_in(self.index, self.folder, &range)?;
                self.stats.locate = Some(Locate::compare(&prefix, &mine, &children));
                if answer {
                    self.say_done()
                } else {
                    let mut out = vec![Frame::Locate {
                        prefix,
                        children: mine,
                        answer: true,
                    }];
                    out.extend(self.say_done());
                    out
                }
            }

            Frame::Recon(msg) => {
                let reply = self.recon.handle(msg)?;
                let mut out = Vec::new();
                if let Some(m) = reply {
                    let frames = recon_frames(m);
                    out.extend(self.queue_recon(frames));
                } else {
                    // No answer of our own, but their frame is still evidence
                    // that the link is carrying traffic, so the window moves.
                    out.extend(self.release(1));
                }
                // Fetch as soon as *our* reconciler has settled, whether it
                // settled by receiving `Done` or by sending it. Waiting only for
                // the receiving case meant the side that spoke last never
                // fetched, and only one of the two folders converged.
                if self.recon.is_done() && self.phase == Phase::Reconciling {
                    out.extend(self.begin_fetch()?);
                }
                out
            }

            Frame::Want { paths } => self.serve(&paths)?,

            // The second layer of `send_only`, and the one that makes it a
            // promise about the disk. The first is that nothing was ever asked
            // for; this catches content arriving regardless — a peer running
            // older code, a frame from a conversation this side has forgotten,
            // or simply a bug. Dropped before `absorb_bundle`, which is where
            // writes and deletions both live.
            Frame::Bundle(_) | Frame::BlockMap { .. } | Frame::Blocks { .. } if self.send_only => {
                self.stats.refused_incoming += 1;
                Vec::new()
            }

            // Content before any greeting is content nobody asked for: files
            // are only ever sent in answer to a `Want`, and this side asks
            // only once a conversation has been opened and its folder
            // checked. What arrives this way is a frame left over from a
            // conversation that has been replaced — the hub opens a fresh
            // session for it — and it used to be written as if requested.
            Frame::Bundle(_) | Frame::BlockMap { .. } | Frame::Blocks { .. } if !self.greeted => {
                self.stats.refused_incoming += 1;
                Vec::new()
            }

            Frame::Bundle(bundle) => {
                self.absorb_bundle(bundle)?;
                let mut out = self.finish_if_idle()?;
                out.extend(self.announce_hold());
                out
            }

            // A path that would land outside the folder, or in the engine's own
            // directory, is not taken whatever the peer says. See
            // [`crate::walk::is_safe_rel`].
            Frame::BlockMap { ref path, .. } if !crate::walk::is_safe_rel(path) => {
                self.stats.refused_incoming += 1;
                Vec::new()
            }

            Frame::BlockMap {
                path,
                blocks,
                hash: their_hash,
                version,
            } => {
                // Decided before a single block is asked for. A large file this
                // side already has a newer version of is not worth a round trip,
                // let alone the blocks.
                match self.decide(&path, Claim::Live(their_hash), None, &version)? {
                    Verdict::Skip => {
                        self.need.remove(&path);
                        self.finish_if_idle()?
                    }
                    Verdict::Keep(vv) => {
                        self.index_version(&path, &vv)?;
                        self.need.remove(&path);
                        self.finish_if_idle()?
                    }
                    Verdict::Take { merged, quarantine } => {
                        // Declared before a single block is written, so a death
                        // part-way through a large file is finished by the next
                        // scan rather than read as a local edit.
                        self.declare_intents(&[(
                            path.as_str(),
                            Intent {
                                claim: Claim::Live(their_hash),
                                version: merged.clone(),
                                at_ns: crate::index::now_ns(),
                            },
                        )])?;
                        let receiver = Receiver::new(self.fs, &self.root);
                        let missing = receiver.missing_blocks(&path, &blocks)?;
                        self.stats.blocks_skipped += (blocks.len() - missing.len()) as u64;
                        self.incoming.insert(
                            path.clone(),
                            Incoming {
                                version: merged,
                                quarantine,
                                hash: their_hash,
                            },
                        );
                        if missing.is_empty() {
                            // Every block already on disk, between the old
                            // version and whatever an earlier session staged.
                            self.assemble(&path, &blocks)?;
                            self.finish_if_idle()?
                        } else {
                            self.pending_blocks.insert(
                                path,
                                Pending {
                                    map: blocks,
                                    queued: missing.into_iter().collect(),
                                    asked: Default::default(),
                                },
                            );
                            self.ask_blocks()
                        }
                    }
                }
            }

            // Served as read, a frame's worth at a time, and only for a file
            // this folder actually offers: a path the index does not hold as a
            // live file — ignored, cached bytecode, outside the folder, never
            // there at all — is not read on a peer's say-so. Before, this was
            // the one request that went straight to the disk, and a peer could
            // read anything inside the folder or, with `..`, outside it.
            Frame::WantBlocks { path, indices } => {
                if !self.serves(&path)? {
                    Vec::new()
                } else {
                    let sender = Sender::new(self.fs, &self.root);
                    let mut out = Vec::new();
                    let mut frame: Vec<(u32, Vec<u8>)> = Vec::new();
                    let mut bytes = 0usize;
                    // Bounded however many the peer asked for: this side never
                    // asks for more than the window, so a request past it is
                    // a peer trying to make this machine read a whole file
                    // into memory, and what is past the window is not owed.
                    for index in indices.into_iter().take(BLOCKS_IN_FLIGHT) {
                        let Some(data) = sender.block(&path, index)? else {
                            continue;
                        };
                        bytes += data.len();
                        frame.push((index, data));
                        if bytes >= BUNDLE_TARGET {
                            out.push(Frame::Blocks {
                                path: path.clone(),
                                blocks: std::mem::take(&mut frame),
                            });
                            bytes = 0;
                        }
                    }
                    if !frame.is_empty() {
                        out.push(Frame::Blocks {
                            path,
                            blocks: frame,
                        });
                    }
                    out
                }
            }

            // Staged to disk immediately, never accumulated in memory. That is
            // what makes a dropped connection cost the blocks still in flight
            // rather than every block that already arrived.
            Frame::Blocks { path, blocks } => {
                let mut out = self.take_blocks(&path, blocks)?;
                out.extend(self.finish_if_idle()?);
                out
            }

            // "Nothing more from me" — not "we are finished". This side may
            // still be mid-fetch, and must keep going.
            Frame::Done => {
                self.peer_done = true;
                Vec::new()
            }
        };
        Ok(self.out(out))
    }

    /// Whether this folder offers `path` to a peer: a path inside it, held by
    /// the index as a live file, and nothing the rules keep on this machine.
    fn serves(&self, path: &str) -> Result<bool> {
        if !crate::walk::is_safe_rel(path) || versions::is_regenerable(path) || self.ignored(path) {
            return Ok(false);
        }
        Ok(self
            .index
            .get(self.folder, path)?
            .is_some_and(|m| !m.is_deleted()))
    }

    /// Asks for more blocks while the window has room, across every pending
    /// file in path order. See [`BLOCKS_IN_FLIGHT`].
    fn ask_blocks(&mut self) -> Vec<Frame> {
        let mut out = Vec::new();
        for (path, p) in self.pending_blocks.iter_mut() {
            let room = BLOCKS_IN_FLIGHT.saturating_sub(self.blocks_asked);
            if room == 0 {
                break;
            }
            let mut indices = Vec::new();
            while indices.len() < room {
                let Some(i) = p.queued.pop_first() else {
                    break;
                };
                p.asked.insert(i);
                indices.push(i);
            }
            if !indices.is_empty() {
                self.blocks_asked += indices.len();
                out.push(Frame::WantBlocks {
                    path: path.clone(),
                    indices,
                });
            }
        }
        out
    }

    /// Stages the blocks that arrived for a pending file, puts the file in
    /// place once the last has landed, and refills the window.
    fn take_blocks(&mut self, path: &str, blocks: Vec<(u32, Vec<u8>)>) -> Result<Vec<Frame>> {
        let Some(p) = self.pending_blocks.get_mut(path) else {
            // Never asked for, or already assembled and this is a duplicate.
            // Both are ordinary.
            return Ok(Vec::new());
        };
        // Checked against the map as they land, which is what lets the
        // bookkeeping be trusted without reading the partial back. `finish`
        // checks every block once more before anything is put in place.
        let mut good = Vec::with_capacity(blocks.len());
        let mut changed = false;
        for (i, data) in blocks {
            match p.map.get(i as usize) {
                Some(h) if transfer::BlockHash::of(&data) == *h => good.push((i, data)),
                Some(_) => changed = true,
                None => {}
            }
        }
        Receiver::new(self.fs, &self.root).stage(path, &good)?;
        for (i, _) in &good {
            if p.asked.remove(i) {
                self.blocks_asked = self.blocks_asked.saturating_sub(1);
            }
            p.queued.remove(i);
        }
        if changed {
            // The file changed on the peer after it sent the map, so what
            // arrives now belongs to a version nobody decided to take. Given
            // up for this session: what was staged stays, and the next
            // session starts from a fresh map.
            if let Some(p) = self.pending_blocks.remove(path) {
                self.blocks_asked = self.blocks_asked.saturating_sub(p.asked.len());
            }
            self.incoming.remove(path);
            self.need.remove(path);
            return Ok(self.ask_blocks());
        }
        if p.queued.is_empty() && p.asked.is_empty() {
            let p = self.pending_blocks.remove(path).expect("present above");
            self.assemble(path, &p.map)?;
        }
        Ok(self.ask_blocks())
    }

    /// Reconciliation is settled; start asking for what this side lacks.
    fn begin_fetch(&mut self) -> Result<Vec<Frame>> {
        self.phase = Phase::Fetching;
        self.next_wave()
    }

    /// Asks for the next [`FETCH_WAVE`] paths this side lacks.
    ///
    /// In waves, never all at once. The first version sent every missing path
    /// in a single `Want` — which on the real corpus is ~100 MB of path strings
    /// against a 64 MiB frame cap, and worse, obliged the peer to read the
    /// entire answer into memory before sending any of it. A folder-sized first
    /// sync would have refused to encode or died allocating. The wave bounds
    /// both ends: the frame and the peer's working set.
    ///
    /// Recomputed from the divergence each time rather than snapshotted once,
    /// so items a late reconciliation chunk adds are picked up by a later wave.
    fn next_wave(&mut self) -> Result<Vec<Frame>> {
        // A source folder asks for nothing, and says so at once. Reconciliation
        // still ran, so the peer knows what this side holds and can fetch it —
        // only the return direction is closed.
        if self.send_only {
            return Ok(self.say_done());
        }
        let mut paths: Vec<String> = Vec::new();
        for (path, hash) in &self.recon.divergence().theirs {
            if paths.len() >= FETCH_WAVE {
                break;
            }
            if self.requested.contains(path) {
                continue;
            }
            // Not even asked for: fetching a machine-generated cache from a
            // peer still indexing them would only be thrown away by `decide`,
            // and re-fetched by every following session.
            if versions::is_regenerable(path) {
                continue;
            }
            // Same for anything the folder's `.syncignore` names: the scanner
            // here would refuse it, so fetching it only feeds the quarantine.
            if self.ignored(path) {
                continue;
            }
            // And for a name that would land outside the folder, or in the
            // engine's own directory: not asked for, and refused if sent.
            if !crate::walk::is_safe_rel(path) {
                continue;
            }
            self.need.insert(path.clone(), *hash);
            self.requested.insert(path.clone());
            paths.push(path.clone());
        }
        self.stats.wanted += paths.len() as u64;

        if paths.is_empty() {
            if self.need.is_empty() && self.pending_blocks.is_empty() {
                // Everything asked for has landed, and nothing is left to ask
                // for: the deletions among it are judged and applied now, as
                // one whole. See `apply_deletions` for why not sooner.
                let deferred = std::mem::take(&mut self.deferred_deletions);
                self.apply_deletions(deferred)?;
                let mut out = self.announce_hold();
                out.extend(self.say_done());
                return Ok(out);
            }
            return Ok(Vec::new());
        }
        Ok(vec![Frame::Want { paths }])
    }

    /// Serves what the peer asked for: deletions and small files bundled, large
    /// ones by block map so only the differing blocks travel.
    ///
    /// Every answer carries the path's version vector, because the peer cannot
    /// decide what to do with a file without knowing its history.
    fn serve(&mut self, paths: &[String]) -> Result<Vec<Frame>> {
        let sender = Sender::new(self.fs, &self.root);
        let mut small: Vec<String> = Vec::new();
        let mut out: Vec<Frame> = Vec::new();
        let mut bundle = transfer::Bundle::default();

        for path in paths {
            // What is on the disk now is what will be sent, so the index is
            // brought up to it first. Otherwise the history sent with the bytes
            // is the history of whatever the index last saw: an edit made since
            // travelled labelled as the version before it, and the peer filed
            // it as a file of unknown origin — a conflict with the very edit
            // that followed it. See [`Session::freshen`].
            if crate::walk::is_safe_rel(path)
                && !versions::is_regenerable(path)
                && !self.ignored(path)
            {
                self.freshen(path)?;
            }
            let Some(meta) = self.index.get(self.folder, path)? else {
                // Never had it, or the tombstone has aged out. Nothing to say.
                continue;
            };
            let version = self.index.version_of(self.folder, path)?;

            if meta.is_deleted() {
                // A deletion is a claim about a path like any other, and rides
                // the same bundle. It carries no bytes and needs no block map.
                bundle.files.push(transfer::BundledFile {
                    path: path.clone(),
                    content: None,
                    was: Some(meta.content_hash),
                    version,
                });
                self.stats.deletions_sent += 1;
                continue;
            }

            match route_for(meta.size) {
                Route::Bundled => small.push(path.clone()),
                Route::Blocks => match sender.block_map_and_hash(path) {
                    // Changed again since the look above: the history would
                    // describe other bytes. The next session sends it.
                    Ok((_, hash)) if self.device.is_some() && hash != meta.content_hash => {}
                    Ok((blocks, hash)) => out.push(Frame::BlockMap {
                        path: path.clone(),
                        blocks,
                        hash,
                        version,
                    }),
                    // Gone since reconciliation. Routine on a live folder, and
                    // the peer simply never receives it.
                    Err(e) if e.is_not_found() => {}
                    Err(e) => return Err(e.into()),
                },
            }
        }

        let mut sent = 0usize;
        while sent < small.len() {
            let (files, taken, _vanished) = sender.bundle(&small[sent..], BUNDLE_TARGET)?;
            sent += taken;
            for (path, content) in files {
                if self.device.is_some()
                    && self.index.get(self.folder, &path)?.map(|m| m.content_hash)
                        != Some(ContentHash::of(&content))
                {
                    continue;
                }
                let version = self.index.version_of(self.folder, &path)?;
                bundle.files.push(transfer::BundledFile {
                    path,
                    content: Some(content),
                    was: None,
                    version,
                });
            }
            if bundle.bytes() >= BUNDLE_TARGET {
                self.stats.files_sent += bundle.files.len() as u64;
                out.push(Frame::Bundle(std::mem::take(&mut bundle)));
            }
        }
        if !bundle.is_empty() {
            self.stats.files_sent += bundle.files.len() as u64;
            out.push(Frame::Bundle(bundle));
        }
        Ok(out)
    }

    /// Decides what to do with each file in a bundle, then applies the writes
    /// and sets the deletions aside for the end of the session.
    ///
    /// Deletions are collected across the whole session rather than applied as
    /// they arrive, so the deletion guard sees everything the peer wants gone
    /// before any of it goes. A peer whose folder was wiped sends the wipe as
    /// a stream of ordinary-looking deletions, and checking each bundle on its
    /// own waved the wipe through one bundle at a time.
    fn absorb_bundle(&mut self, bundle: transfer::Bundle) -> Result<()> {
        let mut writes: Vec<FileSpec> = Vec::new();
        let mut written_versions: Vec<(String, VersionVector)> = Vec::new();
        let mut deletions: Vec<(String, VersionVector)> = Vec::new();
        let mut declared: Vec<(String, Intent)> = Vec::new();

        for file in bundle.files {
            // Never written, never deleted, whatever the peer says: a name
            // outside the folder or inside the engine's own directory. See
            // [`crate::walk::is_safe_rel`].
            if !crate::walk::is_safe_rel(&file.path) {
                self.stats.refused_incoming += 1;
                continue;
            }
            let theirs = match &file.content {
                Some(c) => Claim::Live(ContentHash::of(c)),
                None => Claim::Deleted,
            };
            let verdict = self.decide(&file.path, theirs, file.was.as_ref(), &file.version)?;
            self.need.remove(&file.path);

            match verdict {
                Verdict::Skip => {}
                Verdict::Keep(merged) => self.index_version(&file.path, &merged)?,
                Verdict::Take { merged, quarantine } => {
                    if quarantine {
                        self.quarantine(&file.path)?;
                    }
                    match file.content {
                        Some(content) => {
                            self.stats.files_received += 1;
                            self.stats.bytes_received += content.len() as u64;
                            declared.push((
                                file.path.clone(),
                                Intent {
                                    claim: theirs,
                                    version: merged.clone(),
                                    at_ns: crate::index::now_ns(),
                                },
                            ));
                            writes.push(FileSpec::new(file.path.clone(), content));
                            written_versions.push((file.path, merged));
                        }
                        None => deletions.push((file.path, merged)),
                    }
                }
            }
        }

        // Durable before the bytes are, or it was never there to be found.
        let pairs: Vec<(&str, Intent)> = declared
            .iter()
            .map(|(p, i)| (p.as_str(), i.clone()))
            .collect();
        self.declare_intents(&pairs)?;
        drop(pairs);
        self.write_durably(&writes)?;
        self.record_versions(&written_versions)?;
        if self.local_done {
            // A straggler: asked for after this side's goodbye, when the whole
            // had already been judged and applied. Judged on its own, with
            // what went before it counted in.
            self.apply_deletions(deletions)
        } else {
            self.deferred_deletions.extend(deletions);
            Ok(())
        }
    }

    /// Rebuilds a large file from its blocks and puts it in place.
    ///
    /// Streamed through the applier a block at a time, so the file never exists
    /// whole in memory. `finish` returning `false` means a block is still
    /// missing — nothing is written, the partial stays, and the next session
    /// picks up where this one stopped.
    fn assemble(&mut self, path: &str, map: &[transfer::BlockHash]) -> Result<()> {
        let Some(incoming) = self.incoming.remove(path) else {
            // Nothing decided to take this file, so nothing is written.
            self.need.remove(path);
            return Ok(());
        };
        if !self.still_as_decided(path)? {
            // Edited here while the blocks were on their way. Nothing is
            // written; the staged blocks stay for the next session, which
            // decides again with the edit in view.
            self.need.remove(path);
            return Ok(());
        }
        if incoming.quarantine {
            self.quarantine(path)?;
        }

        let receiver = Receiver::new(self.fs, &self.root);
        let applier = Applier::flat(self.fs, self.root.clone(), 1);
        if receiver.finish(path, map, &applier)? {
            self.stats.files_received += 1;
            self.stats.bytes_received += self.size_on_disk(path);
            // The content hash the peer read in the same pass as the map, and
            // `finish` verified every block against exactly that map — so there
            // is nothing to recompute by re-reading the file.
            //
            // Not what reconciliation said the peer holds. That was true when
            // the summaries were exchanged, and the file can have changed since
            // — or been a tombstone then, whose all-zero sentinel recorded
            // against live bytes made a row that reconciled as zeros for ever:
            // 297 identical files re-fetched every session. Nor a hash of the
            // block hashes, which is no content hash at all and never matched
            // the peer's.
            self.record(&[(path.to_string(), incoming.hash)])?;
            self.index_version(path, &incoming.version)?;
        }
        self.need.remove(path);
        Ok(())
    }

    /// Which version of a path wins, and what that costs.
    ///
    /// Every incoming file goes through here. The peer's bytes are **not**
    /// automatically the right answer: this side may hold something newer, or
    /// something concurrent that has to be kept rather than overwritten.
    fn decide(
        &mut self,
        path: &str,
        theirs: Claim,
        their_was: Option<&ContentHash>,
        their_version: &VersionVector,
    ) -> Result<Verdict> {
        // A machine-generated cache never crosses, whatever a peer offers.
        // Settling its conflicts quietly — the previous treatment — was not
        // enough: the file still synced, and a live Python rewrote it from the
        // source beside it the moment it landed, embedding a fresh source
        // mtime. Every sync converged the pair; every run of the code
        // un-converged it. Measured live as one `bot.cpython-312.pyc`
        // oscillating forever — the only divergence between two folders of
        // 1.9 million files, resynced daily to no effect. See
        // [`versions::is_regenerable`]; the scanner refuses these too, so this
        // guard only fires against a peer running an older build.
        if versions::is_regenerable(path) {
            return Ok(Verdict::Skip);
        }
        // User-ignored paths never cross either, whatever a peer running a
        // build without the rules — or without the `.syncignore` yet — offers.
        if self.ignored(path) {
            return Ok(Verdict::Skip);
        }
        self.freshen(path)?;
        let Some(meta) = self.index.get(self.folder, path)? else {
            // Nothing recorded here at all, so nothing to disagree with.
            return Ok(Verdict::Take {
                merged: their_version.clone(),
                quarantine: false,
            });
        };
        let ours = meta.claim();
        let our_version = self.index.version_of(self.folder, path)?;

        Ok(
            match versions::resolve((&our_version, &ours), (their_version, &theirs)) {
                Resolution::Unchanged | Resolution::KeepOurs => Verdict::Skip,
                Resolution::TakeTheirs => Verdict::Take {
                    merged: their_version.clone(),
                    quarantine: false,
                },
                Resolution::SameContent(merged) => Verdict::Keep(merged),
                Resolution::Descends(merged) => Verdict::Take {
                    merged,
                    quarantine: false,
                },
                Resolution::Conflict { winner, merged } => {
                    // A deletion that names the exact bytes it removed is
                    // decidable without trusting either history — and the
                    // histories here have already proven untrustworthy, or
                    // there would be no conflict. Without this rule a pair
                    // whose vectors diverged (interrupted sessions, wipes,
                    // re-copies) never applies another deletion: content
                    // always wins the tiebreak, so every delete loses its
                    // race and the file resurrects on the deleting side.
                    //
                    // Unless what we hold came back after a deletion here. The
                    // same bytes deleted there and deleted here, then put back
                    // here — from the trash, by a `git checkout`, by moving in
                    // a copy — is made after a deletion and concurrent with
                    // theirs, and the rule above sent it straight to the
                    // trash. The fuzzer found it twice. A revival is recorded
                    // as its own parent, which no edit ever is: an edit that
                    // leaves the bytes as they were is not recorded at all.
                    let restored_here = our_version.parent() == Some(&meta.content_hash);
                    if theirs.is_deleted()
                        && !meta.is_deleted()
                        && their_was == Some(&meta.content_hash)
                        && !restored_here
                    {
                        // They deleted exactly what we hold: not an edit race,
                        // just a deletion we should honour.
                        return Ok(Verdict::Take {
                            merged,
                            quarantine: false,
                        });
                    }
                    // The same restoration seen from the other side: they put
                    // back the bytes we deleted, after deleting them there.
                    let restored_there = theirs
                        .content()
                        .is_some_and(|h| their_version.parent() == Some(&h));
                    if meta.is_deleted()
                        && theirs.content() == Some(meta.content_hash)
                        && !restored_there
                    {
                        // They offer the very bytes we deleted. Our deletion
                        // stands; recording the merged history is what stops
                        // them offering again.
                        return Ok(Verdict::Keep(merged));
                    }
                    // A deletion racing an edit is not two people's work
                    // colliding — one side has bytes and the other has an
                    // absence, the content always wins (the tombstone hash is
                    // all zeros and loses every tiebreak), and nothing needs
                    // quarantining because the losing side holds no bytes.
                    // Counting these as conflicts turned one wipe-then-recopy
                    // into "22 560 conflicts" on a 22k-file folder — technically
                    // defensible, humanly meaningless, and it buried the number
                    // that matters: real concurrent edits.
                    let revival = ours.is_deleted() || theirs.is_deleted();
                    if !revival {
                        self.stats.conflicts += 1;
                        // Recorded here rather than where the copy is moved:
                        // this is the only place that knows *why* — which side
                        // won, and therefore whether the loser is even on this
                        // machine to point at.
                        if self.stats.conflict_paths.len() < CONFLICT_SAMPLE {
                            let we_kept = matches!(winner, Side::Ours);
                            self.stats.conflict_paths.push(ConflictNote {
                                path: path.to_string(),
                                we_kept,
                                set_aside: (!we_kept && !meta.is_deleted())
                                    .then(|| versions::quarantine_rel(path, &meta.content_hash)),
                                ours,
                                theirs,
                            });
                        }
                    }
                    // Only the losing side records anything.
                    //
                    // The winner used to record the merged history at once.
                    // But the loser's copy is set aside by the loser, when its
                    // own session reaches the file — and a session cut off in
                    // between (a stall, a restart, the Mac going to sleep) left
                    // the winner holding a history that contained the loser's
                    // edit. Next time that history read as simply *newer*, the
                    // loser took the winner's bytes as a plain update, and its
                    // own version was overwritten with no copy kept. Found by
                    // the convergence fuzzer cutting sessions short.
                    //
                    // So the winner leaves its row alone, and the conflict
                    // stays visible for as long as the loser has not acted on
                    // it. The loser adopts the winner's history rather than the
                    // merge, so both end with the same bytes *and* the same
                    // vector. Merging kept an entry the winner never learns —
                    // recon compares bytes, and the bytes now agree — and that
                    // entry made the winner's later deletion of these bytes,
                    // or its edit after one, look concurrent, so a stale copy
                    // came back or beat the newer file. Measured on the fuzzer
                    // against the alternative (the merge only when the loser
                    // was a deletion): fewer anomalies, and none of either
                    // kind loses bytes.
                    match winner {
                        // Their copy is the one that stays. Ours is set aside
                        // first — never deleted, and never inside the folder.
                        Side::Theirs => Verdict::Take {
                            merged: {
                                // Their parent, unless it is the mark of a
                                // revival — their bytes as their own parent.
                                // That records a deletion and a comeback over
                                // *there*; carried here it read as one of ours,
                                // and their next deletion of those very bytes
                                // was refused as if it raced our restoration.
                                let mut m = their_version.clone();
                                m.set_parent(
                                    their_version
                                        .parent()
                                        .copied()
                                        .filter(|p| Some(*p) != theirs.content()),
                                );
                                m
                            },
                            // A tombstone has no bytes to set aside.
                            quarantine: !meta.is_deleted(),
                        },
                        // Ours stays, untouched. **Their** losing copy is
                        // quarantined by them, on their machine — which is why
                        // nothing has to be fetched here just to be thrown
                        // away. Both sides run the same rule and pick the same
                        // winner, so both end up with the same file and each
                        // keeps its own loser.
                        Side::Ours => Verdict::Skip,
                    }
                }
            },
        )
    }

    /// Moves the local version of a path out of the folder, into the control
    /// directory.
    ///
    /// Outside the synced tree, deliberately: a conflict copy written next to
    /// the original would itself be synced, so every device would end up with
    /// one and the copies would then conflict with each other. Phase 0 named
    /// that as what makes conflict handling feel like a mess rather than a
    /// safety net.
    ///
    /// Copied a chunk at a time, so a large loser costs a chunk of memory, and
    /// durably, because the winner replaces the loser under the same name as
    /// soon as this returns. The copy used to go through the unflushed writes
    /// partial transfers use, and a power cut after the winner's rename had
    /// landed could take the only copy of the losing version with it.
    fn quarantine(&mut self, path: &str) -> Result<()> {
        let source = crate::walk::full_path(&self.root, path);
        let hash = match self
            .index
            .get(self.folder, path)?
            .filter(|m| !m.is_deleted())
        {
            Some(m) => m.content_hash,
            None => match self.hash_on_disk(&source)? {
                Some(h) => h,
                // Nothing on disk to preserve.
                None => return Ok(()),
            },
        };
        let dest = versions::quarantine_path(&self.root, path, &hash);
        // `false`: nothing on disk to preserve.
        if crate::fs::copy_durably(self.fs, &source, &dest)? {
            self.stats.quarantined += 1;
        }
        Ok(())
    }

    /// Applies deletions the peer has propagated, behind the two safety
    /// mechanisms Phase 2 built for exactly this.
    ///
    /// **The guard first.** A peer whose folder was emptied — by a bad mount, a
    /// wrong path, a mistake — propagates that as a large batch of perfectly
    /// ordinary deletions, and applying them is how one machine's accident
    /// becomes everyone's. When the guard holds, nothing is deleted and
    /// nothing is recorded, so the next session sees the same divergence and
    /// holds it again rather than forgetting.
    ///
    /// **Once, at the end, with everything.** The guard used to run per bundle
    /// on a running total, and it held the bundle that crossed the line and
    /// everything after it — having already applied everything before it. A
    /// wipe went through in slices: the first ten thousand in one sync, the
    /// next ten thousand in the sync after, held only ever at the tail.
    /// Measured live as 9 403 deletions applied and 7 000 held in one sync,
    /// then the 7 000 applied without a question in the next. Judging the
    /// divergence up front does not work either: reconciliation frames are
    /// split, and the list is still growing when fetching begins. So the
    /// deletions wait, and are judged when the last bundle has landed — the
    /// one moment the whole of what the peer wants gone is known.
    ///
    /// **The trash second.** A deleted file is recoverable for thirty days.
    ///
    /// **A person's approval is by name.** Deletions in the batch someone
    /// read and approved are not judged again; everything else is judged as
    /// though no approval existed. An approval that was a count let through
    /// whatever the peer asked for next, up to that number, and the files it
    /// named need not have been the ones on the screen.
    fn apply_deletions(&mut self, deletions: Vec<(String, VersionVector)>) -> Result<()> {
        if deletions.is_empty() {
            return Ok(());
        }
        // Decided when each deletion arrived, applied now, at the end of the
        // session — and the disk can have moved on in between. A file put at
        // the path meanwhile, a folder moved onto it, is not the file the
        // deletion was decided about, and it went to the trash in its place.
        // The fuzzer found it by moving a directory mid-session. Left for the
        // next session, which decides again with the new file in view.
        let mut current = Vec::with_capacity(deletions.len());
        for (path, version) in deletions {
            if self.still_as_decided(&path)? {
                current.push((path, version));
            }
        }
        let deletions = current;
        let (mut apply, unasked): (Vec<_>, Vec<_>) = deletions
            .into_iter()
            .partition(|(p, _)| self.approved.as_ref().is_some_and(|a| a.contains(p)));
        let approved_now = apply.len() as u64;

        // Only what would leave the disk is a deletion here. A tombstone for a
        // path this machine never held — a file the peer created and deleted
        // between two syncs, a whole `node_modules` reinstalled in the
        // meantime — removes nothing; applying it records the tombstone and
        // stops the same path being offered again. Counted by the guard, those
        // made a batch of fifteen real deletions look like eleven thousand,
        // held it on every sync for good, and showed a person a list of files
        // that were not there. Measured live: 11 132 of 11 147.
        let (real, moot): (Vec<_>, Vec<_>) = unasked
            .into_iter()
            .partition(|(p, _)| self.fs.exists(&crate::walk::full_path(&self.root, p)));
        apply.extend(moot);

        if !real.is_empty() {
            // Counted with whatever this session already removed unasked — a
            // straggler after the goodbye is judged as part of the same sync,
            // not on its own — and refused outright once anything has been
            // refused.
            let verdict = match &self.held {
                Some(reason) => GuardVerdict::Hold {
                    reason: reason.clone(),
                },
                None => {
                    // Against what the folder will hold once the approved
                    // batch is gone. Counting the approved files in the
                    // denominator would let approving one half of a folder
                    // make deleting the other half look like a small share.
                    let total = self.index.count(self.folder)?.saturating_sub(approved_now);
                    let attempted = self.unasked_removed + real.len() as u64;
                    self.guard.check(attempted, total)
                }
            };
            match verdict {
                GuardVerdict::Hold { reason } => {
                    self.stats.deletions_held += real.len() as u64;
                    self.held_paths.extend(real.into_iter().map(|(p, _)| p));
                    self.held = Some(reason);
                }
                GuardVerdict::Proceed => apply.extend(real),
            }
        }
        if apply.is_empty() {
            return Ok(());
        }

        // Declared before anything leaves the disk, and in its own commit —
        // redb takes one writer, so this cannot share the batch below. A
        // deletion interrupted between the removal and its tombstone is
        // otherwise indistinguishable, on the next scan, from someone here
        // deleting the file by hand.
        //
        // After the guard, not before: writing intents for deletions the guard
        // then refuses would leave rows for files that are still there.
        let now = crate::index::now_ns();
        let intents: Vec<(&str, Intent)> = apply
            .iter()
            .filter(|(p, _)| !self.ignored(p))
            .map(|(p, v)| {
                (
                    p.as_str(),
                    Intent {
                        claim: Claim::Deleted,
                        version: v.clone(),
                        at_ns: now,
                    },
                )
            })
            .collect();
        self.declare_intents(&intents)?;
        drop(intents);

        let trash = Trash::new(&self.root);
        let mut ing = self.index.ingest()?;
        let generation = self.index.current_generation(self.folder)?;

        for (path, version) in &apply {
            // A peer that tombstoned an ignored path — an older build, or one
            // scanned before the rule landed — must not reach into ours: the
            // whole point of ignoring `.git/` is that no machine edits it on
            // another's say-so.
            if self.ignored(path) {
                continue;
            }
            // Remembered before it goes: a tombstone that knows the bytes it
            // removed can defend the deletion against a divergent history.
            let full = crate::walk::full_path(&self.root, path);
            let was = match ing.get(self.folder, path)?.filter(|m| !m.is_deleted()) {
                Some(m) => m.content_hash,
                None => self
                    .hash_on_disk(&full)?
                    // Not known, and the tombstone says so: all zeros match
                    // no bytes, and nothing reads them as content.
                    .unwrap_or(ContentHash::from_stored([0u8; 32])),
            };
            let removed = trash.put(self.fs, &self.root, path)?;
            let applier = Applier::flat(self.fs, self.root.clone(), 1);
            applier.delete_batch(std::slice::from_ref(path))?;
            // Durable removal first, tombstone second — the same ordering as
            // every other write here, and for the same reason.
            ing.tombstone(self.folder, path, now, generation, was, version)?;
            ing.clear_intents_many(self.folder, &[path.as_str()])?;
            let approved = self.approved.as_ref().is_some_and(|a| a.contains(path));
            if approved {
                self.approved_applied += 1;
            }
            // Counted as a deletion only when a file actually went to the
            // trash; recording a tombstone for nothing is not one.
            if removed {
                self.stats.deletions_applied += 1;
                if !approved {
                    self.unasked_removed += 1;
                }
            }
        }
        ing.commit()?;
        Ok(())
    }

    /// Tells the peer its deletions were refused here, once per increase of
    /// the held count and with the running total.
    ///
    /// The hold happens on the machine whose files would go; the person who
    /// pressed the button is at the other one, and until this crossed the wire
    /// their panel could only say the folders still differed. Now it can say
    /// which files, too — the ones that person deleted and will recognise.
    fn announce_hold(&mut self) -> Vec<Frame> {
        if self.stats.deletions_held <= self.announced_held {
            return Vec::new();
        }
        self.announced_held = self.stats.deletions_held;
        let mut paths = self.held_paths.clone();
        paths.sort_unstable();
        if paths.len() > HELD_PATHS_SENT {
            let n = paths.len();
            paths = (0..HELD_PATHS_SENT)
                .map(|i| std::mem::take(&mut paths[i * n / HELD_PATHS_SENT]))
                .collect();
        }
        vec![Frame::Held {
            deletions: self.stats.deletions_held,
            reason: self.held.clone().unwrap_or_default(),
            paths,
        }]
    }

    /// Makes the index tell the truth about one path before anything is
    /// decided about it.
    ///
    /// Every decision weighs the peer's version against what the index says
    /// this side holds, and the index is only as fresh as the last time the
    /// change feed was read — up to a minute on a busy Mac. A file edited in
    /// that gap still looked like the old version, the peer's newer copy
    /// "won" by history, and the edit was overwritten with no conflict copy:
    /// the one loss this engine exists to prevent, found by the convergence
    /// fuzzer the day it was written. So the disk is asked first: a stat, and
    /// a hash only when the stat has moved. An edit, deletion or creation the
    /// index has not seen is recorded exactly as the change feed would record
    /// it — same scanner, same rules for receives and first sightings — and
    /// the decision is then a real one, conflict and quarantine included.
    fn freshen(&self, path: &str) -> Result<()> {
        let Some(device) = self.device else {
            return Ok(());
        };
        let full = crate::walk::full_path(&self.root, path);
        let row = self
            .index
            .get(self.folder, path)?
            .filter(|m| !m.is_deleted());
        let stat = match self.fs.metadata(&full) {
            Ok(m) if !m.is_dir => Some(m),
            Ok(_) => return Ok(()),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(e.into()),
        };
        let scanner = crate::scanner::Scanner::new(self.index, self.folder).device(device);
        match (row, stat) {
            (None, None) => Ok(()),
            (Some(_), None) => {
                scanner.apply_changes(std::iter::empty(), &[path.to_string()], |_| {
                    Err(std::io::ErrorKind::NotFound.into())
                })?;
                Ok(())
            }
            (row, Some(st)) => {
                if row.is_some_and(|m| m.looks_unchanged(st.len, st.mtime_ns, st.file_id)) {
                    return Ok(());
                }
                let Some(hash) = self.hash_on_disk(&full)? else {
                    return Ok(());
                };
                if row.is_some_and(|m| m.content_hash == hash) {
                    return Ok(());
                }
                let entry = crate::scanner::ScanEntry {
                    path: path.to_string(),
                    size: st.len,
                    mtime_ns: st.mtime_ns,
                    file_id: st.file_id,
                };
                scanner.apply_changes(std::iter::once(entry), &[], |_| Ok(hash))?;
                Ok(())
            }
        }
    }

    /// Whether the disk still holds what the index says, for a path about to
    /// be overwritten. [`Session::freshen`] made them agree when the decision
    /// was taken; a large file can take minutes to arrive, and an edit made in
    /// the meantime is not something the decision knew about.
    fn still_as_decided(&self, path: &str) -> Result<bool> {
        if self.device.is_none() {
            return Ok(true);
        }
        let full = crate::walk::full_path(&self.root, path);
        let row = self
            .index
            .get(self.folder, path)?
            .filter(|m| !m.is_deleted());
        let stat = match self.fs.metadata(&full) {
            Ok(m) if !m.is_dir => Some(m),
            Ok(_) => return Ok(false),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(e.into()),
        };
        Ok(match (row, stat) {
            (None, None) => true,
            (Some(m), Some(st)) => {
                m.looks_unchanged(st.len, st.mtime_ns, st.file_id)
                    || self.hash_on_disk(&full)? == Some(m.content_hash)
            }
            _ => false,
        })
    }

    /// The content hash of a file, read a block at a time through the
    /// session's filesystem. `None` when it has gone.
    fn hash_on_disk(&self, full: &std::path::Path) -> Result<Option<ContentHash>> {
        let mut hasher = blake3::Hasher::new();
        let mut offset = 0u64;
        loop {
            let buf = match self.fs.read_at(full, offset, transfer::BLOCK) {
                Ok(b) => b,
                Err(e) if e.is_not_found() => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            if buf.is_empty() {
                break;
            }
            offset += buf.len() as u64;
            hasher.update(&buf);
        }
        Ok(Some(ContentHash::finish(&hasher)))
    }

    fn index_version(&self, path: &str, vv: &VersionVector) -> Result<()> {
        self.record_versions(std::slice::from_ref(&(path.to_string(), vv.clone())))
    }

    fn record_versions(&self, items: &[(String, VersionVector)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut ing = self.index.ingest()?;
        let pairs: Vec<(&str, VersionVector)> =
            items.iter().map(|(p, v)| (p.as_str(), v.clone())).collect();
        ing.put_versions_many(self.folder, &pairs)?;
        // The receive is complete the moment its history is recorded, so the
        // intent has nothing left to protect. Cleared in the same transaction
        // that completes it.
        let paths: Vec<&str> = items.iter().map(|(p, _)| p.as_str()).collect();
        ing.clear_intents_many(self.folder, &paths)?;
        ing.commit()?;
        Ok(())
    }

    /// Writes down what is about to be applied, before applying it.
    ///
    /// Its own commit, deliberately: an intent that is not durable before the
    /// bytes are is an intent the recovery will not find. See
    /// [`crate::index::Intent`] for what it is protecting against.
    fn declare_intents(&self, items: &[(&str, Intent)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let mut ing = self.index.ingest()?;
        ing.put_intents_many(self.folder, items)?;
        ing.commit()?;
        Ok(())
    }

    /// Durable first, recorded second — the ordering Phase 0 cut the power to
    /// check and the applier exists to enforce.
    fn write_durably(&self, specs: &[FileSpec]) -> Result<()> {
        if specs.is_empty() {
            return Ok(());
        }
        let applier = Applier::flat(self.fs, self.root.clone(), specs.len().max(1));
        applier.write_batch(specs)?;

        let entries: Vec<(String, ContentHash)> = specs
            .iter()
            .map(|s| (s.name.clone(), ContentHash::of(&s.content)))
            .collect();
        self.record(&entries)
    }

    /// Records what landed, stat-ed from the file that was actually written.
    ///
    /// **Not zeros.** An earlier version recorded `mtime_ns: 0, file_id: 0`,
    /// which makes the next scan see a moved stat tuple and rehash every file
    /// the session received — the exact rescan the scanner's whole design exists
    /// to avoid.
    fn record(&self, entries: &[(String, ContentHash)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut ing = self.index.ingest()?;
        let generation = self.index.current_generation(self.folder)?;
        for (name, hash) in entries {
            let stat = self
                .fs
                .metadata(&crate::walk::full_path(&self.root, name))
                .unwrap_or_default();
            let meta = FileMeta {
                size: stat.len,
                mtime_ns: stat.mtime_ns,
                file_id: stat.file_id,
                content_hash: *hash,
                version: 1,
                generation,
                // A file that just arrived is present, whatever a tombstone here
                // used to say. This is what un-deletes a path a peer re-created.
                flags: 0,
            };
            ing.put(self.folder, name, &meta)?;
        }
        ing.commit()?;
        Ok(())
    }

    fn size_on_disk(&self, path: &str) -> u64 {
        self.fs
            .metadata(&crate::walk::full_path(&self.root, path))
            .map(|m| m.len)
            .unwrap_or(0)
    }

    fn finish_if_idle(&mut self) -> Result<Vec<Frame>> {
        if self.need.is_empty() && self.pending_blocks.is_empty() {
            // The wave is complete; ask for the next one. `next_wave` says Done
            // when there is nothing left to ask for.
            self.next_wave()
        } else {
            Ok(Vec::new())
        }
    }

    /// Announces "nothing more from me", at most once. Saying it twice would
    /// have the peer answer a frame it already answered.
    fn say_done(&mut self) -> Vec<Frame> {
        if self.local_done {
            return Vec::new();
        }
        self.local_done = true;

        // Fresh totals with the goodbye. The peer's picture of this folder is
        // the greeting it received before any of this session's work landed, so
        // the side that *served* finishes a successful sync still believing the
        // other is behind — by exactly what it just sent it. On the live pair
        // that read "папки разошлись" on one machine and "синхронизирован" on
        // the other, about the same two folders, at the same instant.
        //
        // Only when something actually landed here. On the serving side nothing
        // moved, and the counts behind this are full passes over the index —
        // four seconds each at two million files, which is not a price to pay
        // for repeating a number the peer already has.
        let mut out = Vec::new();
        if self.stats.files_received > 0 || self.stats.deletions_applied > 0 {
            out.push(self.folder_frame());
        }
        out.push(Frame::Done);
        out
    }

    /// Queues a reconciliation answer and returns only what the window allows.
    ///
    /// The rest waits in `backlog` and leaves as the peer answers. Nothing is
    /// dropped and nothing is reordered — the pieces are independent, so a
    /// later one says exactly what it would have said had it gone first.
    /// One in, one out. The window is opened once by `start`; after that every
    /// frame from the peer buys exactly one of ours, so the number in flight
    /// never grows past it however much reconciliation still has to say.
    fn queue_recon(&mut self, frames: Vec<Frame>) -> Vec<Frame> {
        self.backlog.extend(frames);
        self.release(1)
    }

    /// Takes up to `n` frames off the backlog.
    fn release(&mut self, n: usize) -> Vec<Frame> {
        let take = n.min(self.backlog.len());
        self.backlog.drain(..take).collect()
    }

    /// Reconciliation frames still waiting to be sent.
    pub fn backlog_len(&self) -> usize {
        self.backlog.len()
    }

    /// Lets one held frame out when nothing arrived to release it.
    ///
    /// The window refills on the peer's frames, and a peer that answers eight
    /// with one would otherwise shrink it to nothing and leave both sides
    /// waiting — us on a reply, them on the rest of a reconciliation still
    /// sitting in this queue. Called by the drivers when a turn passed with no
    /// traffic, so the window narrows under load but never closes.
    pub fn nudge(&mut self) -> Vec<Frame> {
        let out = self.release(1);
        self.stats.frames_out += out.len() as u64;
        out
    }

    fn out(&mut self, frames: Vec<Frame>) -> Vec<Frame> {
        self.stats.frames_out += frames.len() as u64;
        frames
    }
}

/// Runs both sides to completion over a pair of in-memory queues.
///
/// The shape a transport-driven driver takes, and what the tests use: hand each
/// frame to the other side until both stop talking. Bounded, because a protocol
/// that answers every frame with another would otherwise hang here, and a hang
/// is a far worse test failure than an assertion.
pub fn run_to_completion<F: FileSystem>(
    a: &mut Session<'_, F>,
    b: &mut Session<'_, F>,
    max_frames: usize,
) -> Result<usize> {
    let mut to_b = a.start()?;
    let mut to_a: Vec<Frame> = Vec::new();
    let mut moved = 0usize;

    while moved < max_frames {
        let mut next_a: Vec<Frame> = Vec::new();
        let mut next_b: Vec<Frame> = Vec::new();

        for frame in to_b.drain(..) {
            moved += 1;
            next_a.extend(b.handle(frame)?);
        }
        for frame in to_a.drain(..) {
            moved += 1;
            next_b.extend(a.handle(frame)?);
        }

        // A turn that moved nothing but still has reconciliation queued is the
        // window having closed; open it by one rather than calling it a day.
        if next_a.is_empty() && next_b.is_empty() {
            next_b.extend(a.nudge());
            next_a.extend(b.nudge());
            if next_a.is_empty() && next_b.is_empty() {
                break;
            }
        }
        to_a = next_a;
        to_b = next_b;
    }
    Ok(moved)
}

/// Turns one reconciliation message into however many frames it safely fits.
///
/// A batch is a bag of independent claims, listings and wants — each one is
/// self-contained, so distributing them across several `Exchange` messages
/// changes nothing about what either side concludes. A single listing larger
/// than the budget is split by range: each piece covers its own slice of the
/// key space, and both sides compare per range.
fn recon_frames(msg: recon::Msg) -> Vec<Frame> {
    let batch = match msg {
        recon::Msg::Done => return vec![Frame::Recon(recon::Msg::Done)],
        recon::Msg::Exchange(b) => b,
    };

    let total: usize = batch.listings.iter().map(|l| l.items.len()).sum::<usize>()
        + batch.claims.len()
        + batch.wants.len();
    if total <= RECON_MAX_ITEMS {
        return vec![Frame::Recon(recon::Msg::Exchange(batch))];
    }

    let mut out: Vec<recon::Batch> = Vec::new();
    let mut cur = recon::Batch::default();
    let mut used = 0usize;
    let push = |cur: &mut recon::Batch, used: &mut usize, out: &mut Vec<recon::Batch>| {
        if !cur.is_empty() {
            out.push(std::mem::take(cur));
            *used = 0;
        }
    };

    for claim in batch.claims {
        if used + 1 > RECON_MAX_ITEMS {
            push(&mut cur, &mut used, &mut out);
        }
        cur.claims.push(claim);
        used += 1;
    }
    for want in batch.wants {
        if used + 1 > RECON_MAX_ITEMS {
            push(&mut cur, &mut used, &mut out);
        }
        cur.wants.push(want);
        used += 1;
    }
    for listing in batch.listings {
        for piece in split_listing(listing, RECON_MAX_ITEMS) {
            if used + piece.items.len().max(1) > RECON_MAX_ITEMS {
                push(&mut cur, &mut used, &mut out);
            }
            used += piece.items.len().max(1);
            cur.listings.push(piece);
        }
    }
    push(&mut cur, &mut used, &mut out);

    out.into_iter()
        .map(|b| Frame::Recon(recon::Msg::Exchange(b)))
        .collect()
}

/// Splits one listing into pieces whose ranges partition the original.
///
/// The boundaries matter more than the sizes: `absorb_items` compares both
/// directions *within the stated range*, so every byte of the original range
/// must be covered by exactly one piece or files sitting between two pieces
/// would silently belong to neither.
fn split_listing(l: recon::Listing, max: usize) -> Vec<recon::Listing> {
    if l.items.len() <= max {
        return vec![l];
    }
    let mut out = Vec::new();
    let mut lo = l.range.lo.clone();
    let chunks: Vec<&[recon::ItemRef]> = l.items.chunks(max).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let hi = match chunks.get(i + 1).and_then(|next| next.first()) {
            Some(first) => Some(first.path.clone()),
            None => l.range.hi.clone(),
        };
        out.push(recon::Listing {
            range: recon::Range {
                lo: std::mem::take(&mut lo),
                hi: hi.clone(),
            },
            items: chunk.to_vec(),
        });
        if let Some(h) = hi {
            lo = h;
        }
    }
    out
}

/// Convenience for a session's view of what still differs.
pub fn outstanding<F: FileSystem>(s: &Session<'_, F>) -> usize {
    s.need.len()
}

// ---------------------------------------------------------------------------
// Over a transport
// ---------------------------------------------------------------------------
//
// The two functions below are all that stands between the state machine and a
// real network. They exist so the session runs on `SimNet` — with drops,
// duplicates, reordering and partitions — before it ever runs on QUIC, which is
// the order this has to happen in, and it is not negotiable.
//
// Neither retries anything. Under loss a session simply stops making progress
// and ends unconverged; the next one, deriving everything afresh from the two
// indexes, finishes the job. That is the whole design, and the lossy tests are
// what hold it to it.

/// Opens a session to `peer`: the greeting and the opening claim.
pub fn open<F: FileSystem, T: Transport>(
    s: &mut Session<'_, F>,
    net: &T,
    peer: &PeerId,
) -> Result<()> {
    let frames = s.start()?;
    send_all(net, peer, frames)
}

/// One turn: everything already waiting for this node goes into the session,
/// and whatever it produces goes back.
///
/// Non-blocking, and it never advances a simulated clock — the caller decides
/// when time passes, which is what keeps a simulated run reproducible.
pub fn poll<F: FileSystem, T: Transport>(
    s: &mut Session<'_, F>,
    net: &T,
    peer: &PeerId,
) -> Result<usize> {
    let mut handled = 0usize;
    while let Some((from, msg)) = net.try_recv()? {
        // One session, one peer. Another peer's traffic is not this session's
        // business, and feeding it in would mix two folders' reconciliations.
        if &from != peer {
            continue;
        }
        let frame = match Frame::try_from(&msg) {
            Ok(f) => f,
            Err(e) => {
                // Unreadable, so not worth retrying — but the peer should hear
                // why rather than wait for a timeout and guess.
                let _ = net.send(peer, Frame::Error(e.to_string()).into());
                return Err(Error::Wire(e));
            }
        };
        handled += 1;

        let was_error = matches!(frame, Frame::Error(_));
        match s.handle(frame) {
            Ok(out) => send_all(net, peer, out)?,
            Err(e) => {
                // Answering an error frame with an error frame is just noise.
                if !was_error {
                    let _ = net.send(peer, Frame::Error(e.to_string()).into());
                }
                return Err(e);
            }
        }
    }
    // Nothing arrived this turn. If reconciliation is still queued behind a
    // closed window, let one out — otherwise both sides wait on each other.
    if handled == 0 {
        send_all(net, peer, s.nudge())?;
    }
    Ok(handled)
}

fn send_all<T: Transport>(net: &T, peer: &PeerId, frames: Vec<Frame>) -> Result<()> {
    for frame in frames {
        net.send(peer, frame.into())?;
    }
    Ok(())
}
