//! Many peers, one transport, one folder.
//!
//! A [`Session`] speaks to exactly one peer. A daemon speaks to a mesh, over a
//! single [`Transport`] whose inbox interleaves everyone's frames. This is the
//! layer between: it routes each incoming frame to the session for its sender,
//! creates responder sessions for peers that dial in, and replaces spent
//! sessions when there is new work.
//!
//! It exists because the alternative loses data quietly. Driving
//! [`crate::session::poll`] once per peer over a shared transport means each
//! call drains the common inbox and discards every frame addressed to a
//! different session — fine with one peer, and a hole with two. The hub reads
//! the inbox once and routes, so nothing is dropped.
//!
//! # Sessions are replaced, not repaired
//!
//! The session's own design rule does the heavy lifting here. When a local
//! change lands mid-session, or a peer reconnects, [`Hub::sync_with`] simply
//! starts a fresh session in place of the old one: everything a session knows
//! is derived from the two indexes, so the new one re-derives what still
//! matters and whatever the old one completed is already durable. Stray frames
//! from the replaced conversation arrive as duplicates, which the protocol
//! already survives.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::fs::FileSystem;
use crate::index::{FolderId, Index};
use crate::net::{PeerId, Transport};
use crate::safety::DeletionGuard;
use crate::session::{CONFLICT_SAMPLE, Error, Result, Session, SessionStats};
use crate::wire::Frame;

/// What the hub has seen across every session it has run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HubStats {
    pub sessions_started: u64,
    pub sessions_finished: u64,
    /// Sessions that ended in an error — a peer speaking the wrong folder, a
    /// frame that would not decode, a reported failure. The mesh outlives all
    /// of these; the count is here so they are visible rather than absorbed.
    pub sessions_failed: u64,
    pub frames_routed: u64,
    /// Aggregated from every finished or replaced session.
    pub totals: SessionStats,
}

/// Folds one session's counters into a running total.
pub fn accumulate(into: &mut SessionStats, s: &SessionStats) {
    into.frames_in += s.frames_in;
    into.frames_out += s.frames_out;
    into.wanted += s.wanted;
    into.files_received += s.files_received;
    into.bytes_received += s.bytes_received;
    into.files_sent += s.files_sent;
    into.blocks_skipped += s.blocks_skipped;
    into.deletions_sent += s.deletions_sent;
    into.deletions_applied += s.deletions_applied;
    into.deletions_held += s.deletions_held;
    into.conflicts += s.conflicts;
    // Sampled and deduplicated, not summed: the count above is the number, and
    // a path that conflicts again across sessions is one thing to look at, not
    // two. The newer verdict replaces the older — it is the one that describes
    // what is on disk now.
    for note in &s.conflict_paths {
        let room = into.conflict_paths.len() < CONFLICT_SAMPLE;
        match into.conflict_paths.iter_mut().find(|n| n.path == note.path) {
            Some(seen) => *seen = note.clone(),
            None if room => into.conflict_paths.push(note.clone()),
            None => {}
        }
    }
    // Carried, not merged: an audit is the verdict of one exchange, and the
    // newest one is the only one still true.
    if s.audit.is_some() {
        into.audit = s.audit.clone();
    }
    // Carried like the audit: one level of one exchange, the newest one true.
    if s.locate.is_some() {
        into.locate = s.locate.clone();
    }
    // Carried too, and withdrawn by the next session that announced deletions
    // to the peer: a hold describes what the peer did with *that* batch, and a
    // later batch it took without holding says the note is stale. A session
    // that sent no deletions says nothing either way and leaves it alone.
    if s.peer_held.is_some() || s.deletions_sent > 0 {
        into.peer_held = s.peer_held.clone();
    }
    into.recon_done = s.recon_done;
    into.quarantined += s.quarantined;
    into.refused_incoming += s.refused_incoming;
    // Not summed but carried: it is the peer's folder size, the same answer
    // every session gets, so adding them would multiply it by the session count.
    if s.peer_files > 0 {
        into.peer_files = s.peer_files;
        into.peer_bytes = s.peer_bytes;
    }
    // `remaining` is deliberately not summed: it is a snapshot of the live
    // session, and adding retired sessions' final values (usually 0, sometimes
    // a stale count from an interrupted one) would say something false.
}

/// A batch of deletions a session refused, kept for the human it was refused
/// on behalf of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBatch {
    pub peer: PeerId,
    /// The guard's own words.
    pub reason: String,
    /// How many deletions were refused — the number an approval is of.
    pub deletions: u64,
}

/// One folder's sessions across a mesh.
pub struct Hub<'a, F: FileSystem> {
    fs: &'a F,
    index: &'a Index,
    folder: FolderId,
    root: PathBuf,
    guard: DeletionGuard,
    /// A looser guard for one peer, given by a human who looked at a held
    /// batch and said it is meant. See [`Hub::allow_deletions`].
    approved: HashMap<PeerId, DeletionGuard>,
    /// Every session this hub opens serves without receiving. See
    /// [`Session::send_only`].
    send_only: bool,
    sessions: HashMap<PeerId, Session<'a, F>>,
    /// Everything retired sessions with each peer added up to. What a panel
    /// shows, because the *current* session with a converged peer is a fresh
    /// no-op whose counters are all zero.
    per_peer: HashMap<PeerId, SessionStats>,
    /// Batches sessions held, kept after the session is gone so a human can be
    /// told — and asked.
    held: Vec<HeldBatch>,
    /// The hold each peer's live session has already been reported with, so
    /// retiring that session does not report it again. A person who approved
    /// a batch and then saw the same banner return — raised by the retirement
    /// of the very session they approved past — would reasonably conclude
    /// the button had not worked.
    reported: HashMap<PeerId, String>,
    stats: HubStats,
}

impl<'a, F: FileSystem> Hub<'a, F> {
    pub fn new(fs: &'a F, index: &'a Index, folder: FolderId, root: impl Into<PathBuf>) -> Self {
        Self {
            fs,
            index,
            folder,
            root: root.into(),
            guard: DeletionGuard::default(),
            approved: HashMap::new(),
            send_only: false,
            sessions: HashMap::new(),
            per_peer: HashMap::new(),
            held: Vec::new(),
            reported: HashMap::new(),
            stats: HubStats::default(),
        }
    }

    pub fn deletion_guard(mut self, guard: DeletionGuard) -> Self {
        self.guard = guard;
        self
    }

    /// Serve this folder to every peer and never write to it.
    pub fn send_only(mut self) -> Self {
        self.send_only = true;
        self
    }

    fn fresh_session_for(&self, peer: &PeerId) -> Session<'a, F> {
        let guard = self.approved.get(peer).copied().unwrap_or(self.guard);
        let s =
            Session::new(self.fs, self.index, self.folder, self.root.clone()).deletion_guard(guard);
        if self.send_only { s.send_only() } else { s }
    }

    /// Lets the next session with `peer` apply up to `deletions` of its
    /// deletions without the guard holding them: a human has looked at the
    /// batch it refused and said this one is meant.
    ///
    /// Bounded by that number rather than switched off, because the approval
    /// is of *this* deletion and not of whatever the peer asks for next — the
    /// brake it lifts is the one against a folder being emptied by accident,
    /// and "I meant to delete these ten thousand" says nothing about the next
    /// hundred thousand. Spent by the session that deletes under it; a batch
    /// that has grown since is held again, with the new figure, for the same
    /// answer. The last approval given is the one that counts.
    pub fn allow_deletions(&mut self, peer: PeerId, deletions: u64) {
        self.approved
            .insert(peer, DeletionGuard::new(deletions.saturating_add(1), 1.1));
    }

    /// How many deletions the next session with `peer` may apply unasked,
    /// when a held batch has been approved and no session has spent it yet.
    pub fn allowed_deletions(&self, peer: &PeerId) -> Option<u64> {
        self.approved.get(peer).map(|g| g.max_files - 1)
    }

    /// Spends the approval the session with `peer` ran under, once that
    /// session has deleted something with it.
    ///
    /// Only that session, and only if it deleted: the session that *held* a
    /// batch also applied every batch before the one it refused, and spending
    /// the approval on it — at the moment the approved session replaces it —
    /// would leave nothing for the session the approval was given to.
    fn spend_approval(&mut self, peer: &PeerId) {
        let Some(given) = self.approved.get(peer) else {
            return;
        };
        let used_it = self
            .sessions
            .get(peer)
            .is_some_and(|s| s.guard() == *given && s.stats().deletions_applied > 0);
        if used_it {
            self.approved.remove(peer);
        }
    }

    /// Starts a session with a peer, replacing whatever session existed.
    ///
    /// Replacement is the point, not a shortcut: an in-flight session
    /// reconciled against an index that has since changed, and patching its
    /// view would mean trusting state the next reconciliation re-derives for
    /// free. See the module docs.
    pub fn sync_with<T: Transport>(&mut self, net: &T, peer: PeerId) -> Result<()> {
        self.sync_with_in(net, peer, "")
    }

    /// The same, over one subfolder.
    ///
    /// For when the whole-folder answer is not the question: a folder something
    /// writes to constantly never reports agreement, and what a person wants
    /// settled is the part they were working in.
    pub fn sync_with_in<T: Transport>(
        &mut self,
        net: &T,
        peer: PeerId,
        prefix: &str,
    ) -> Result<()> {
        self.retire(&peer);
        let mut session = self.fresh_session_for(&peer);
        let frames = session.start_in(prefix)?;
        self.sessions.insert(peer, session);
        self.stats.sessions_started += 1;
        send_all(net, &peer, frames)
    }

    /// Asks a peer whether the two folders actually hold the same files.
    ///
    /// Same shape as [`Hub::sync_with`] — a fresh session replacing whatever was
    /// there — because an audit *is* a conversation, just a short one: one
    /// summary each way and done. Sharing the session machinery means it dials,
    /// retires and reports through the same paths that are already tested.
    pub fn audit_with<T: Transport>(&mut self, net: &T, peer: PeerId) -> Result<()> {
        self.audit_with_in(net, peer, "")
    }

    /// The same check, aimed at one subfolder.
    pub fn audit_with_in<T: Transport>(
        &mut self,
        net: &T,
        peer: PeerId,
        prefix: &str,
    ) -> Result<()> {
        self.retire(&peer);
        let mut session = self.fresh_session_for(&peer);
        let frames = session.start_audit_in(prefix)?;
        self.sessions.insert(peer, session);
        self.stats.sessions_started += 1;
        send_all(net, &peer, frames)
    }

    /// Asks a peer where the two folders differ, one level under `prefix`.
    /// Same shape as a check, and for the same reasons.
    pub fn locate_with_in<T: Transport>(
        &mut self,
        net: &T,
        peer: PeerId,
        prefix: &str,
    ) -> Result<()> {
        self.retire(&peer);
        let mut session = self.fresh_session_for(&peer);
        let frames = session.start_locate_in(prefix)?;
        self.sessions.insert(peer, session);
        self.stats.sessions_started += 1;
        send_all(net, &peer, frames)
    }

    /// Routes everything waiting on the transport and answers it. Returns how
    /// many frames were handled.
    ///
    /// Non-blocking, and it never advances a simulated clock, for the same
    /// reason `session::poll` does not: the caller decides when time passes.
    pub fn pump<T: Transport>(&mut self, net: &T) -> Result<usize> {
        let mut handled = 0usize;
        while let Some((from, msg)) = net.try_recv()? {
            handled += 1;
            self.stats.frames_routed += 1;

            let frame = match Frame::try_from(&msg) {
                Ok(f) => {
                    trace(&from, "<-", f.kind());
                    f
                }
                Err(e) => {
                    // Unreadable. Tell the sender why rather than leaving it to
                    // time out, and drop whatever conversation this was.
                    let _ = net.send(&from, Frame::Error(e.to_string()).into());
                    self.fail(&from);
                    continue;
                }
            };

            // Retired only when the session it lands on has *finished*, and on
            // either frame that can open a conversation — not on the Hello
            // alone.
            //
            // QUIC delivers each message on its own unidirectional stream, so
            // the Hello and the opening Recon that `start` sends together
            // arrive in either order, and the peer has no say in which. Only
            // retiring on the Hello handled one of those orders. In the other,
            // the opening Recon landed on the finished session first — which
            // answered it out of a reconciler that had nothing left to say —
            // and the Hello behind it then retired that session, so the fresh
            // one replacing it had already missed the only Recon it was going
            // to get. It sat waiting to reconcile, never fetched, never said
            // Done. Measured live on a Windows/macOS pair as a stall every 120
            // seconds with the two folders already in agreement.
            //
            // A Recon reaching a *finished* session can only be opening a new
            // conversation: that session has both said and heard "nothing
            // more", so its reconciler is settled and there is nothing a Recon
            // could add to it. Should a stale one arrive reordered behind the
            // Done, the cost is one redundant reconciliation between two
            // agreeing folders — a round trip, not a deadlock.
            //
            // Two conversations at once are still prevented where they start,
            // by the daemon's dialer election, rather than patched here.
            //
            // A check that is *asked* opens a conversation too — a short one,
            // but with the same goodbye at the end. Left off this list, it
            // landed on the finished session of the sync it was following,
            // which had already said Done and would not say it twice: the
            // answer went back without a goodbye and the asking side waited
            // for one. Measured live as every button press ending in "сессия
            // зависла" two minutes later, folders in agreement throughout.
            // The *answer* is not on the list: it belongs to the conversation
            // that asked.
            let opens_conversation = matches!(
                frame,
                Frame::Hello { .. }
                    | Frame::Recon(_)
                    | Frame::Audit { answer: false, .. }
                    | Frame::Locate { answer: false, .. }
            );
            if opens_conversation && self.sessions.get(&from).is_some_and(|s| s.is_done()) {
                self.retire(&from);
            }

            // A frame from a peer with no session is a peer dialling in.
            if !self.sessions.contains_key(&from) {
                let session = self.fresh_session_for(&from);
                self.sessions.insert(from, session);
                self.stats.sessions_started += 1;
            }
            let session = self.sessions.get_mut(&from).expect("just inserted");

            let was_error = matches!(frame, Frame::Error(_));
            match session.handle(frame) {
                Ok(out) => {
                    send_all(net, &from, out)?;
                    if session.is_done() {
                        // Finished, and *kept*: a done session still serves a
                        // peer that finishes later, and its stats are read
                        // until something replaces it.
                        self.stats.sessions_finished += 1;
                        self.spend_approval(&from);
                    }
                }
                Err(e) => {
                    // One peer's bad conversation must not take the mesh down.
                    // Answering an error frame with an error frame is noise.
                    if !was_error {
                        let _ = net.send(&from, Frame::Error(e.to_string()).into());
                    }
                    self.fail(&from);
                }
            }
        }
        Ok(handled)
    }

    /// True when no session has anything outstanding.
    pub fn idle(&self) -> bool {
        self.sessions.values().all(|s| s.is_done())
    }

    /// Peers with a session that has run out of things to do.
    pub fn finished_peers(&self) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_done())
            .map(|(p, _)| *p)
            .collect();
        v.sort();
        v
    }

    pub fn session_stats(&self, peer: &PeerId) -> Option<SessionStats> {
        self.sessions.get(peer).map(|s| s.stats())
    }

    /// Everything ever moved with one peer: retired sessions plus the live one.
    pub fn peer_totals(&self, peer: &PeerId) -> SessionStats {
        let mut out = self.per_peer.get(peer).cloned().unwrap_or_default();
        if let Some(s) = self.sessions.get(peer) {
            let live = s.stats();
            accumulate(&mut out, &live);
            out.remaining = live.remaining;
        }
        out
    }

    /// Gives up on a peer's session, folding its stats into the totals.
    ///
    /// For the caller's stall detector. "Leave an active session to finish"
    /// (see [`Hub::is_active`]) assumes it *can* finish — but a peer that
    /// restarted mid-conversation leaves this side waiting on frames that will
    /// never come, and without this the wait is forever. Whatever the dead
    /// session completed is already durable; the replacement re-derives the
    /// rest.
    pub fn abandon(&mut self, peer: &PeerId) {
        self.retire(peer);
    }

    /// A session with this peer is open and still has work in flight.
    ///
    /// The daemon asks before starting a new one: replacing an active session
    /// restarts its reconciliation, and a receiver whose own watcher fires on
    /// every arriving batch would otherwise replace the very session that is
    /// downloading, every poll, forever. That was measured on a live pair as
    /// a sync crawling at ~10 files a second while both ends re-reconciled.
    pub fn is_active(&self, peer: &PeerId) -> bool {
        self.sessions.get(peer).is_some_and(|s| !s.is_done())
    }

    /// Everything, sessions in flight included.
    pub fn stats(&self) -> HubStats {
        let mut out = self.stats.clone();
        for s in self.sessions.values() {
            accumulate(&mut out.totals, &s.stats());
        }
        out
    }

    /// Deletion batches refused by the guard, with the reasons. Draining is
    /// deliberate: the daemon reports each hold once, loudly, rather than
    /// re-reporting forever.
    pub fn drain_held(&mut self) -> Vec<HeldBatch> {
        let live: Vec<HeldBatch> = self
            .sessions
            .iter()
            .filter_map(|(peer, s)| {
                s.held_reason().map(|reason| HeldBatch {
                    peer: *peer,
                    reason: reason.to_string(),
                    deletions: s.stats().deletions_held,
                })
            })
            // Reported once per state of the hold: again if the count has
            // grown since — the reason names the count — and not otherwise.
            .filter(|b| self.reported.get(&b.peer) != Some(&b.reason))
            .collect();
        for batch in live {
            self.reported.insert(batch.peer, batch.reason.clone());
            self.note_hold(batch);
        }
        std::mem::take(&mut self.held)
    }

    /// One entry per situation, not per session that ran into it.
    fn note_hold(&mut self, batch: HeldBatch) {
        if !self
            .held
            .iter()
            .any(|h| h.peer == batch.peer && h.reason == batch.reason)
        {
            self.held.push(batch);
        }
    }

    /// Folds a session's stats into the totals and forgets it.
    fn retire(&mut self, peer: &PeerId) {
        self.spend_approval(peer);
        let already = self.reported.remove(peer);
        if let Some(old) = self.sessions.remove(peer) {
            let stats = old.stats();
            accumulate(&mut self.stats.totals, &stats);
            accumulate(self.per_peer.entry(*peer).or_default(), &stats);
            // A hold that `drain_held` has not handed out yet — the session
            // held and was replaced within one tick — must still be told.
            if let Some(reason) = old.held_reason()
                && already.as_deref() != Some(reason)
            {
                self.note_hold(HeldBatch {
                    peer: *peer,
                    reason: reason.to_string(),
                    deletions: stats.deletions_held,
                });
            }
        }
    }

    fn fail(&mut self, peer: &PeerId) {
        self.retire(peer);
        self.stats.sessions_failed += 1;
    }
}

fn send_all<T: Transport>(net: &T, peer: &PeerId, frames: Vec<Frame>) -> Result<()> {
    for frame in frames {
        trace(peer, "->", frame.kind());
        net.send(peer, frame.into()).map_err(Error::Net)?;
    }
    Ok(())
}

/// Frame-level tracing to stderr, on when `SYNCAPP_TRACE` is set.
///
/// The transport treats every message as best effort, which is right for
/// syncing and useless for finding which frame of a live conversation went
/// missing. This is deliberately at the hub boundary: everything a daemon says
/// or hears passes exactly once through here.
fn trace(peer: &PeerId, dir: &str, kind: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("SYNCAPP_TRACE").is_some()) {
        eprintln!(
            "trace {} {dir} {kind} @{}",
            peer.short(),
            crate::index::now_ns() / 1_000_000
        );
    }
}
