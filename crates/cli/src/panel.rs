//! The local web panel: what the daemon knows, visible without a console.
//!
//! The daemon owns a [`Status`] snapshot behind a mutex; a plain `TcpListener`
//! on its own thread serves it. A few open GETs — `/` (one embedded HTML
//! page), `/status.json` (what the page polls), `/dirs` (the folder picker),
//! and `/held` and `/held.txt` (a held batch in full) — and a few
//! token-guarded POSTs that leave a note for the daemon loop: a sync, a check,
//! a peer's address, and approval of a held deletion.
//!
//! # Why this is not a web framework
//!
//! A handful of routes on localhost. A hand-parsed request line is ~30 lines
//! and has no dependencies to keep current; a framework would be the largest
//! crate in the binary for the privilege of routing them.
//!
//! # Notes, not commands
//!
//! Nothing here reaches into the daemon. A POST sets a field on the snapshot
//! and the loop acts on it on its own tick, in the order it always did. The
//! token — generated per run and baked into the page — is what stops another
//! page in the same browser from leaving one. Binding is `127.0.0.1` only: the
//! panel is for the human at this machine, and for approving a deletion that
//! is exactly the right person, the one whose files would go.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use syncapp_core::held::{HeldReport, Side, Standing};

/// One peer, as the panel sees it.
#[derive(Debug, Clone, Default)]
pub struct PeerView {
    pub id: String,
    pub name: String,
    /// One human sentence about what is happening with this peer right now.
    pub activity: String,
    /// Where discovery found it. `None` is "paired but not on the LAN right
    /// now", which is a normal state, not an error.
    pub address: Option<String>,
    /// A session is open and not yet done.
    pub syncing: bool,
    /// Cumulative stats of the current or last session with this peer.
    pub wanted: u64,
    /// Known still to come from the live session; 0 when idle. A snapshot of
    /// the wave reconciliation is on, not a total.
    pub remaining: u64,
    /// How many files the peer's folder holds, from its greeting; 0 until it
    /// greets. Together with this side's own count that is whole-job progress,
    /// which `remaining` on its own cannot give.
    pub peer_files: u64,
    /// The same for total size. Both are needed: large files move bytes
    /// without moving the count, small ones the reverse.
    pub peer_bytes: u64,
    pub files_received: u64,
    pub bytes_received: u64,
    pub files_sent: u64,
    pub deletions_applied: u64,
    pub conflicts: u64,
    /// Files the last sync asked this peer for and was told it could not
    /// send: being written as they were read, or held open by a program
    /// there. The sync finished without them; the next one asks again.
    pub unsent: u64,
    /// Which, up to what the session kept. The same names sync after sync
    /// are a program writing into the folder — a line for `.syncignore`.
    pub unsent_files: Vec<String>,
    /// Files the last sync brought, or asked to delete, that this machine
    /// could not touch: held open here, or a name this disk does not allow.
    pub blocked: u64,
    pub blocked_files: Vec<String>,
    /// Which paths those were — a sample, up to what the session kept.
    ///
    /// The number alone sends a human looking through their whole folder for
    /// something that might not be there. These are the paths, and for each
    /// one, where the copy that lost is sitting.
    pub conflict_files: Vec<ConflictView>,
    /// The last answer to "are these two folders actually the same", if one has
    /// been asked for since this daemon started.
    pub audit: Option<AuditView>,
    /// Where the folders differ, one level of the tree at a time, when the
    /// page asked. The page descends: it asks about the children that differ.
    pub locate: Option<LocateView>,
    /// The peer's guard refused this side's deletions: how many, and why in
    /// its own words. The reason the folders still differ after a sync — on
    /// the machine whose panel is being watched, which is not the one that
    /// held.
    pub held_by_peer: Option<PeerHoldView>,
    /// A batch this peer's deletions were held in was approved here, and no
    /// session has applied it yet: the next one may delete up to this many.
    pub deletions_allowed: Option<u64>,
    /// Bytes per second across the link right now, in both directions, or
    /// `None` when nothing is moving.
    ///
    /// Measured at the transport rather than from files applied, so it is the
    /// same number in both directions and on both machines — the side that is
    /// only serving has no `bytes_received` to divide, but its link is just as
    /// busy.
    pub rate: Option<u64>,
}

/// The result of comparing the two folders outright, rather than comparing
/// what either side remembers about the other.
#[derive(Debug, Clone)]
pub struct AuditView {
    /// Which subtree was compared; empty is the whole folder.
    pub scope: String,
    pub agree: bool,
    pub ours_files: u64,
    pub ours_bytes: u64,
    pub theirs_files: u64,
    pub theirs_bytes: u64,
    /// When the answer was obtained. An audit is true at a moment, and on a
    /// folder something is writing to, the moment matters.
    pub at: u64,
}

/// One conflicting path, as the panel shows it.
#[derive(Debug, Clone, Default)]
pub struct ConflictView {
    pub path: String,
    /// Our copy is the one on disk; the loser is on the peer's machine.
    pub we_kept: bool,
    /// Where the losing copy lies on *this* machine, relative to the folder.
    pub set_aside: Option<String>,
}

/// What the other machine said when it refused our deletions.
#[derive(Debug, Clone)]
pub struct PeerHoldView {
    pub deletions: u64,
    pub reason: String,
    /// How many of the held paths the peer named — all of them, or a sample
    /// of a batch too large to send whole.
    pub named: u64,
    /// What those paths were here: moved, or deleted for good.
    pub report: Report,
}

/// Where a held batch's report stands. It is built off the daemon's loop, so
/// the batch reaches the page before its report does.
#[derive(Debug, Clone, Default)]
pub enum Report {
    #[default]
    Building,
    Ready {
        report: Arc<HeldReport>,
        /// The full list, as a text file beside the index.
        list: Option<PathBuf>,
    },
    Failed(String),
}

impl Report {
    fn list(&self) -> Option<&PathBuf> {
        match self {
            Report::Ready { list, .. } => list.as_ref(),
            _ => None,
        }
    }
}

/// A deletion batch the guard refused. Stays on the panel until approved or
/// restarted — this is the one thing a human must not miss.
#[derive(Debug, Clone)]
pub struct HeldAlert {
    pub peer: String,
    /// The peer's id, which an approval has to name.
    pub peer_id: String,
    pub reason: String,
    /// How many were refused.
    pub deletions: u64,
    pub at: u64,
    /// Names exactly the files in the batch. The page quotes it back with an
    /// approval, so a batch that changed while it was on the screen is not
    /// approved on the strength of the old list.
    pub id: u64,
    /// Where the files are and whether any of them exists nowhere else.
    pub report: Report,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub at: u64,
    pub text: String,
}

/// Everything the page shows. The daemon loop writes it; the HTTP thread only
/// ever reads and serialises.
#[derive(Debug, Default)]
pub struct Status {
    pub device_id: String,
    pub device_name: String,
    pub folder: String,
    pub folder_id: u64,
    /// "scanning" | "watching" | "syncing"
    pub state: String,
    /// The UDP port this daemon listens on.
    ///
    /// Shown so a human never has to remember it, and used to fill in the port
    /// when they type a bare IP: see [`complete_addr`].
    pub port: u16,
    /// Live files in the index. Updated when something changes, not per
    /// request — counting is a full range scan, and the panel polls every
    /// second.
    pub files: u64,
    /// Total size of those files, refreshed with the count. Alongside it
    /// because either alone misreads a transfer.
    pub bytes: u64,
    pub tombstones: u64,
    pub peers: Vec<PeerView>,
    pub held: Vec<HeldAlert>,
    /// Standing problems that are not deletions: a watcher that errors, a
    /// journal that keeps forcing rescans. Yellow banner, stays until fixed.
    pub warnings: Vec<String>,
    /// Milliseconds the last daemon-loop phases took. The answer to "why is
    /// it slow" should be readable, not guessed.
    pub watch_ms: u64,
    pub net_ms: u64,
    /// Only ever appended through [`Status::event`], which caps it.
    pub events: Vec<Event>,
    pub started: u64,
    /// Set by the panel's sync button, cleared by the daemon loop when it
    /// acts on it.
    ///
    /// A request, not a command: the panel cannot reach into the daemon, it
    /// can only leave a note. Everything that actually happens still happens
    /// in the loop, in the order it always did.
    pub sync_requested: bool,
    /// Set by the panel's check button. Same shape as `sync_requested`, and for
    /// the same reason: the panel leaves a note, the loop does the work.
    pub audit_requested: bool,
    /// Set by the page's "find where" search: one level of the tree, under
    /// `requested_scope`. Same shape as the check, one exchange, nothing moved.
    pub locate_requested: bool,
    /// When and why the last button sync reached nobody, for the page to say so
    /// instead of "завершена". Compared by time, like an audit, so it needs no
    /// clearing.
    pub sync_failed: Option<(u64, String)>,
    /// Which subtree the pending request is about; empty is the whole folder.
    ///
    /// Shared by both buttons because only one request is ever outstanding: the
    /// loop takes whichever was left and clears it in the same breath.
    pub requested_scope: String,
    /// The button's request has been taken but no session has opened yet.
    ///
    /// The gap is real and a person watching a button needs it named: the loop
    /// picks the request up on its own tick, and on one of the two machines the
    /// dialer election makes it wait a few seconds more before calling. Without
    /// this the page has to guess from "not syncing", which right after a press
    /// means *not yet* and not *finished*.
    pub pending: bool,
    /// The follow-up audit of a button sync has not answered yet. The page
    /// keeps the button held and its verdict unwritten until this clears —
    /// "готово" is the audit's answer now, not the page's assumption.
    pub verifying: bool,
    /// An address a human typed for a peer: `(peer id hex, ip:port)`.
    ///
    /// Discovery finds peers on a quiet LAN and fails on every interesting
    /// one — a Wi-Fi access point that blocks multicast, a phone hotspot, two
    /// segments of the same router. `--addr` covers that at startup, but an
    /// address handed out by DHCP changes while the daemon is running, and
    /// restarting it to type a new one is a poor answer.
    ///
    /// Cleared by the loop once applied, like `sync_requested`.
    pub set_addr: Option<(String, String)>,
    /// A held batch a human approved from the page: the id of the peer whose
    /// deletions they are, and the id of the batch they were shown. The loop
    /// looks the batch up in `held`, lets exactly those paths through for
    /// that peer, clears the banner and asks for the session that will apply
    /// it.
    pub approve_deletions: Option<(String, u64)>,
}

/// Built outside the peer map: nesting it inline pushed `json!` past its
/// recursion limit, and a helper reads better than raising one.
/// One level of "where do they differ", as the page reads it.
#[derive(Debug, Clone)]
pub struct LocateView {
    pub scope: String,
    pub at: u64,
    pub same: u64,
    /// The children that differ. See [`syncapp_core::session::LocateEntry`].
    pub differing: Vec<syncapp_core::session::LocateEntry>,
}

fn locate_json(l: &LocateView) -> Value {
    json!({
        "scope": l.scope,
        "at": l.at,
        "same": l.same,
        "differing": l.differing.iter().map(|d| json!({
            "name": d.name,
            "file": d.file,
            "ours": d.ours_files,
            "theirs": d.theirs_files,
            "ours_bytes": d.ours_bytes,
            "theirs_bytes": d.theirs_bytes,
        })).collect::<Vec<_>>(),
    })
}

/// Directories a banner names; the window lists all the report has.
const GROUPS_IN_BANNER: usize = 6;

/// A batch id as the page carries it. Sixteen hex digits, because a page's
/// numbers are doubles and lose a u64's low bits past 2^53 — the id would come
/// back as a different batch.
fn id_hex(id: u64) -> String {
    format!("{id:016x}")
}

fn side_name(side: Side) -> &'static str {
    match side {
        Side::Holding => "here",
        Side::Deleting => "there",
    }
}

/// A held batch's report for the page: the counts and the first `groups`
/// directories always, and the per-file list only when `files` — the banner
/// is serialised every second and the list can be five hundred paths.
fn report_json(state: &Report, groups: usize, files: bool) -> Value {
    let (r, list) = match state {
        Report::Building => return json!({ "state": "building" }),
        Report::Failed(e) => return json!({ "state": "failed", "error": e }),
        Report::Ready { report, list } => (report, list),
    };
    let shown: Vec<Value> = r
        .groups
        .iter()
        .take(groups)
        .map(|g| {
            json!({
                "dir": g.dir, "direct": g.direct, "files": g.files, "safe": g.safe,
                "only": g.only, "live": g.live, "moved_to": g.moved_to,
            })
        })
        .collect();
    let hidden = r.groups.iter().skip(groups);
    let more_groups = r.more_groups + hidden.clone().count() as u64;
    let more_files = r.more_files + hidden.map(|g| g.files).sum::<u64>();
    let listed: Vec<Value> = if files {
        r.files
            .iter()
            .map(|f| {
                let (standing, copy) = match &f.standing {
                    Standing::CopyAt(q) => ("copy", Some(q.as_str())),
                    Standing::Empty => ("empty", None),
                    Standing::Only => ("only", None),
                    Standing::Unknown => ("unknown", None),
                };
                json!({ "path": f.path, "size": f.size, "standing": standing, "copy": copy })
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut out = json!({
        "state": "ready",
        "side": side_name(r.side),
        "total": r.total,
        "examined": r.examined,
        "copied": r.copied,
        "empty": r.empty,
        "only": r.only,
        "unknown": r.unknown,
        "only_bytes": r.only_bytes,
        "nothing_lost": r.nothing_lost(),
        "common": r.common,
        "common_live": r.common_live,
        "common_moved_to": r.common_moved_to,
        "more_groups": more_groups,
        "more_files": more_files,
        "has_list": list.is_some(),
    });
    out["groups"] = Value::Array(shown);
    out["files"] = Value::Array(listed);
    out
}

fn held_json(h: &HeldAlert, groups: usize, files: bool) -> Value {
    json!({
        "peer": h.peer, "peer_id": h.peer_id, "reason": h.reason,
        "deletions": h.deletions, "at": h.at, "id": id_hex(h.id),
        "report": report_json(&h.report, groups, files),
    })
}

fn peer_hold_json(h: &PeerHoldView, groups: usize, files: bool) -> Value {
    json!({
        "deletions": h.deletions, "reason": h.reason, "named": h.named,
        "report": report_json(&h.report, groups, files),
    })
}

fn audit_json(a: &AuditView) -> Value {
    json!({
        "scope": a.scope,
        "agree": a.agree,
        "ours_files": a.ours_files,
        "ours_bytes": a.ours_bytes,
        "theirs_files": a.theirs_files,
        "theirs_bytes": a.theirs_bytes,
        "at": a.at,
    })
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Status {
    /// Appends to the event tail, oldest dropped. 200 is plenty for "what just
    /// happened" and small enough to serialise every second.
    pub fn event(&mut self, text: impl Into<String>) {
        self.events.push(Event {
            at: now_unix(),
            text: text.into(),
        });
        if self.events.len() > 200 {
            self.events.remove(0);
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "device_id": self.device_id,
            "device_name": self.device_name,
            "folder": self.folder,
            "folder_id": self.folder_id,
            "state": self.state,
            "port": self.port,
            "files": self.files,
            "bytes": self.bytes,
            "tombstones": self.tombstones,
            "started": self.started,
            "sync_requested": self.sync_requested,
            "sync_failed": self.sync_failed.as_ref().map(|(at, text)| json!({ "at": at, "text": text })),
            "pending": self.pending,
            "verifying": self.verifying,
            "now": now_unix(),
            "peers": self.peers.iter().map(|p| json!({
                "id": p.id,
                "short": &p.id[..8.min(p.id.len())],
                "name": p.name,
                "activity": p.activity,
                "address": p.address,
                "syncing": p.syncing,
                "wanted": p.wanted,
                "remaining": p.remaining,
                "peer_files": p.peer_files,
                "peer_bytes": p.peer_bytes,
                "files_received": p.files_received,
                "bytes_received": p.bytes_received,
                "files_sent": p.files_sent,
                "deletions_applied": p.deletions_applied,
                "conflicts": p.conflicts,
                "unsent": p.unsent,
                "unsent_files": p.unsent_files,
                "blocked": p.blocked,
                "blocked_files": p.blocked_files,
                "conflict_files": p.conflict_files.iter().map(|c| json!({
                    "path": c.path,
                    "we_kept": c.we_kept,
                    "set_aside": c.set_aside,
                })).collect::<Vec<_>>(),
                "rate": p.rate,
                "audit": p.audit.as_ref().map(audit_json),
                "locate": p.locate.as_ref().map(locate_json),
                "held_by_peer": p.held_by_peer.as_ref()
                    .map(|h| peer_hold_json(h, GROUPS_IN_BANNER, false)),
                "deletions_allowed": p.deletions_allowed,
            })).collect::<Vec<_>>(),
            "warnings": self.warnings,
            "watch_ms": self.watch_ms,
            "net_ms": self.net_ms,
            "held": self.held.iter()
                .map(|h| held_json(h, GROUPS_IN_BANNER, false))
                .collect::<Vec<_>>(),
            // Newest first: the page shows a tail, not a log file.
            "events": self.events.iter().rev().map(|e| json!({
                "at": e.at, "text": e.text,
            })).collect::<Vec<_>>(),
        })
    }
}

const PAGE: &str = include_str!("panel.html");

/// Subfolder names handed to the picker in one answer. Enough to scroll, few
/// enough that a directory of a hundred thousand does not become a response of
/// a hundred thousand; anything past it is reached by typing into the filter,
/// which the daemon applies before this cap.
const PICKER_PAGE: usize = 500;

/// Starts the panel and returns the port it actually listens on.
///
/// Tries the asked-for port first and falls back to an ephemeral one — two
/// daemons on one machine (every test setup ever) must not fight over 8384.
pub fn serve(status: Arc<Mutex<Status>>, port: u16, token: String) -> std::io::Result<u16> {
    let listener =
        TcpListener::bind(("127.0.0.1", port)).or_else(|_| TcpListener::bind(("127.0.0.1", 0)))?;
    let actual = listener.local_addr()?.port();

    // The page is served with the token already in it, so the button works
    // without anyone typing anything, while a request from elsewhere — another
    // page in the same browser, say — cannot guess it.
    let page = PAGE.replace("__TOKEN__", &token);
    let token = Arc::new(token);

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let status = Arc::clone(&status);
            let page = page.clone();
            let token = Arc::clone(&token);
            // A thread per request is fine at "one browser tab polling".
            std::thread::spawn(move || {
                let _ = handle(&mut stream, &status, &page, &token);
            });
        }
    });
    Ok(actual)
}

fn handle(
    stream: &mut std::net::TcpStream,
    status: &Mutex<Status>,
    page: &str,
    token: &str,
) -> std::io::Result<()> {
    // Enough for a request line and headers; anything longer is not a request
    // this server has answers for.
    let mut buf = [0u8; 4096];
    let mut used = 0usize;
    loop {
        if used == buf.len() {
            return respond(stream, 400, "text/plain", b"request too large");
        }
        let n = stream.read(&mut buf[used..])?;
        if n == 0 {
            return Ok(());
        }
        used += n;
        if buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let request = String::from_utf8_lossy(&buf[..used]);
    let mut parts = request.lines().next().unwrap_or("").split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));

    // DNS rebinding. A page on some other site can point its own hostname at
    // 127.0.0.1 and then read this panel as if it were its own origin — the
    // token in the page included, and with it every button, the one that lets
    // a held deletion through among them. Binding to loopback does not stop
    // that; the Host header does, because the browser fills it with the name
    // it believes it is talking to, and for this panel that is only ever a
    // loopback name. A request without one is not from a browser.
    if let Some(host) = header(&request, "host")
        && !is_loopback_host(host)
    {
        return respond(stream, 403, "text/plain", b"not a local address");
    }

    // The one route that is not read-only, and the only one that needs the
    // token (GUI-PLAN §4). It cannot delete, approve or reconfigure anything —
    // it asks the daemon to do the sync it would have done on its own were it
    // not started with `--listen-only`.
    if method == "POST" && path.starts_with("/sync") {
        if field(path, "token") != token {
            return respond(stream, 403, "text/plain", b"bad token");
        }
        let Some(scope) = scope_of(path) else {
            let body = json!({ "ok": false, "reason": "так подпапку не назвать" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        };
        let mut st = status.lock().unwrap();
        let peers = st.peers.len();
        let reachable = st.peers.iter().filter(|p| p.address.is_some()).count();
        // Nothing to talk to: say so rather than queue a request that will sit
        // there looking like the button did not work.
        if reachable == 0 {
            let body = json!({
                "ok": false,
                "reason": if peers == 0 { "никто не спарен" } else { "пир не найден в сети" },
            })
            .to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        st.sync_requested = true;
        st.requested_scope = scope.clone();
        st.event(if scope.is_empty() {
            "запрошена синхронизация из панели".to_string()
        } else {
            format!("запрошена синхронизация «{scope}»")
        });
        let body = json!({ "ok": true, "reachable": reachable }).to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    // Asking where the two folders differ, one level under a prefix. Same
    // token and same refusals as the check: it is the check, per child.
    if method == "POST" && path.starts_with("/locate") {
        if field(path, "token") != token {
            return respond(stream, 403, "text/plain", b"bad token");
        }
        let Some(scope) = scope_of(path) else {
            let body = json!({ "ok": false, "reason": "так подпапку не назвать" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        };
        let mut st = status.lock().unwrap();
        let reachable = st.peers.iter().filter(|p| p.address.is_some()).count();
        if reachable == 0 {
            let body = json!({
                "ok": false,
                "reason": if st.peers.is_empty() { "никто не спарен" } else { "пир не найден в сети" },
            })
            .to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        if st.peers.iter().any(|p| p.syncing) {
            let body =
                json!({ "ok": false, "reason": "идёт синхронизация — поищу после" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        st.locate_requested = true;
        st.requested_scope = scope;
        let body = json!({ "ok": true, "reachable": reachable }).to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    // Asking whether the two folders actually hold the same files. Same token
    // and same shape as /sync, and it moves nothing: one summary each way.
    if method == "POST" && path.starts_with("/audit") {
        if field(path, "token") != token {
            return respond(stream, 403, "text/plain", b"bad token");
        }
        let Some(scope) = scope_of(path) else {
            let body = json!({ "ok": false, "reason": "так подпапку не назвать" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        };
        let mut st = status.lock().unwrap();
        let reachable = st.peers.iter().filter(|p| p.address.is_some()).count();
        if reachable == 0 {
            let body = json!({
                "ok": false,
                "reason": if st.peers.is_empty() { "никто не спарен" } else { "пир не найден в сети" },
            })
            .to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        // A sync in flight is doing the real work; interrupting it to ask a
        // question would be answering a different one.
        if st.peers.iter().any(|p| p.syncing) {
            let body =
                json!({ "ok": false, "reason": "идёт синхронизация — проверю после" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        st.audit_requested = true;
        st.requested_scope = scope.clone();
        st.event(if scope.is_empty() {
            "запрошена проверка папок".to_string()
        } else {
            format!("запрошена проверка «{scope}»")
        });
        let body = json!({ "ok": true, "reachable": reachable }).to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    // Telling the daemon where a peer is. Same token, same reasoning as /sync:
    // it changes where this machine dials, and nothing about anyone's files.
    if method == "POST" && path.starts_with("/peer-addr") {
        if field(path, "token") != token {
            return respond(stream, 403, "text/plain", b"bad token");
        }
        let (peer, addr) = (field(path, "peer"), field(path, "addr"));
        // Checked here so the answer is immediate and specific, rather than the
        // daemon quietly ignoring something mistyped.
        if peer.len() != 64 || !peer.chars().all(|c| c.is_ascii_hexdigit()) {
            let body = json!({ "ok": false, "reason": "неизвестное устройство" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        let mut st = status.lock().unwrap();
        let Some(addr) = complete_addr(&addr, st.port) else {
            let body = json!({ "ok": false, "reason": "нужен адрес вида 192.168.1.5" }).to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        };
        st.set_addr = Some((peer, addr.clone()));
        st.event(format!("адрес пира задан вручную: {addr}"));
        let body = json!({ "ok": true, "addr": addr }).to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    // Letting a held batch of deletions through. The one route that changes
    // what happens to this machine's files, which is why it lives on *this*
    // panel and not the other machine's: the guard held on behalf of whoever
    // sits here, and it is their call. Bounded to the batch that was held —
    // the loop lifts the guard by that many, for that peer, for one session —
    // and the batch is looked up here rather than taken from the request, so
    // the page can only approve what the daemon itself reported.
    //
    // The page also names the batch it showed, and a batch that has changed
    // since — a retry session found different files — is refused rather than
    // approved on the strength of the old list.
    if method == "POST" && path.starts_with("/approve-deletions") {
        if field(path, "token") != token {
            return respond(stream, 403, "text/plain", b"bad token");
        }
        let peer = field(path, "peer");
        let id = u64::from_str_radix(&field(path, "id"), 16).ok();
        let mut st = status.lock().unwrap();
        let Some(batch) = st.held.iter().find(|h| h.peer_id == peer) else {
            let body = json!({
                "ok": false,
                "reason": "нечего разрешать — удержанных удалений от этого устройства нет",
            })
            .to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        };
        if id != Some(batch.id) {
            let body = json!({
                "ok": false,
                "reason": "список изменился, пока был на экране — посмотри его ещё раз",
            })
            .to_string();
            return respond(stream, 200, "application/json", body.as_bytes());
        }
        let (deletions, id) = (batch.deletions, batch.id);
        st.approve_deletions = Some((peer, id));
        let body = json!({ "ok": true, "deletions": deletions }).to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    // A held batch in full: every directory the report found, and the files
    // worth looking at first. Read-only and open, like `/status.json` — the
    // same paths, in more detail, to a page bound to 127.0.0.1. `side=here`
    // is a batch this machine is holding; `side=there` is ours, held by the
    // peer.
    let route = path.split('?').next().unwrap_or("");
    if method == "GET" && (route == "/held" || route == "/held.txt") {
        let peer = field(path, "peer");
        let there = field(path, "side") == "there";
        let st = status.lock().unwrap();
        let found = if there {
            st.peers
                .iter()
                .find(|p| p.id == peer)
                .and_then(|p| p.held_by_peer.as_ref())
                .map(|h| {
                    (
                        peer_hold_json(h, usize::MAX, true),
                        h.report.list().cloned(),
                    )
                })
        } else {
            st.held
                .iter()
                .find(|h| h.peer_id == peer)
                .map(|h| (held_json(h, usize::MAX, true), h.report.list().cloned()))
        };
        drop(st);
        let Some((body, list)) = found else {
            return respond(
                stream,
                404,
                "text/plain; charset=utf-8",
                "такой пачки нет".as_bytes(),
            );
        };
        if route == "/held" {
            return respond(stream, 200, "application/json", body.to_string().as_bytes());
        }
        // The list file the daemon wrote. Its path came from the daemon,
        // never from the request.
        return match list.map(std::fs::read) {
            Some(Ok(text)) => respond(stream, 200, "text/plain; charset=utf-8", &text),
            _ => respond(
                stream,
                404,
                "text/plain; charset=utf-8",
                "списка нет — он ещё составляется или не записался".as_bytes(),
            ),
        };
    }

    // The subfolders directly under one path, so the panel can offer a list to
    // click through instead of a box to type a path into. A browser cannot hand
    // a page a real directory path — and a native picker would have to walk the
    // whole tree to do it — so the daemon, which already knows the folder,
    // answers the question itself.
    //
    // Read-only, and open like `/status.json`: it reports names inside a folder
    // whose path that route already gives away, to a page bound to 127.0.0.1.
    if method == "GET" && path.starts_with("/dirs") {
        let Some(scope) = scope_of(path) else {
            return respond(stream, 400, "text/plain", b"not a folder");
        };
        let root = std::path::PathBuf::from(&status.lock().unwrap().folder);
        let dir = if scope.is_empty() {
            root
        } else {
            root.join(scope.replace('/', std::path::MAIN_SEPARATOR_STR))
        };
        // Filtering happens here rather than in the page. A directory can hold
        // tens of thousands of subdirectories — this folder has 174 000 across
        // the tree — and a list truncated before the filter runs is a search
        // that cannot find anything past the cut.
        let needle = field(path, "q").to_lowercase();
        let mut names: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                // The engine's own directory is not part of the folder, so it is
                // not somewhere a sync can be aimed either.
                if scope.is_empty() && name == syncapp_core::CONTROL_DIR {
                    continue;
                }
                if !needle.is_empty() && !name.to_lowercase().contains(&needle) {
                    continue;
                }
                names.push(name);
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        // How many matched, before the page is handed a screenful. Saying "500
        // of 12 000" is the difference between a short list and a wrong one.
        let total = names.len();
        names.truncate(PICKER_PAGE);
        let body = json!({
            "path": scope,
            "dirs": names,
            "total": total,
            "shown": names.len(),
        })
        .to_string();
        return respond(stream, 200, "application/json", body.as_bytes());
    }

    if method != "GET" {
        return respond(stream, 405, "text/plain", b"read-only");
    }
    match path {
        "/" | "/index.html" => respond(stream, 200, "text/html; charset=utf-8", page.as_bytes()),
        "/status.json" => {
            let body = status.lock().unwrap().to_json().to_string();
            respond(stream, 200, "application/json", body.as_bytes())
        }
        _ => respond(stream, 404, "text/plain", b"not found"),
    }
}

/// Turns what a human typed into a socket address, supplying `default_port`
/// when they gave only an IP.
///
/// The port is the half of an address nobody remembers and the half that does
/// not vary: a pair syncs one folder, and that folder is on the same port on
/// both machines. Demanding it turns a thing you can read off the router into
/// a thing you have to look up, at exactly the moment discovery has already
/// failed and the human is trying to rescue the situation by hand.
///
/// A typed port still wins — the guess is a default, not a policy.
fn complete_addr(text: &str, default_port: u16) -> Option<String> {
    let text = text.trim();
    if let Ok(with_port) = text.parse::<std::net::SocketAddr>() {
        return Some(with_port.to_string());
    }
    // Bare IPv6 (`fe80::1`) is full of colons and parses here, not above; the
    // bracketed form with a port was already caught. Either way what is missing
    // is the port, and `SocketAddr::new` writes the brackets back for us.
    let ip: std::net::IpAddr = text.parse().ok()?;
    // 0 means the daemon has not bound yet and has no port to lend.
    if default_port == 0 {
        return None;
    }
    Some(std::net::SocketAddr::new(ip, default_port).to_string())
}

/// One request header's value, by case-insensitive name.
fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Whether a Host header names this machine's loopback, port or no port.
fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        // `[::1]` or `[::1]:8385`
        match rest.split_once(']') {
            Some((inner, _)) => inner,
            None => return false,
        }
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// One query field, percent-decoded enough for what the page sends.
fn field(path: &str, name: &str) -> String {
    let q = path.split_once('?').map(|(_, q)| q).unwrap_or("");
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| percent_decode(v))
        .unwrap_or_default()
}

/// Turns `%XX` back into bytes and `+` back into a space. Enough for a folder
/// name typed into a form, and small enough not to justify a dependency.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(byte) => {
                    out.push(byte);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The subfolder a request is aimed at, or `None` if it is not one.
///
/// Relative to the synced folder and nothing else. A `..` would name something
/// outside it, an absolute path or a drive letter names another tree entirely,
/// and neither is a thing this panel is allowed to reach — the routes here ask
/// the daemon to do work, and the work is bounded by the folder it was started
/// on. Empty means the whole folder, which is what both buttons send by
/// default.
fn scope_of(path: &str) -> Option<String> {
    let raw = field(path, "path");
    let cleaned = raw.replace('\\', "/");
    let trimmed = cleaned.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let sane = trimmed
        .split('/')
        .all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains(':'));
    if !sane {
        return None;
    }
    Some(trimmed.to_string())
}

fn respond(
    stream: &mut std::net::TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::{complete_addr, header, is_loopback_host};

    #[test]
    fn only_loopback_names_may_reach_the_panel() {
        for ok in [
            "127.0.0.1:8385",
            "127.0.0.1",
            "localhost:8384",
            "LOCALHOST",
            "[::1]:8385",
            "[::1]",
        ] {
            assert!(is_loopback_host(ok), "{ok} was refused");
        }
        // What a rebinding page sends: its own name, resolved to 127.0.0.1.
        for bad in [
            "evil.example:8385",
            "127.0.0.1.evil.example",
            "localhost.evil",
            "[::2]:8385",
            "",
            "[::1",
        ] {
            assert!(!is_loopback_host(bad), "{bad} was let through");
        }
    }

    #[test]
    fn headers_are_found_by_name_whatever_the_case() {
        let req = "GET / HTTP/1.1\r\nhOsT: 127.0.0.1:8385\r\nAccept: */*\r\n\r\n";
        assert_eq!(header(req, "host"), Some("127.0.0.1:8385"));
        assert_eq!(header(req, "cookie"), None);
    }

    #[test]
    fn a_bare_ip_borrows_the_daemons_own_port() {
        assert_eq!(
            complete_addr("192.168.1.5", 22335).as_deref(),
            Some("192.168.1.5:22335")
        );
        // The port is per folder, not global: the test pair runs on 22334, and
        // the guess has to follow the daemon that is actually serving the page.
        assert_eq!(
            complete_addr("192.168.1.5", 22334).as_deref(),
            Some("192.168.1.5:22334")
        );
    }

    #[test]
    fn a_typed_port_wins_over_the_guess() {
        assert_eq!(
            complete_addr("192.168.1.5:9000", 22335).as_deref(),
            Some("192.168.1.5:9000")
        );
    }

    #[test]
    fn surrounding_space_is_not_an_error() {
        assert_eq!(
            complete_addr("  192.168.1.5  ", 22335).as_deref(),
            Some("192.168.1.5:22335")
        );
    }

    #[test]
    fn ipv6_keeps_its_brackets() {
        assert_eq!(complete_addr("::1", 22335).as_deref(), Some("[::1]:22335"));
        assert_eq!(
            complete_addr("[::1]:9000", 22335).as_deref(),
            Some("[::1]:9000")
        );
    }

    #[test]
    fn nonsense_is_still_refused() {
        assert_eq!(complete_addr("мак", 22335), None);
        assert_eq!(complete_addr("192.168.3", 22335), None);
        assert_eq!(complete_addr("192.168.1.5:", 22335), None);
        assert_eq!(complete_addr("", 22335), None);
    }

    #[test]
    fn before_the_daemon_binds_there_is_no_port_to_lend() {
        // Better to ask for the port than to send the dialler at port 0.
        assert_eq!(complete_addr("192.168.1.5", 0), None);
        assert_eq!(
            complete_addr("192.168.1.5:22335", 0).as_deref(),
            Some("192.168.1.5:22335")
        );
    }
}
