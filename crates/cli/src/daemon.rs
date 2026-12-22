//! The long-running program: watch, connect, sync, repeat.
//!
//! Phase 3 milestone 3. Everything here is composition — the watcher keeps the
//! index current, discovery finds paired peers, the hub runs sessions over
//! QUIC — and the daemon is the loop that ties them together. There is
//! deliberately no new mechanism in this file: anything clever enough to need a
//! test belongs in the core, where it has one.
//!
//! # Kill-safety is the design, not a feature
//!
//! Every write the daemon makes is durable before it is recorded, the watch
//! position is saved only after the changes it covers are in the index, and
//! sessions are disposable by construction. Killing the process at any moment
//! loses nothing — that is what two phases of crash testing were for, and no
//! shutdown path may ever be *required* for it, because a path that is required
//! is one whose absence is a data-loss bug.
//!
//! There is now a handler, and it changes none of that. It says goodbye to the
//! peer and writes a last line to the log, both of which a hard kill cannot do
//! and neither of which anything depends on. See [`syncapp_core::stop`].

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Args;

use syncapp_core::fs::RealFs;
use syncapp_core::held::Side;
use syncapp_core::hub::Hub;
use syncapp_core::identity::Identity;
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::net::discovery::{Discovery, moved_to};
use syncapp_core::net::quic::QuicNode;
use syncapp_core::scanner::Scanner;
use syncapp_core::util::human_count;
use syncapp_core::watcher::Watcher;

#[derive(Args)]
pub struct DaemonArgs {
    /// The folder to keep in sync.
    #[arg(long)]
    folder: PathBuf,
    /// Devices allowed to connect and worth dialling: the full 64-hex id the
    /// other machine's daemon prints at startup. Repeatable.
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// UDP port. Fixed by default, deliberately: a random port per run means
    /// every restart changes this machine's address, and peers keep dialling
    /// the stale one out of their mDNS caches for minutes. Taken → falls back
    /// to a free one.
    #[arg(long, default_value_t = 22334)]
    port: u16,
    /// Where the device key and per-folder index live. Defaults to the OS data
    /// directory — never inside the folder, and never in a temp dir a reboot
    /// empties.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Folder id, agreed between peers at pairing. Both ends must use the same
    /// one, because folders are named by id rather than by path — the same
    /// folder is `D:\photos` here and `/Users/x/photos` there.
    #[arg(long, default_value_t = 1)]
    folder_id: FolderId,
    /// Seconds between watcher polls.
    #[arg(long, default_value_t = 2)]
    interval: u64,
    /// Port for the local web panel (127.0.0.1 only). Falls back to a free
    /// port when taken, so two daemons on one machine both get a panel.
    #[arg(long, default_value_t = 8384)]
    ui_port: u16,
    /// A peer's fixed address: `<64-hex-id>=<ip:port>`. Repeatable.
    ///
    /// Discovery is a convenience, not a requirement — and multicast is the
    /// first thing a Wi-Fi access point or a VPN adapter quietly breaks. With
    /// the UDP port fixed, an address written down once stays true.
    #[arg(long = "addr")]
    addrs: Vec<String>,
    /// Minutes between full folder scans, which is what sweeps entries for
    /// files that no longer exist. Configurable so the sweep can be observed
    /// rather than taken on trust.
    #[arg(long, default_value_t = 60)]
    sweep_minutes: u64,
    /// Serve this folder and never write to it: no incoming file is applied,
    /// no incoming deletion is obeyed.
    ///
    /// For a folder that is a source — a working directory whose owner must be
    /// able to trust that syncing it cannot change it. The deletion guard
    /// bounds how much damage a mistaken deletion does; this removes the
    /// possibility. Peers still fetch everything here, so the folder is
    /// published rather than isolated.
    ///
    /// Both ends should not run with it, or neither ever receives anything.
    #[arg(long, default_value_t = false)]
    send_only: bool,
    /// Stay up and answer, but never start a sync of your own.
    ///
    /// The resident half of "sync on a button": the daemon holds the index
    /// warm, watches the folder, and accepts whatever a peer opens — but it
    /// opens nothing itself, so nothing crosses the wire until someone asks.
    /// A conversation still needs a listener, and this is how a machine can be
    /// one without also being a synchroniser.
    ///
    /// Local changes are still indexed. They simply wait for the next run
    /// rather than going out the moment they are noticed.
    #[arg(long, default_value_t = false)]
    listen_only: bool,
    /// Sync once and exit, instead of staying up and watching.
    ///
    /// For running the thing on purpose rather than leaving it resident: it
    /// indexes, reconciles, transfers, and quits once both folders agree and
    /// the link has been quiet for a few seconds. Exit code 0 means the peers
    /// converged; 1 means it gave up waiting.
    ///
    /// Nothing is lost by quitting early either way — a session is disposable
    /// and the next run picks up from whatever is already on disk.
    #[arg(long, default_value_t = false)]
    once: bool,
    /// How long `--once` waits for a peer that never answers, in seconds.
    #[arg(long, default_value_t = 600)]
    once_timeout: u64,
    /// Apply deletions the guard would hold, for this run only.
    ///
    /// The escape hatch for a deliberate mass deletion: restart with this flag,
    /// let it apply, restart without. Not a config — a human decision made at
    /// the moment it is needed, which is exactly what the guard exists to ask
    /// for.
    #[arg(long, default_value_t = false)]
    force_deletions: bool,
}

/// The OS-appropriate place for state. A temp dir — the default elsewhere in
/// this CLI — would hand a daemon amnesia on every reboot: new device id, so
/// every pairing breaks, and a fresh index, so every start is a full rescan.
pub fn default_state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(base) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(base).join("syncapp");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("syncapp");
        }
    }
    std::env::temp_dir().join("syncapp-state")
}

/// One state subdirectory per synced folder, keyed by the folder's path so two
/// folders never share an index file.
fn folder_state(state: &Path, folder: &Path) -> PathBuf {
    let canon = folder
        .canonicalize()
        .unwrap_or_else(|_| folder.to_path_buf());
    // The core re-exports nothing hash-shaped, and pulling blake3 into the CLI
    // for a directory name would be overkill: FNV-1a is plenty to keep two
    // folder paths from sharing a state directory.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in canon.to_string_lossy().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    state.join(format!("{h:016x}"))
}

/// The platform's change feed, warm-started from the saved position when the
/// journal still has it.
///
/// Returns the watcher and whether a full scan is needed anyway — true on first
/// run, and true when the saved position has been overwritten (a journal wrap,
/// a dropped FSEvents history).
fn start_watcher(root: &Path, saved: Option<Vec<u8>>) -> Result<(Box<dyn Watcher>, bool)> {
    #[cfg(windows)]
    {
        use syncapp_core::watcher::usn::UsnWatcher;
        if let Some(pos) = &saved
            && UsnWatcher::position_is_usable(root, pos).unwrap_or(false)
        {
            return Ok((Box::new(UsnWatcher::resume(root, pos)?), false));
        }
        Ok((Box::new(UsnWatcher::new(root)?), true))
    }
    #[cfg(target_os = "macos")]
    {
        use syncapp_core::watcher::fsevents::FsEventsWatcher;
        if let Some(pos) = &saved {
            return Ok((Box::new(FsEventsWatcher::resume(root, pos)?), false));
        }
        return Ok((Box::new(FsEventsWatcher::new(root)?), true));
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (root, saved);
        bail!("no change feed on this platform; only Windows and macOS are supported");
    }
}

pub fn run(a: DaemonArgs) -> Result<()> {
    if !a.folder.is_dir() {
        bail!("not a directory: {}", a.folder.display());
    }
    let root = a.folder.clone();
    let folder = a.folder_id;
    let fs = RealFs::new();

    // ---- identity and peers ------------------------------------------------
    let state = a.state.clone().unwrap_or_else(default_state_dir);
    std::fs::create_dir_all(&state).with_context(|| format!("creating {}", state.display()))?;
    let me = Identity::load_or_create(&state.join("device.key"))
        .map_err(|e| anyhow::anyhow!("device key: {e}"))?;

    // Paired devices come from the store — written by `syncapp pair`, editable
    // by hand — with --peer as a per-run addition on top.
    let store = syncapp_core::pairing::PeerStore::new(&state);
    let mut names: HashMap<PeerId, String> = HashMap::new();
    let mut paired: Vec<PeerId> = Vec::new();
    for (id, name) in store.load().map_err(|e| anyhow::anyhow!("{e}"))? {
        names.insert(id, name);
        paired.push(id);
    }
    for p in &a.peers {
        let id = PeerId::from_hex(p)
            .with_context(|| format!("not a device id (need 64 hex chars): {p}"))?;
        if !paired.contains(&id) {
            paired.push(id);
        }
    }

    println!("  this device   {}", me.id().to_hex());
    println!("  folder        {} (id {folder})", root.display());
    println!(
        "  paired        {} device(s), from {}",
        paired.len(),
        store.path().display()
    );

    // The panel comes up before the first scan, so a long scan is something a
    // human can watch rather than a silent gap.
    let status = Arc::new(Mutex::new(crate::panel::Status {
        device_id: me.id().to_hex(),
        device_name: syncapp_core::pairing::device_name(),
        folder: root.display().to_string(),
        folder_id: folder,
        state: "scanning".into(),
        // The asked-for port, so the panel can answer "which port?" during the
        // first scan; overwritten below with the one actually bound.
        port: a.port,
        started: crate::panel::now_unix(),
        ..Default::default()
    }));
    // A fresh random value per run, from the system source. It guards the one
    // route that does something (GUI-PLAN §4) and is baked into the page the
    // daemon serves, so the button works with no ceremony while a request
    // from anywhere else cannot guess it. Generating a whole identity for 32
    // random bytes is wasteful and still beats adding a dependency for it.
    let ui_token = Identity::generate().id().to_hex();
    match crate::panel::serve(Arc::clone(&status), a.ui_port, ui_token) {
        Ok(port) => println!("  panel         http://127.0.0.1:{port}"),
        Err(e) => println!("  panel         failed to start: {e}"),
    }
    if paired.is_empty() {
        println!();
        println!("  No peers. The daemon will index and watch, but nobody may connect");
        println!("  and nothing will be dialled. Run `syncapp pair` here and");
        println!("  `syncapp pair --with <this id>` on the other machine first.");
    }

    // ---- index, and the sweeps that run at every start ---------------------
    let fstate = folder_state(&state, &root);
    std::fs::create_dir_all(&fstate)?;
    // Shared, because a held batch's report reads it from a thread of its own
    // — see `crate::held` for why that may not happen on the loop.
    let index_file = fstate.join("index.redb");
    let mut index =
        Index::open_default(&index_file).map_err(|e| anyhow::anyhow!("opening index: {e}"))?;
    // Now or not at all: it needs the index to itself. A failure costs disk
    // space and nothing else.
    let t = Instant::now();
    match index.compact_if_bloated(&index_file) {
        Ok(Some((before, after))) => println!(
            "  index         {} -> {}, compacted in {:.1} s",
            syncapp_core::util::human_bytes(before),
            syncapp_core::util::human_bytes(after),
            t.elapsed().as_secs_f64()
        ),
        Ok(None) => {}
        Err(e) => println!("  index         not compacted: {e}"),
    }
    let index = Arc::new(index);

    let ttl = syncapp_core::index::DEFAULT_TOMBSTONE_TTL;
    let cutoff = syncapp_core::index::now_ns() - ttl.as_nanos() as i64;
    let expired = index
        .sweep_tombstones(folder, cutoff)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if expired > 0 {
        println!(
            "  tombstones    {} older than {} days dropped",
            expired,
            ttl.as_secs() / 86_400
        );
    }
    // Rows the change feed let in before it learned to skip the control
    // directory. Removed outright rather than tombstoned, because they were
    // never a legitimate part of the folder and a tombstone would announce a
    // deletion the peer would apply to its own quarantine. Runs every start: it
    // is a prefix scan over a range that should be empty, and cheap when it is.
    let stray = index
        .forget_prefix(folder, &format!("{}/", syncapp_core::CONTROL_DIR))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if stray > 0 {
        println!(
            "  cleaned       {} stray entries under {}",
            human_count(stray),
            syncapp_core::CONTROL_DIR
        );
    }

    // Machine-generated caches indexed by earlier builds. Forgotten outright,
    // like the control directory above: a tombstone would announce a deletion
    // and the peer would delete a cache it was right to keep. Once both sides
    // have forgotten them, neither ever offers them again — measured live as
    // the only divergence between two folders of 1.9 million files, one
    // `bot.cpython-312.pyc` a live Python rewrote after every sync.
    let stray_caches = index
        .forget_matching(folder, syncapp_core::versions::is_regenerable)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if stray_caches > 0 {
        println!(
            "  cleaned       {} cached-bytecode entries; caches stay machine-local now",
            human_count(stray_caches)
        );
    }

    // Intents left by a receive that died before recording what it wrote. The
    // scan that follows finishes the ones whose bytes did land; these are the
    // rest, which match nothing on disk and are inert — but each keeps the
    // per-path intent lookup switched on for every later scan, so they do not
    // get to accumulate.
    //
    // A week, not an hour: the common interruption here is the machine being
    // switched off for the night, and an hour would expire the intent in the
    // small hours and hand the next morning's scan the very phantom edit this
    // exists to prevent. A stale intent is harmless by construction — it is
    // honoured only when the bytes on disk hash to exactly what it declared,
    // which is the same content, which is the answer either way.
    const INTENT_TTL_NS: i64 = 7 * 24 * 60 * 60 * 1_000_000_000;
    let stale_intents = index
        .sweep_intents(folder, syncapp_core::index::now_ns() - INTENT_TTL_NS)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if stale_intents > 0 {
        println!(
            "  intents       {} unfinished receives dropped",
            human_count(stale_intents)
        );
    }

    sweep_trash(&fs, &root);

    // ---- watcher first, then scan: nothing between them is missed ----------
    let saved = index
        .watch_position(folder)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let had_position = saved.is_some();
    let (mut watcher, must_scan) = start_watcher(&root, saved)?;

    if must_scan {
        if had_position {
            println!("  journal       position no longer usable; rescanning");
        }
        let t = Instant::now();
        let st = loop {
            match full_scan(&index, folder, &root, me.id()) {
                Ok(st) => break st,
                // Started at logon and nobody watching: giving up over a file
                // some editor holds would mean no sync until the next logon.
                Err(e @ syncapp_core::index::Error::Unreachable(_)) => {
                    say_unreachable(&status, &e);
                    std::thread::sleep(Duration::from_secs(5));
                }
                Err(e) => bail!("scanning: {e}"),
            }
        };
        println!(
            "  scanned       {} files, {} hashed, {} tombstoned  ({:.1} s)",
            human_count(st.seen),
            human_count(st.hashed),
            human_count(st.deleted),
            t.elapsed().as_secs_f64()
        );
    } else {
        println!(
            "  warm start    {} files indexed, replaying the journal instead of walking",
            human_count(index.count(folder).map_err(|e| anyhow::anyhow!("{e}"))?)
        );
    }
    index
        .set_watch_position(folder, &watcher.position())
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    {
        let files = show_totals(&index, folder, &status);
        let mut st = status.lock().unwrap();
        st.warnings.retain(|w| !w.starts_with(UNREACHABLE_WARNING));
        st.state = "watching".into();
        st.event(format!("индекс готов: {} файлов", human_count(files)));
    }

    // ---- network ------------------------------------------------------------
    // Closed by default; exactly the paired devices may connect. The fixed
    // port keeps this machine's address stable across restarts; the fallback
    // keeps two daemons on one machine (every test setup) from fighting.
    let node = QuicNode::bind(&me, format!("0.0.0.0:{}", a.port).parse()?)
        .or_else(|_| QuicNode::bind(&me, "0.0.0.0:0".parse().unwrap()))
        .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    for p in &paired {
        node.allow(*p);
    }
    // Best effort and bounded: see `stop`'s module docs for why it may never
    // become more than that. Armed as soon as there is a connection worth
    // closing, and before the first session can open one.
    let bye = node.goodbye_handle();
    syncapp_core::stop::on_shutdown(move || {
        bye.send(b"shutting down");
        // `close` only queues the frame; without a moment for the endpoint to
        // put it on the wire the peer learns nothing and waits out its idle
        // timeout as before. Short on purpose — the system is already counting,
        // and being late is worse than being terse.
        std::thread::sleep(Duration::from_millis(200));
        println!("  stopped       told the peer and left");
    });

    let port = node.local_addr().port();
    // The panel offers this as the default port for an address typed by hand,
    // so it has to be the port that was bound, not the one that was asked for.
    status.lock().unwrap().port = port;
    let discovery = Discovery::start(me.id(), port).map_err(|e| anyhow::anyhow!("mDNS: {e}"))?;
    println!("  listening     UDP {port}, advertising over mDNS");
    println!();
    println!("  running — Ctrl+C to stop; every applied change is already durable");
    println!();

    // ---- the loop ------------------------------------------------------------
    let mut hub = Hub::new(&fs, &index, folder, &root).device(me.id());
    if a.send_only {
        hub = hub.send_only();
        println!("  SEND-ONLY     serving this folder; nothing from a peer is applied to it");
        status
            .lock()
            .unwrap()
            .event("режим «только отдавать»: папка не изменяется пиром");
    }
    if a.force_deletions {
        hub = hub.deletion_guard(syncapp_core::safety::DeletionGuard::disabled());
        println!("  DELETIONS     guard disabled for this run (--force-deletions)");
        status
            .lock()
            .unwrap()
            .event("тормоз удалений отключён на этот запуск (--force-deletions)");
    }
    let poll_every = Duration::from_secs(a.interval.max(1));
    let mut last_poll = Instant::now() - poll_every;
    // Peers owed a sync: something changed since we last opened a session to
    // them, or we have never opened one. Cleared only when the session was
    // actually started, so a peer that is offline stays owed.
    let mut owed: HashSet<PeerId> = paired.iter().copied().collect();
    let mut addresses: HashMap<PeerId, std::net::SocketAddr> = HashMap::new();
    // Peers whose address a human gave — `--addr` or the panel. Discovery does
    // not touch these. See the discovery loop for why.
    let mut pinned: HashSet<PeerId> = HashSet::new();
    // Peers a person asked for a session with, by pressing the panel's button.
    // Kept apart from `owed` because `--listen-only` drops ordinary debts every
    // poll, and a request has to outlive that: the dialer election below makes
    // the larger of the two ids wait a few seconds before calling, and a debt
    // cleared each poll never survives the wait. On this pair that was the
    // whole Windows-side button — it answered "ok" and never dialled.
    let mut requested: HashSet<PeerId> = HashSet::new();
    // When each peer's last check produced an answer. The answer itself lives in
    // the session stats; only the clock reading has to be kept here, and it
    // matters because a folder something is writing to makes an audit true at a
    // moment rather than in general.
    let mut audited_at: HashMap<PeerId, u64> = HashMap::new();
    // The same for the search that says where, which the page drives one
    // level at a time and matches to its request by scope and time.
    let mut located_at: HashMap<PeerId, u64> = HashMap::new();
    // Which subfolder the outstanding sync request named; empty is everything.
    let mut sync_scope = String::new();
    // A button sync is followed by the audit the check button runs, and the
    // page's "готово" reports that verdict instead of asserting one. Scope to
    // check once the sync's sessions finish; whether that audit is in flight.
    let mut verify_after: Option<String> = None;
    let mut verify_running = false;
    // Peers whose session broke off since the button was pressed. There is
    // nothing to check with them, and the reason is on the panel already.
    let mut broke: HashSet<PeerId> = HashSet::new();

    // Manual addresses first, so a dead multicast domain cannot strand two
    // machines that can perfectly well reach each other. mDNS may still update
    // these later; since replies ride the incoming connection, one good
    // address in either direction carries both.
    for spec in &a.addrs {
        let (hex, addr) = spec
            .split_once('=')
            .with_context(|| format!("--addr wants <id>=<ip:port>, got: {spec}"))?;
        let id =
            PeerId::from_hex(hex).with_context(|| format!("not a device id in --addr: {hex}"))?;
        let addr: std::net::SocketAddr = addr
            .parse()
            .with_context(|| format!("not an address in --addr: {addr}"))?;
        node.add_peer(id, addr);
        addresses.insert(id, addr);
        pinned.insert(id);
        println!("  peer          {} at {addr} (задано вручную)", id.short());
        status.lock().unwrap().event(format!(
            "{}: адрес задан вручную ({addr})",
            peer_label(&names, &id)
        ));
    }
    // Stall detection, per peer: frames moved, bytes moved, and when either of
    // them last changed. A session pinned to a peer that restarted waits
    // forever otherwise — "leave the active session to finish" is only sound
    // when it can finish.
    let mut progress: HashMap<PeerId, (u64, u64, Instant)> = HashMap::new();
    // Consecutive deaf stalls per peer. The first one abandons only the
    // session: a slow first handshake can complete *just* as the timeout
    // fires, and killing the connection then throws away the reply that was
    // already in flight — measured live as the peer answering 300 ms before
    // the axe fell. The connection dies on the second strike.
    let mut strikes: HashMap<PeerId, u32> = HashMap::new();
    // Peers whose last session never heard a frame, with how many frames we had
    // ever had from them at that moment. Comparing against the count rather
    // than clearing a flag means any later frame, on any session and however
    // short, ends the silence.
    let mut gone_quiet: HashMap<PeerId, u64> = HashMap::new();
    // Which batch of ours each peer was last said to be holding, so the event
    // tail says so once per batch rather than once per tick or per sync.
    let mut told_held: HashMap<PeerId, u64> = HashMap::new();
    // Reports on held batches come back from their own threads through here.
    let (report_tx, report_rx) = std::sync::mpsc::channel::<crate::held::Done>();
    // Per peer, the batch of ours it holds and where that batch's report
    // stands. Keyed by the batch id, so a retry session announcing the same
    // batch again does not start the same report again.
    let mut peer_reports: HashMap<PeerId, (u64, crate::panel::Report)> = HashMap::new();
    // Deletions sessions have applied, summed over peers, as of the last time
    // the panel's counts were refreshed for them.
    let mut deletions_seen = 0u64;
    // The last verdict seen per peer, so a new one can be stamped with the
    // time it landed — whichever side asked. Stamping only when this side
    // asked showed a check the peer ran under the time of one this side ran
    // earlier: "проверено в 03:46" about an answer computed at 03:48.
    let mut last_audit: HashMap<PeerId, Option<syncapp_core::session::Audit>> = HashMap::new();
    let mut last_locate: HashMap<PeerId, Option<syncapp_core::session::Locate>> = HashMap::new();
    // When the change feed was lost, over the last [`LOST_WINDOW`]. A count for
    // the life of the process ended in a warning that never went away: ten
    // losses in eleven days, each recovered from at once, read "раз за разом".
    let mut lost: std::collections::VecDeque<Instant> = Default::default();
    const LOST_WINDOW: Duration = Duration::from_secs(60 * 60);
    const LOST_TOO_OFTEN: usize = 3;
    const LOST_WARNING: &str = "журнал изменений теряется раз за разом — \
                                каждое сканирование папки идёт с нуля";
    const WATCHER_WARNING: &str = "наблюдатель падает: ";
    // `--once` bookkeeping. `once_talked` guards against the empty-run trap:
    // a fresh process is idle and owes nobody for the first moment of its life,
    // which without this would count as "converged" and exit before saying a
    // word to anyone.
    let started_at = Instant::now();
    let once_deadline = Duration::from_secs(a.once_timeout.max(10));
    let mut once_quiet_since: Option<Instant> = None;
    let mut once_talked = false;
    /// How long everything has to stay quiet before `--once` calls it finished.
    const ONCE_QUIET: Duration = Duration::from_secs(12);

    // A rescan the watcher asked for while a transfer was in flight. Run once
    // the peers go quiet, so it re-reads the folder once instead of on every
    // poll of a receive that is still going.
    let mut rescan_deferred = false;
    // A full scan sweeps; an incremental update never does. Without this the
    // index keeps an entry for every file whose deletion the change feed did
    // not surface - measured live at 360 phantoms in a 22,280-file folder,
    // both machines agreeing with each other and neither with its own disk.
    // That is precisely the invariant Phase 1 rests on ("the index never
    // claims what it cannot prove"), so it gets a periodic re-proof. Phase 0
    // measured a cold pass at ~6 minutes for 1.67M files; hourly is cheap
    // against that and bounds how long a phantom can live.
    let mut last_sweep = Instant::now();
    let sweep_every = Duration::from_secs(a.sweep_minutes.max(1) * 60);
    // When each peer first became owed a sync, for the dialer election below.
    let mut owed_since: HashMap<PeerId, Instant> = HashMap::new();
    /// How long the larger id waits for the smaller one to dial first.
    const DIAL_GRACE: Duration = Duration::from_secs(6);
    // Two timeouts, split by one question: has this session heard *anything*?
    //
    // A session that has received frames is talking to someone real; silence
    // then means busy — a peer writing a huge batch durably goes quiet on the
    // wire while it works, and 30 s was measured live to abandon sessions that
    // were merely mid-digestion. Those get two minutes.
    //
    // A session that has never received a single frame is talking to nobody:
    // the dial died, the connection is a corpse, the peer restarted. Waiting
    // two minutes to conclude that was the single most user-visible stall in
    // the whole system. Ten seconds is generous for a first reply on a LAN.
    //
    // Both timeouts ask "has anything moved", and **bytes count as movement,
    // not just frames**. A wave of blocks enters the send buffer in one go and
    // leaves over the following minutes; the peer asks for the next wave only
    // as it arrives, so a healthy transfer on a slow link produces no frames at
    // all for longer than either timeout. Measured live on a 13 Mbit/s link: a
    // session was abandoned as dead while 9 MB crossed it in the same 45
    // seconds, and the sweep cost the completed reconciliation of 112 000
    // files each time it fired. Raising the numbers was the previous answer to
    // this (30 s became 120 s) and it only moves the link speed at which the
    // same thing happens — the unit was wrong, not the value.
    const STALL_BUSY: Duration = Duration::from_secs(120);
    const STALL_DEAF: Duration = Duration::from_secs(10);
    /// What the panel shows as the current speed, per peer.
    ///
    /// Reads the transport's byte counter, so it is the same figure whichever
    /// direction the files are going and whichever machine is asked — the side
    /// that is only serving has no `bytes_received` of its own, but its link is
    /// working just as hard.
    struct Rate {
        last: u64,
        at: Instant,
        /// Smoothed, because a raw delta over one sample swings wildly: waves
        /// of blocks arrive in bursts and the number would be unreadable.
        bps: f64,
        /// Set when a sample showed nothing moving, so "idle" reads as idle
        /// rather than as the last speed seen before the transfer finished.
        idle: bool,
    }

    impl Rate {
        /// Folds one reading in, at most once per second — shorter gaps make the
        /// delta mostly rounding error.
        fn sample(&mut self, bytes: u64, now: Instant) {
            let secs = now.duration_since(self.at).as_secs_f64();
            if secs < 1.0 {
                return;
            }
            // A counter that went backwards is a new connection, not negative
            // traffic.
            let delta = bytes.saturating_sub(self.last) as f64;
            let instant = delta / secs;
            self.bps = if self.bps == 0.0 {
                instant
            } else {
                0.5 * instant + 0.5 * self.bps
            };
            self.idle = delta < 4096.0;
            self.last = bytes;
            self.at = now;
        }

        fn per_second(&self) -> Option<u64> {
            if self.idle || self.bps < 1024.0 {
                None
            } else {
                Some(self.bps as u64)
            }
        }
    }

    let mut rates: HashMap<PeerId, Rate> = HashMap::new();
    /// How many bytes have to cross before the link counts as working.
    ///
    /// Above what a stalled connection produces in a stall window — keep-alives
    /// every five seconds and the occasional retransmission come to a few
    /// kilobytes in two minutes — and far below what any real transfer moves in
    /// the same time, which is megabytes even on a bad link.
    const LIVE_BYTES: u64 = 64 * 1024;

    loop {
        // 1. The folder: apply whatever the watcher saw, then owe everyone.
        if last_poll.elapsed() >= poll_every {
            last_poll = Instant::now();
            let t = Instant::now();
            // Asked for outright: a folder that is moved away, or whose drive
            // is unplugged, leaves no event in its own feed. What happened to
            // it meanwhile is unknown, so its return is met with a full pass.
            if !syncapp_core::walk::folder_is_there(&root) {
                rescan_deferred = true;
                say_unreachable(
                    &status,
                    &syncapp_core::index::Error::Unreachable(root.display().to_string()),
                );
            }
            let polled = watcher.poll();
            {
                // Said while it is true, and not after.
                while lost.front().is_some_and(|t| t.elapsed() > LOST_WINDOW) {
                    lost.pop_front();
                }
                let mut st = status.lock().unwrap();
                if lost.len() < LOST_TOO_OFTEN {
                    st.warnings.retain(|w| w != LOST_WARNING);
                }
                if polled.is_ok() {
                    st.warnings.retain(|w| !w.starts_with(WATCHER_WARNING));
                }
            }
            match polled {
                // A lost feed during a transfer is deferred, not obeyed.
                //
                // A rescan is not a listing: it re-reads and re-hashes every
                // file in the folder. That is the honest recovery when changes
                // arrived from outside and the feed cannot say which — but
                // while a session is receiving, the only thing writing here is
                // this daemon, and every file it writes it has already
                // recorded. So the pass re-reads what it just wrote.
                //
                // Worse, it feeds itself: a receiver at a thousand files a
                // second overruns FSEvents' buffer, the rescan starts, more
                // files land during it, and the buffer overruns again.
                // Measured on the Mac at 121 000 files: a full re-hash every
                // seven seconds, 28% of a core, against a folder heading for
                // 1.7 million.
                //
                // Deferred rather than dropped — the flag is honoured once the
                // transfer is over, and the hourly index-against-disk sweep is
                // the backstop either way.
                Ok(changes) if changes.needs_rescan && paired.iter().any(|p| hub.is_active(p)) => {
                    if !rescan_deferred {
                        rescan_deferred = true;
                        status
                            .lock()
                            .unwrap()
                            .event("журнал потерян — пересканирую после передачи".to_string());
                    }
                }
                // A rescan was put off, and nothing is in its way now. Before the
                // ordinary case, not after: on a folder that is never quiet
                // there is always something in the feed, and the rescan waited
                // behind it for as long as that lasted. It covers whatever this
                // poll brought as well.
                Ok(_) if rescan_deferred && !paired.iter().any(|p| hub.is_active(p)) => {
                    let t = Instant::now();
                    match full_scan(&index, folder, &root, me.id()) {
                        Ok(st) => {
                            rescan_deferred = false;
                            index
                                .set_watch_position(folder, &watcher.position())
                                .map_err(|e| anyhow::anyhow!("{e}"))?;
                            println!(
                                "  rescanned     {} files, put off until now ({:.1} s)",
                                human_count(st.seen),
                                t.elapsed().as_secs_f64()
                            );
                            if st.edited + st.deleted > 0 {
                                owed.extend(paired.iter().copied());
                            }
                            show_totals(&index, folder, &status);
                            let mut sp = status.lock().unwrap();
                            sp.warnings.retain(|w| !w.starts_with(UNREACHABLE_WARNING));
                            sp.event(format!(
                                "отложенное сканирование сделано: {} файлов",
                                human_count(st.seen)
                            ));
                        }
                        // Still not there. It stays owed.
                        Err(e @ syncapp_core::index::Error::Unreachable(_)) => {
                            say_unreachable(&status, &e);
                        }
                        Err(e) => bail!("rescanning: {e}"),
                    }
                }
                Ok(changes) if !changes.is_empty() => {
                    let rescan = changes.needs_rescan;
                    let n = match changes.apply(&index, folder, &root, me.id()) {
                        Ok(n) => n,
                        // The folder, or its rules, cannot be read: a drive
                        // unplugged, a file held open. These changes are lost
                        // to the feed, so a full pass is owed — and nothing is
                        // concluded about the folder until it can be made.
                        Err(e @ syncapp_core::index::Error::Unreachable(_)) => {
                            rescan_deferred = true;
                            say_unreachable(&status, &e);
                            0
                        }
                        Err(e) => bail!("applying changes: {e}"),
                    };
                    // Not while a rescan is owed: the saved place would be past
                    // what was lost, and a restart would never look for it.
                    if !rescan_deferred {
                        index
                            .set_watch_position(folder, &watcher.position())
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                        status
                            .lock()
                            .unwrap()
                            .warnings
                            .retain(|w| !w.starts_with(UNREACHABLE_WARNING));
                    }
                    if n > 0 {
                        println!("  changed       {} entries updated", human_count(n));
                        owed.extend(paired.iter().copied());
                        show_totals(&index, folder, &status);
                        let mut st = status.lock().unwrap();
                        st.event(format!("{} изменений в папке", human_count(n)));
                        if rescan {
                            // Once is recovery; every poll is a broken feed
                            // burning the CPU. Either way it must be visible.
                            st.event("журнал потерян — полное пересканирование".to_string());
                            lost.push_back(Instant::now());
                            if lost.len() >= LOST_TOO_OFTEN
                                && !st.warnings.iter().any(|w| w == LOST_WARNING)
                            {
                                st.warnings.push(LOST_WARNING.to_string());
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    // A watcher that errors means local changes are invisible:
                    // this machine's edits reach nobody. A line in a terminal
                    // scrollback is not enough for that.
                    println!("  watcher       {e}");
                    let mut st = status.lock().unwrap();
                    st.event(format!("наблюдатель: {e}"));
                    let w = format!("{WATCHER_WARNING}{e} — локальные изменения НЕ отслеживаются");
                    if !st.warnings.contains(&w) {
                        st.warnings.push(w);
                    }
                }
            }
            let ms = t.elapsed().as_millis() as u64;
            {
                let mut st = status.lock().unwrap();
                st.watch_ms = ms;
                if ms > 2_000 {
                    st.event(format!(
                        "опрос наблюдателя занял {:.1} с — вероятно, хэширую большие файлы",
                        ms as f64 / 1000.0
                    ));
                }
            }
        }

        // 2. Discovery: learn addresses; a newly seen paired peer is owed.
        for (id, addr) in discovery.peers() {
            if !paired.contains(&id) {
                continue;
            }
            // A human typed this one — leave it alone. mDNS answers per
            // *device*, and a machine running two daemons advertises one of
            // them: the record then repoints the other folder's peer at the
            // wrong port every few seconds. Worse, an ephemeral port from some
            // short-lived `syncapp pair` run lingers in the cache and gets
            // dialled instead. Discovery is the convenience; a typed address is
            // a decision, and it outranks the guess.
            if pinned.contains(&id) {
                continue;
            }
            node.add_peer(id, addr);
            if addresses.insert(id, addr) != Some(addr) {
                println!("  peer          {} at {addr}", id.short());
                owed.insert(id);
                status.lock().unwrap().event(format!(
                    "{} найден в сети ({addr})",
                    peer_label(&names, &id)
                ));
            }
        }

        // 2a. Periodically re-prove the index against the disk.
        if last_sweep.elapsed() >= sweep_every {
            last_sweep = Instant::now();
            // Here as well as at the start: a daemon that runs for weeks let
            // the trash grow past its cap, 12 GB against 10.
            sweep_trash(&fs, &root);
            let before = index.count(folder).unwrap_or(0);
            match full_scan(&index, folder, &root, me.id()) {
                Ok(st) => {
                    // This was the full pass, whoever else was waiting for one.
                    if rescan_deferred && !paired.iter().any(|p| hub.is_active(p)) {
                        rescan_deferred = false;
                    }
                    if st.unreachable > 0 {
                        println!(
                            "  sweep         {} files could not be looked at; left as they were",
                            human_count(st.unreachable)
                        );
                    }
                    status
                        .lock()
                        .unwrap()
                        .warnings
                        .retain(|w| !w.starts_with(UNREACHABLE_WARNING));
                    let after = index.count(folder).unwrap_or(0);
                    if st.deleted > 0 || after != before {
                        println!("  swept         {} stale entries", human_count(st.deleted));
                        owed.extend(paired.iter().copied());
                        show_totals(&index, folder, &status);
                        let mut sp = status.lock().unwrap();
                        sp.event(format!(
                            "сверка с диском: убрано {} записей о несуществующих файлах",
                            human_count(st.deleted)
                        ));
                    }
                }
                Err(e @ syncapp_core::index::Error::Unreachable(_)) => {
                    say_unreachable(&status, &e);
                }
                Err(e) => println!("  sweep         {e}"),
            }
        }

        // 2b. A session that moves no frames for STALL is dead — the peer
        // restarted or the address changed under it. Abandon and re-owe.
        for peer in &paired {
            // Before the liveness check below, which skips idle peers: a link
            // that just went quiet has to be *seen* going quiet, or the panel
            // keeps showing the speed of a transfer that finished.
            let bytes = node.bytes_moved(peer).unwrap_or(0);
            rates
                .entry(*peer)
                .or_insert_with(|| Rate {
                    last: bytes,
                    at: Instant::now(),
                    bps: 0.0,
                    idle: true,
                })
                .sample(bytes, Instant::now());

            if !hub.is_active(peer) {
                progress.remove(peer);
                continue;
            }
            let t = hub.peer_totals(peer);
            let frames = t.frames_in + t.frames_out;
            // The live session, not the totals: "has it heard anything" is a
            // question about this conversation, not the peer's history.
            let deaf = hub.session_stats(peer).is_some_and(|s| s.frames_in == 0);
            let stall = if deaf { STALL_DEAF } else { STALL_BUSY };
            let entry = progress
                .entry(*peer)
                .or_insert((frames, bytes, Instant::now()));
            // Bytes count as progress only in quantity. Keep-alives and the
            // retransmissions of a connection going nowhere also move the
            // counter, and treating any change as life meant a session that had
            // genuinely died stayed "active" indefinitely — measured live at
            // twelve minutes and counting, with 236 write timeouts behind it and
            // not one frame in either direction. A real transfer moves this much
            // in a fraction of a second even on a slow link; an idle connection
            // needs hours.
            let moved_bytes = bytes.saturating_sub(entry.1) >= LIVE_BYTES
                // A new connection resets the counter, and that is a fact worth
                // treating as life rather than as silence.
                || bytes < entry.1;
            if frames > entry.0 || moved_bytes {
                *entry = (frames, bytes, Instant::now());
                strikes.remove(peer);
            } else if entry.2.elapsed() >= stall {
                hub.abandon(peer);
                let n = strikes.entry(*peer).and_modify(|n| *n += 1).or_insert(1);
                if *n >= 2 {
                    // Two silent sessions in a row: the connection itself is
                    // the likelier corpse. One was not enough to conclude that
                    // — a slow first handshake completes right as the first
                    // timeout fires, and axing the connection then discards
                    // the reply already in flight.
                    node.forget(*peer);
                }
                owed.insert(*peer);
                progress.remove(peer);
                println!(
                    "  stalled       {} — session abandoned, retrying",
                    peer.short()
                );
                status.lock().unwrap().event(format!(
                    "{}: сессия зависла без ответа, открываю новую",
                    peer_label(&names, peer)
                ));
                if deaf {
                    gone_quiet.insert(*peer, t.frames_in);
                    // The one case discovery may overrule a typed address: it
                    // has stopped answering and the peer is announcing another.
                    if pinned.contains(peer)
                        && let Some(old) = addresses.get(peer).copied()
                        && let Some(new) = moved_to(old, &discovery.announced(peer))
                    {
                        // Cached connections point at the old address.
                        node.forget(*peer);
                        node.add_peer(*peer, new);
                        addresses.insert(*peer, new);
                        strikes.remove(peer);
                        gone_quiet.remove(peer);
                        // The press went to the old address, and still stands.
                        if verify_after.is_some() {
                            requested.insert(*peer);
                        }
                        println!("  peer          {} moved {old} -> {new}", peer.short());
                        status.lock().unwrap().event(format!(
                            "{}: адрес {old} молчит, в сети он на {new} — перехожу туда",
                            peer_label(&names, peer)
                        ));
                    }
                }
            }
        }

        // 3. Open sessions to whoever is owed one and reachable.
        //
        // Unless this daemon is only here to listen: then debts are dropped
        // rather than acted on, and the folder waits for a peer to call.
        if a.listen_only {
            owed.retain(|p| requested.contains(p));
        }
        // ...unless the panel's button was pressed, which is a person saying
        // "now". One press owes every paired peer one session; the flag is
        // cleared here so it means once rather than from now on.
        {
            let mut st = status.lock().unwrap();
            // An address typed into the panel. Applied exactly like `--addr`,
            // because it is the same thing arriving later: discovery cannot
            // see the peer, so a human says where it is.
            if let Some((peer_hex, addr_text)) = st.set_addr.take()
                && let Some(id) = PeerId::from_hex(&peer_hex)
                && let Ok(addr) = addr_text.parse::<std::net::SocketAddr>()
                && paired.contains(&id)
            {
                node.add_peer(id, addr);
                addresses.insert(id, addr);
                pinned.insert(id);
                println!(
                    "  peer          {} at {addr} (задано через панель)",
                    id.short()
                );
                // A fresh address is only useful if something dials it.
                owed.insert(id);
            }
            // A held batch approved from the page. Looked up in what this
            // daemon reported rather than trusted from the request, and lifted
            // for exactly those files: the guard stays a brake against the
            // next accident.
            if let Some((peer_hex, batch)) = st.approve_deletions.take()
                && let Some(id) = PeerId::from_hex(&peer_hex)
                && let Some(pos) = st
                    .held
                    .iter()
                    .position(|h| h.peer_id == peer_hex && h.id == batch)
            {
                match hub.allow_deletions(id, batch) {
                    Some(n) => {
                        let alert = st.held.remove(pos);
                        println!(
                            "  approved      {} deletions from {} — the next session applies them",
                            human_count(n),
                            id.short()
                        );
                        st.event(format!(
                            "разрешено {} удалений от {} — применю при следующей синхронизации",
                            human_count(n),
                            alert.peer
                        ));
                        // Applied by a session, so one is asked for the way
                        // the button asks — which is what makes it happen on a
                        // daemon that only listens. Should the dial fail, the
                        // approval waits for the next session the peer opens.
                        st.pending = true;
                        st.verifying = true;
                        sync_scope = String::new();
                        verify_after = Some(String::new());
                        owed.insert(id);
                        requested.insert(id);
                    }
                    // The hub has moved on to a newer batch than the one on
                    // the screen; the banner is replaced with it on this same
                    // tick, and the person looks again.
                    None => st.event(
                        "разрешение не применено: список удалений изменился — посмотри его ещё раз",
                    ),
                }
            }
            // A check, not a sync: one summary each way, nothing moved. Dialled
            // straight rather than through `owed`: the dialer election below
            // only makes two syncs opened at once less likely, and a check
            // would gain nothing from waiting six seconds for that. It *can*
            // cross a sync the peer opens at the same instant — it did, every
            // time the button was pressed on both machines — and what keeps
            // the two apart is the hub, which names every conversation and
            // runs crossing ones one after the other. See `Hub::admit`.
            if st.audit_requested {
                st.audit_requested = false;
                let scope = std::mem::take(&mut st.requested_scope);
                drop(st);
                for id in paired.iter().filter(|p| addresses.contains_key(p)) {
                    if hub.is_active(id) {
                        continue;
                    }
                    match hub.audit_with_in(&node, *id, &scope) {
                        Ok(()) => {
                            audited_at.insert(*id, crate::panel::now_unix());
                        }
                        Err(e) => {
                            println!("  check         {} failed to start: {e}", id.short())
                        }
                    }
                }
                st = status.lock().unwrap();
            }
            // The search that says where: one level, one exchange, and the
            // page asks about the next level itself. Not logged as an event —
            // a search is several of these in a row, and the page shows its
            // own progress.
            if st.locate_requested {
                st.locate_requested = false;
                let scope = std::mem::take(&mut st.requested_scope);
                drop(st);
                for id in paired.iter().filter(|p| addresses.contains_key(p)) {
                    if hub.is_active(id) {
                        continue;
                    }
                    match hub.locate_with_in(&node, *id, &scope) {
                        Ok(()) => {
                            located_at.insert(*id, crate::panel::now_unix());
                        }
                        Err(e) => {
                            println!("  locate        {} failed to start: {e}", id.short())
                        }
                    }
                }
                st = status.lock().unwrap();
            }
            if st.sync_requested && !syncapp_core::walk::folder_is_there(&root) {
                st.sync_requested = false;
                st.requested_scope.clear();
                let text = format!(
                    "папки {} сейчас нет на месте — синхронизировать нечего",
                    root.display()
                );
                st.event(text.clone());
                st.sync_failed = Some((crate::panel::now_unix(), text));
            }
            if st.sync_requested {
                st.sync_requested = false;
                broke.clear();
                // Handed over in the same breath it is taken, so the page never
                // sees a moment where neither flag is set and reads it as done.
                st.pending = true;
                // "Готово — папки совпадают" used to be written by the page the
                // moment the session closed — a claim nothing checked, shown on
                // the same screen as a real check saying the opposite. The sync
                // is now followed by that same check, and the page holds its
                // verdict until the answer lands.
                st.verifying = true;
                // A sync aimed at one subfolder, which the dial below has to
                // know about. Kept beside the debt rather than inside it: the
                // debt is per peer and the scope is per request.
                sync_scope = std::mem::take(&mut st.requested_scope);
                verify_after = Some(sync_scope.clone());
                drop(st);
                owed.extend(paired.iter().copied());
                requested.extend(paired.iter().copied());
            }
        }
        owed.retain(|peer| {
            if !addresses.contains_key(peer) {
                return true; // still owed, not yet reachable
            }
            // Only one side dials, decided by comparing ids - the same answer
            // on both machines, with no negotiation. Two peers dialling at the
            // same instant produce two conversations for one peer pair, and a
            // hub keyed by peer used to feed both into one session: two
            // greetings, two interleaved reconciliations, and a state machine
            // waiting for a reply the other side already gave in the other
            // conversation. Measured live as both machines stuck in "waiting
            // for an answer" while frames flowed freely.
            //
            // The hub now keeps two such conversations apart by name, so this
            // is no longer what correctness rests on. It stays because it is
            // cheaper: one reconciliation instead of two run back to back.
            //
            // The larger id still dials after a grace period, or a peer whose
            // partner has nothing to send would wait forever.
            if me.id() > *peer {
                let waited = owed_since
                    .entry(*peer)
                    .or_insert_with(Instant::now)
                    .elapsed();
                if waited < DIAL_GRACE {
                    return true;
                }
            }
            // An active session is left to finish, and the debt stays. Starting
            // a fresh one here restarts reconciliation — and since the watcher
            // fires on every batch the session itself writes, a receiver would
            // replace its own download every poll and crawl instead of sync.
            if hub.is_active(peer) {
                return true;
            }
            match hub.sync_with_in(&node, *peer, &sync_scope) {
                Ok(()) => {
                    owed_since.remove(peer);
                    // The button meant one session, and this is it.
                    requested.remove(peer);
                    false
                }
                Err(e) => {
                    println!("  sync          {} failed to start: {e}", peer.short());
                    true
                }
            }
        });

        // 4. Answer everything that arrived.
        let t_net = Instant::now();
        match hub.pump(&node) {
            // Any frame at all means a peer is really there, which is what
            // `--once` needs before it is allowed to call silence success.
            Ok(n) if n > 0 => once_talked = true,
            Ok(_) => {}
            Err(e) => println!("  network       {e}"),
        }
        for (peer, why) in hub.drain_failures() {
            println!("  broke off     {}: {why}", peer.short());
            let text = broke_off(&peer_label(&names, &peer), &why);
            let mut st = status.lock().unwrap();
            st.event(text.clone());
            if verify_after.is_some() || verify_running {
                st.sync_failed = Some((crate::panel::now_unix(), text));
                broke.insert(peer);
            }
        }

        // 4a. The follow-up to a button sync: the check its "готово" used to
        // merely assert. Fired once the sync's sessions have all finished;
        // `verifying` cleared once the audit itself has answered, and the page
        // holds its verdict until then.
        if verify_running && hub.idle() {
            verify_running = false;
            status.lock().unwrap().verifying = false;
        }
        if verify_after.is_some() && requested.is_empty() && hub.idle() && !verify_running {
            let scope = verify_after.take().expect("just checked");
            let mut fired = false;
            let mut unanswered = Vec::new();
            for id in paired.iter().filter(|p| addresses.contains_key(p)) {
                if hub.is_active(id) || broke.contains(id) {
                    continue;
                }
                // A session that stalled deaf also leaves the hub idle, so
                // "finished" alone would read as "synced". Nothing moved, and
                // there is nobody to check it with.
                if gone_quiet.get(id) == Some(&hub.peer_totals(id).frames_in) {
                    unanswered.push(*id);
                    continue;
                }
                match hub.audit_with_in(&node, *id, &scope) {
                    Ok(()) => {
                        audited_at.insert(*id, crate::panel::now_unix());
                        fired = true;
                    }
                    Err(e) => println!("  verify        {} failed to start: {e}", id.short()),
                }
            }
            let mut st = status.lock().unwrap();
            for id in unanswered {
                let text = format!(
                    "{} не отвечает по адресу {} — синхронизация не прошла",
                    peer_label(&names, &id),
                    addresses[&id]
                );
                st.event(text.clone());
                st.sync_failed = Some((crate::panel::now_unix(), text));
            }
            if fired {
                st.event("синхронизация прошла — сверяю итог".to_string());
                verify_running = true;
            } else {
                // Nobody left to ask. The page falls back to reporting the
                // sync alone rather than waiting forever for a verdict.
                st.verifying = false;
            }
        }
        {
            let ms = t_net.elapsed().as_millis() as u64;
            let mut st = status.lock().unwrap();
            st.net_ms = ms;
            if ms > 2_000 {
                st.event(format!(
                    "обработка входящих заняла {:.1} с — пишу принятую пачку на диск",
                    ms as f64 / 1000.0
                ));
            }
        }
        for batch in hub.drain_held() {
            let peer_hex = batch.peer.to_hex();
            let label = peer_label(&names, &batch.peer);
            {
                let mut st = status.lock().unwrap();
                // A retry session re-detecting the batch already on the
                // screen: the same files, so the same banner, report and time.
                if st
                    .held
                    .iter()
                    .any(|h| h.peer_id == peer_hex && h.id == batch.id)
                {
                    continue;
                }
                println!();
                println!(
                    "  HELD          {} asked for deletions that look like an accident:",
                    batch.peer.short()
                );
                println!("                {}", batch.reason);
                println!(
                    "                Nothing was deleted. If this is intended, approve it on the"
                );
                println!("                panel — the button under the red banner — or re-run the");
                println!(
                    "                daemon with --force-deletions; otherwise check that peer's"
                );
                println!("                folder. Working out which files these are…");
                println!();
                let alert = crate::panel::HeldAlert {
                    peer: label.clone(),
                    peer_id: peer_hex,
                    reason: batch.reason.clone(),
                    deletions: batch.deletions,
                    at: crate::panel::now_unix(),
                    id: batch.id,
                    report: crate::panel::Report::Building,
                };
                // One banner per peer. A batch that has changed since — a
                // retry session found more files, or different ones — is the
                // same situation with a newer list, not a second thing to
                // approve.
                match st.held.iter_mut().find(|h| h.peer_id == alert.peer_id) {
                    Some(existing) => *existing = alert,
                    None => st.held.push(alert),
                }
            }
            crate::held::spawn(
                crate::held::Job {
                    index: Arc::clone(&index),
                    folder,
                    peer: batch.peer,
                    peer_label: label,
                    side: Side::Holding,
                    id: batch.id,
                    reason: batch.reason,
                    deletions: batch.deletions,
                    paths: batch.paths,
                    list_path: fstate.join(format!("held-from-{}.txt", batch.peer.short())),
                },
                report_tx.clone(),
            );
        }

        // Reports that have finished, each delivered to the banner or card it
        // was built for — if that batch is still the one on show.
        while let Ok(done) = report_rx.try_recv() {
            let state = match done.report {
                Ok(r) => {
                    crate::held::console(&done.peer, done.side, &r, done.list.as_deref());
                    crate::panel::Report::Ready {
                        report: Arc::new(r),
                        list: done.list,
                    }
                }
                Err(e) => {
                    println!(
                        "  held          report on {} failed: {e}",
                        done.peer.short()
                    );
                    crate::panel::Report::Failed(e)
                }
            };
            match done.side {
                Side::Holding => {
                    let mut st = status.lock().unwrap();
                    let peer_hex = done.peer.to_hex();
                    if let Some(alert) = st
                        .held
                        .iter_mut()
                        .find(|h| h.peer_id == peer_hex && h.id == done.id)
                    {
                        alert.report = state;
                    }
                }
                Side::Deleting => {
                    if let Some((id, slot)) = peer_reports.get_mut(&done.peer)
                        && *id == done.id
                    {
                        *slot = state;
                    }
                }
            }
        }

        // Deletions a session applied change the folder without the watcher
        // noticing anything — each file was tombstoned in the index before it
        // left the disk — so the counts on the panel kept the old figure until
        // something else moved. Seen on a test pair as "файлов 70" over a check
        // that had just counted 35. Counted once the sessions are done, and
        // outside the panel's lock: on a large folder a count is seconds.
        let applied: u64 = paired
            .iter()
            .map(|p| hub.peer_totals(p).deletions_applied)
            .sum();
        if applied != deletions_seen && hub.idle() {
            deletions_seen = applied;
            let files = index.count(folder).unwrap_or(0);
            let bytes = index.total_bytes(folder).unwrap_or(0);
            let tombstones = index.count_tombstones(folder).unwrap_or(0);
            let mut st = status.lock().unwrap();
            st.files = files;
            st.bytes = bytes;
            st.tombstones = tombstones;
        }

        // 5. Refresh what the panel shows.
        {
            let finished = hub.finished_peers();
            let mut st = status.lock().unwrap();
            st.state = if hub.idle() { "watching" } else { "syncing" }.into();
            // Read out before the peer list is rebuilt: the sentence each peer
            // gets compares the two folders, and this side's half of that
            // comparison lives in the very field being assigned.
            let (mine_files, mine_bytes) = (st.files, st.bytes);
            // Still owed a session someone asked for by hand.
            st.pending = !requested.is_empty();
            // The peer refused our deletions: said once in the event tail when
            // it first happens or the number changes, so it is not only a
            // line on a card that a glance can miss.
            for id in &paired {
                let totals = hub.peer_totals(id);
                let audit = totals.audit.clone();
                if last_audit.insert(*id, audit.clone()) != Some(audit.clone()) && audit.is_some() {
                    audited_at.insert(*id, crate::panel::now_unix());
                }
                let locate = totals.locate.clone();
                if last_locate.insert(*id, locate.clone()) != Some(locate.clone())
                    && locate.is_some()
                {
                    located_at.insert(*id, crate::panel::now_unix());
                }
                // The same two versions in conflict two syncs running is never
                // a person: a warning, with the paths, rather than a counter
                // that quietly grows every fifteen minutes. See
                // `syncapp_core::hub::repeated_conflicts`.
                if !totals.repeated_conflicts.is_empty() {
                    let shown: Vec<&str> = totals
                        .repeated_conflicts
                        .iter()
                        .take(5)
                        .map(String::as_str)
                        .collect();
                    let more = totals.repeated_conflicts.len().saturating_sub(shown.len());
                    let w = format!(
                        "один и тот же конфликт повторяется при каждой синхронизации — это ошибка \
                         syncapp (или файл, который не дают заменить), а не чья-то правка: {}{}",
                        shown.join(", "),
                        if more > 0 {
                            format!(" и ещё {more}")
                        } else {
                            String::new()
                        }
                    );
                    if !st.warnings.contains(&w) {
                        println!("  conflict      repeats every sync: {}", shown.join(", "));
                        st.warnings.push(w);
                    }
                }
                // Said once per batch, by its id. Keyed on whether a note was
                // present, it was said again on every sync: each new session
                // sends its deletions before the peer's answer comes back, and
                // for that moment the note is withdrawn — so the same eleven
                // thousand were announced every fifteen minutes, all day.
                if let Some(h) = &totals.peer_held
                    && told_held.insert(*id, h.id) != Some(h.id)
                {
                    st.event(format!(
                        "{}: придержал {} наших удалений как возможную аварию — \
                         разрешить их можно на его панели",
                        peer_label(&names, id),
                        human_count(h.deletions)
                    ));
                }
                // Which of our deletions those are, examined against our own
                // tombstones: moved here, or gone for good. Started once per
                // batch the peer names, off the loop like the other side's,
                // and kept while the note blinks out between sessions — the
                // same batch coming back is not worth examining twice.
                match &totals.peer_held {
                    Some(h) if peer_reports.get(id).map(|(b, _)| *b) != Some(h.id) => {
                        peer_reports.insert(*id, (h.id, crate::panel::Report::Building));
                        crate::held::spawn(
                            crate::held::Job {
                                index: Arc::clone(&index),
                                folder,
                                peer: *id,
                                peer_label: peer_label(&names, id),
                                side: Side::Deleting,
                                id: h.id,
                                reason: h.reason.clone(),
                                deletions: h.deletions,
                                paths: h.paths.as_ref().clone(),
                                list_path: fstate.join(format!("held-by-{}.txt", id.short())),
                            },
                            report_tx.clone(),
                        );
                    }
                    _ => {}
                }
            }
            st.peers = paired
                .iter()
                .map(|id| {
                    // Totals across every session with this peer, or the panel
                    // would zero out the moment a sync finished.
                    let stats = hub.peer_totals(id);
                    let active = hub.session_stats(id).is_some() && !finished.contains(id);
                    let waiting = progress
                        .get(id)
                        .map(|(_, _, at)| at.elapsed().as_secs())
                        .unwrap_or(0);
                    let activity = if !addresses.contains_key(id) {
                        "не найден в сети".to_string()
                    } else if !active && gone_quiet.get(id) == Some(&stats.frames_in) {
                        // Before the audit below: its verdict is about the last
                        // time they spoke, and this says that was not now.
                        "не отвечает".to_string()
                    } else if !active {
                        // "Synced" is a claim about two folders, and it was
                        // being made from one daemon's idleness. On a pair where
                        // one side keeps gaining files — a browser profile
                        // inside the folder will do it — the card read
                        // "синхронизирован" directly above a progress bar
                        // sitting at 94%.
                        //
                        // The peer's totals come from its last greeting, so this
                        // describes the last time the two spoke rather than this
                        // instant. Saying which way they disagree would be
                        // guessing at that age; saying *that* they disagree is
                        // what the numbers support.
                        // An audit compared the two folders outright; a count
                        // only ever compared two numbers. Prefer the answer that
                        // was actually asked for.
                        //
                        // This line used to say "синхронизирован" whenever the
                        // counts and totals matched — exactly the coincidence
                        // the audit exists to expose. It said it about a pair
                        // whose `.env` differed on the two machines in plain
                        // sight, while the check button above it reported that
                        // difference correctly. A cheap guess contradicting a
                        // real answer is worse than no line at all.
                        match stats.audit.as_ref() {
                            Some(a) if a.agree => "проверено: папки совпадают".to_string(),
                            Some(_) => "проверено: папки различаются".to_string(),
                            None if stats.frames_in == 0 => "связи ещё не было".to_string(),
                            None if stats.peer_files == 0 => {
                                "на связи, ещё не сверялись".to_string()
                            }
                            None if stats.peer_files == mine_files
                                && stats.peer_bytes == mine_bytes =>
                            {
                                "счётчики сходятся — точный ответ даёт «Проверить»".to_string()
                            }
                            None => "папки разошлись — нужна синхронизация".to_string(),
                        }
                    } else if waiting >= 5 {
                        format!("жду ответа уже {waiting} с")
                    } else if stats.remaining > 0 {
                        // Two different numbers were both called "осталось" on
                        // one card: this one, and the whole-folder gap below it.
                        // This one also *grows* until reconciliation has walked
                        // the folder, because it is what has been found so far
                        // rather than what is left — which is exactly what it
                        // looked like when someone watched it go 6 300 → 7 300
                        // in a second and asked what was going on.
                        if stats.recon_done {
                            format!("получаю файлы — осталось {}", human_count(stats.remaining))
                        } else {
                            format!(
                                "сверяю списки — нашёл {} расхождений, счёт продолжается",
                                human_count(stats.remaining)
                            )
                        }
                    } else {
                        "сверяю списки и отдаю файлы".to_string()
                    };
                    crate::panel::PeerView {
                        id: id.to_hex(),
                        name: names.get(id).cloned().unwrap_or_default(),
                        activity,
                        address: addresses.get(id).map(|a| a.to_string()),
                        syncing: active,
                        wanted: stats.wanted,
                        remaining: stats.remaining,
                        peer_files: stats.peer_files,
                        peer_bytes: stats.peer_bytes,
                        files_received: stats.files_received,
                        bytes_received: stats.bytes_received,
                        files_sent: stats.files_sent,
                        deletions_applied: stats.deletions_applied,
                        conflicts: stats.conflicts,
                        unsent: stats.unsent,
                        unsent_files: stats.unsent_paths.clone(),
                        blocked: stats.blocked,
                        blocked_files: stats.blocked_paths.clone(),
                        locate: stats.locate.as_ref().map(|l| crate::panel::LocateView {
                            scope: l.scope.clone(),
                            at: located_at.get(id).copied().unwrap_or(0),
                            same: l.same,
                            differing: l.differing.clone(),
                        }),
                        audit: stats.audit.as_ref().map(|a| crate::panel::AuditView {
                            scope: a.scope.clone(),
                            agree: a.agree,
                            ours_files: a.ours_files,
                            ours_bytes: a.ours_bytes,
                            theirs_files: a.theirs_files,
                            theirs_bytes: a.theirs_bytes,
                            at: audited_at.get(id).copied().unwrap_or(0),
                        }),
                        held_by_peer: stats.peer_held.as_ref().map(|h| {
                            crate::panel::PeerHoldView {
                                deletions: h.deletions,
                                reason: h.reason.clone(),
                                named: h.paths.len() as u64,
                                report: peer_reports
                                    .get(id)
                                    .filter(|(b, _)| *b == h.id)
                                    .map(|(_, r)| r.clone())
                                    .unwrap_or_default(),
                            }
                        }),
                        deletions_allowed: hub.allowed_deletions(id),
                        conflict_files: stats
                            .conflict_paths
                            .iter()
                            .map(|c| crate::panel::ConflictView {
                                path: c.path.clone(),
                                we_kept: c.we_kept,
                                set_aside: c.set_aside.clone(),
                            })
                            .collect(),
                        rate: rates.get(id).and_then(|r| r.per_second()),
                    }
                })
                .collect();
        }

        // 6. `--once`: leave when the job is done rather than keep watching.
        //
        // "Done" is deliberately conservative. Idle for an instant means very
        // little — reconciliation goes quiet between waves, and a peer writing a
        // large batch says nothing while it works. So it has to be idle, owe
        // nobody a session, and have moved no bytes, continuously, for
        // `ONCE_QUIET`. Anything still in flight resets the clock.
        if a.once {
            let quiet = hub.idle()
                && owed.is_empty()
                && paired.iter().all(|p| !hub.is_active(p))
                && paired.iter().all(|p| {
                    rates
                        .get(p)
                        .map(|r| r.per_second().is_none())
                        .unwrap_or(true)
                });
            if quiet {
                if once_quiet_since.is_none() {
                    once_quiet_since = Some(Instant::now());
                }
            } else {
                once_quiet_since = None;
            }

            if let Some(since) = once_quiet_since
                && since.elapsed() >= ONCE_QUIET
                && once_talked
            {
                let files = index.count(folder).unwrap_or(0);
                println!();
                println!(
                    "  done          {} files, {} — folders agree",
                    human_count(files),
                    syncapp_core::util::human_bytes(index.total_bytes(folder).unwrap_or(0))
                );
                return Ok(());
            }
            if started_at.elapsed() >= once_deadline {
                println!();
                if once_talked {
                    println!("  gave up       peer stopped answering; what arrived is on disk");
                } else {
                    println!(
                        "  gave up       no peer answered in {} s",
                        once_deadline.as_secs()
                    );
                }
                // Whatever did arrive is durable and recorded, so this is a
                // failure to finish rather than a failure that lost anything.
                std::process::exit(1);
            }
        }

        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A human-facing peer reference: the paired name when there is one, the
/// short id otherwise.
fn peer_label(names: &HashMap<PeerId, String>, id: &PeerId) -> String {
    match names.get(id) {
        Some(n) if !n.is_empty() => n.clone(),
        _ => id.short(),
    }
}

/// What the panel says about a session that ended in an error.
fn broke_off(peer: &str, why: &syncapp_core::session::Error) -> String {
    use syncapp_core::session::Error;
    match why {
        Error::Index(syncapp_core::index::Error::Unreachable(what)) => {
            format!("{peer}: синхронизация прервана — здесь сейчас не читается {what}")
        }
        Error::Peer(what) => {
            format!("{peer}: синхронизация прервана той стороной — {what}")
        }
        other => format!("{peer}: синхронизация прервана — {other}"),
    }
}

/// How the panel's warning about a folder that cannot be read begins; the
/// reason follows. Withdrawn by the first pass that succeeds.
const UNREACHABLE_WARNING: &str = "папка или её .syncignore сейчас не читается";

/// Says the folder is out of reach, once for as long as that lasts.
fn say_unreachable(status: &Mutex<crate::panel::Status>, e: &syncapp_core::index::Error) {
    let mut st = status.lock().unwrap();
    if st
        .warnings
        .iter()
        .any(|w| w.starts_with(UNREACHABLE_WARNING))
    {
        return;
    }
    println!("  folder        {e}");
    st.warnings.push(format!(
        "{UNREACHABLE_WARNING} ({e}). Ничего не удаляю и не записываю, жду, пока вернётся"
    ));
}

/// The whole folder against the index, under its current `.syncignore`. The
/// file is human-sized and read afresh each time, so rules edited mid-flight
/// take effect on the very next scan.
fn full_scan(
    index: &Index,
    folder: FolderId,
    root: &Path,
    device: PeerId,
) -> syncapp_core::index::Result<syncapp_core::scanner::ScanStats> {
    let rules = syncapp_core::ignore_rules::IgnoreRules::try_load(root).map_err(|e| {
        syncapp_core::index::Error::Unreachable(format!(
            "{}: {e}",
            syncapp_core::ignore_rules::IGNORE_FILE
        ))
    })?;
    Scanner::new(index, folder)
        .device(device)
        .rules(rules.map(std::sync::Arc::new))
        .scan_folder(root)
}

/// Puts the folder's size on the panel and returns the file count. Read before
/// the panel is locked: a pass over the index is no time to keep a page waiting.
fn show_totals(index: &Index, folder: FolderId, status: &Mutex<crate::panel::Status>) -> u64 {
    let t = index.totals(folder).unwrap_or_default();
    let mut st = status.lock().unwrap();
    st.files = t.files;
    st.bytes = t.bytes;
    st.tombstones = t.tombstones;
    t.files
}

/// Drops what the trash has kept long enough, or has no room for.
fn sweep_trash(fs: &RealFs, root: &Path) {
    if let Ok(st) = syncapp_core::safety::Trash::new(root).sweep(fs)
        && st.expired + st.over_cap > 0
    {
        println!(
            "  trash         {} expired entries removed",
            st.expired + st.over_cap
        );
    }
}
