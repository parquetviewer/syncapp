//! One-way local sync: make one folder match another.
//!
//! This is Phase 1's deliverable, and it is a real program rather than a test
//! harness on purpose. It exercises every part of the engine except the wire
//! protocol — scan both sides, diff, transfer, apply durably, update the index —
//! and when Phase 2 replaces "read from the source folder" with "read from a
//! peer", nothing underneath changes.

// The panel's status object has more fields than `json!` nests by default.
#![recursion_limit = "256"]

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};

use syncapp_core::index::{FolderId, Index};

mod daemon;
mod held;
mod pair;
mod panel;
mod ping;
use syncapp_core::scanner::{ScanStats, Scanner};
use syncapp_core::sync::{Executor, Op, PlanStats, plan};
use syncapp_core::util::{human_bytes, human_count};

/// The source and destination live in one index database as two folders, so
/// content addressing can see across both: a file that merely moved is found by
/// hash and never transferred.
const SRC: FolderId = 1;
const DST: FolderId = 2;

#[derive(Parser)]
#[command(name = "syncapp", version, about = "One-way local sync")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make the destination match the source.
    Sync(SyncArgs),
    /// Show what a sync would do, and change nothing.
    Plan(SyncArgs),
    /// Index a folder and report what is in it.
    Scan(ScanArgs),
    /// Advertise this device on the LAN, find others, and prove the link works.
    Peers(PeersArgs),
    /// Keep a folder in sync with paired peers, continuously.
    Daemon(daemon::DaemonArgs),
    /// Trust another device: wait to be asked, or ask with --with <id>.
    Pair(pair::PairArgs),
    /// One QUIC round trip to a known id and address, errors printed.
    Ping(ping::PingArgs),
}

#[derive(Args)]
struct PeersArgs {
    /// UDP port to listen on. 0 takes any free one, which is fine because the
    /// port is advertised rather than assumed.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Where the device key lives. Created on first run; the device id is
    /// derived from it, so keeping it keeps the identity.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// How long to keep looking.
    #[arg(long, default_value_t = 60)]
    seconds: u64,
    /// Send a hello to every peer found, and print what comes back. This is
    /// what separates "mDNS works" from "these two machines can actually talk".
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    ping: bool,
}

#[derive(Args)]
struct SyncArgs {
    #[arg(long)]
    from: PathBuf,
    #[arg(long)]
    to: PathBuf,
    /// Where the index lives. Kept outside both folders so it is never itself
    /// synced.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Files per durable batch: one device barrier and one index commit each.
    #[arg(long, default_value_t = 256)]
    batch: usize,
}

#[derive(Args)]
struct ScanArgs {
    #[arg(long)]
    path: PathBuf,
    #[arg(long)]
    state: Option<PathBuf>,
}

fn state_dir(explicit: &Option<PathBuf>) -> PathBuf {
    explicit
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("syncapp-state"))
}

fn open_index(dir: &Path) -> Result<Index> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    Index::open_default(&dir.join("index.redb")).map_err(|e| anyhow::anyhow!("opening index: {e}"))
}

fn scan_folder(index: &Index, folder: FolderId, root: &Path) -> Result<ScanStats> {
    let rules = syncapp_core::ignore_rules::IgnoreRules::try_load(root)
        .with_context(|| format!("reading .syncignore in {}", root.display()))?
        .map(std::sync::Arc::new);
    Scanner::new(index, folder)
        .rules(rules)
        .scan_folder(root)
        .map_err(|e| anyhow::anyhow!("scanning {}: {e}", root.display()))
}

fn report_scan(label: &str, root: &Path, st: &ScanStats, elapsed: f64) {
    println!(
        "  {label:<12} {}  {} files, {} hashed, {} unchanged  ({elapsed:.1} s)",
        root.display(),
        human_count(st.seen),
        human_count(st.hashed),
        human_count(st.unchanged),
    );
    if st.vanished > 0 {
        println!(
            "  {:<12} {} vanished mid-scan, which is routine on a live folder",
            "",
            human_count(st.vanished)
        );
    }
}

fn report_plan(p: &PlanStats) {
    println!();
    println!("  source        {} files", human_count(p.source_files));
    println!("  destination   {} files", human_count(p.dest_files));
    println!("  already equal {}", human_count(p.unchanged));
    println!(
        "  to transfer   {}  ({})",
        human_count(p.transfers),
        human_bytes(p.bytes_to_transfer)
    );
    println!(
        "  local copies  {}  ({} saved — the destination already had these bytes)",
        human_count(p.local_copies),
        human_bytes(p.bytes_saved)
    );
    println!("  to delete     {}", human_count(p.deletes));
}

fn prepare(a: &SyncArgs) -> Result<(Index, PlanStats, Vec<Op>)> {
    if !a.from.is_dir() {
        bail!("not a directory: {}", a.from.display());
    }
    std::fs::create_dir_all(&a.to).with_context(|| format!("creating {}", a.to.display()))?;

    let index = open_index(&state_dir(&a.state))?;

    println!("scanning");
    let t = Instant::now();
    let src = scan_folder(&index, SRC, &a.from)?;
    report_scan("source", &a.from, &src, t.elapsed().as_secs_f64());

    let t = Instant::now();
    let dst = scan_folder(&index, DST, &a.to)?;
    report_scan("destination", &a.to, &dst, t.elapsed().as_secs_f64());

    // Collected here rather than streamed because the executor consumes the
    // plan while writing into the very folder the plan describes; taking the
    // snapshot first keeps the two from tripping over each other.
    let mut ops = Vec::new();
    let stats = plan(&index, SRC, &index, DST, |op| {
        ops.push(op);
        Ok(())
    })
    .map_err(|e| anyhow::anyhow!("planning: {e}"))?;

    Ok((index, stats, ops))
}

/// Advertises, discovers, and optionally proves the link.
///
/// Discovery on a real network is the one thing that cannot be tested on a
/// single machine: multicast is usually not looped back to the host that sent
/// it. Two of these, on two machines, on one LAN, is the test.
fn run_peers(a: PeersArgs) -> Result<()> {
    use std::collections::HashSet;
    use syncapp_core::identity::Identity;
    use syncapp_core::net::discovery::Discovery;
    use syncapp_core::net::quic::QuicNode;
    use syncapp_core::net::{Message, Transport};

    let key_path = a
        .identity
        .unwrap_or_else(|| state_dir(&None).join("device.key"));
    let me = Identity::load_or_create(&key_path).map_err(|e| anyhow::anyhow!("device key: {e}"))?;

    // This command exists to meet strangers, so it opens the door deliberately.
    // A node serving a folder must not: the default is closed, and pairing is
    // what opens it.
    let node = QuicNode::bind_with_policy(
        &me,
        format!("0.0.0.0:{}", a.port).parse()?,
        syncapp_core::net::quic::PeerPolicy::open(),
    )
    .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let port = node.local_addr().port();

    println!("  this device   {}", me.id());
    println!("  key file      {}", key_path.display());
    println!("  listening     UDP {port}");
    println!();
    println!("  Run the same command on the other machine. Both must be on the");
    println!("  same network, and the first run may raise a firewall prompt for");
    println!("  UDP — allow it, or nothing will be seen in either direction.");
    println!();

    let discovery = Discovery::start(me.id(), port).map_err(|e| anyhow::anyhow!("mDNS: {e}"))?;

    let deadline = Instant::now() + std::time::Duration::from_secs(a.seconds);
    let mut greeted: HashSet<String> = HashSet::new();
    let mut announced: HashSet<String> = HashSet::new();

    while Instant::now() < deadline {
        for (id, addr) in discovery.peers() {
            let key = id.to_string();
            if announced.insert(key.clone()) {
                println!("  found         {id} at {addr}");
            }
            node.add_peer(id, addr);
            if a.ping && greeted.insert(key) {
                let hello = format!("hello from {}", me.id());
                match node.send(&id, Message::new(hello.into_bytes())) {
                    Ok(()) => println!("  sent hello    -> {id}"),
                    Err(e) => println!("  send failed   -> {id}: {e}"),
                }
            }
        }

        while let Some((from, msg)) = node.try_recv().unwrap_or(None) {
            println!(
                "  received      <- {from}: {}",
                String::from_utf8_lossy(&msg.payload)
            );
        }

        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    println!();
    if announced.is_empty() {
        println!("  no peers found in {}s.", a.seconds);
        println!();
        println!("  Multicast is the usual reason. Check that both machines are on");
        println!("  the same subnet, that the firewall allows UDP 5353 and this");
        println!("  program, and that the access point does not have client or AP");
        println!("  isolation enabled — that setting silently drops multicast.");
        println!();
        println!("  Discovery is a convenience, not a requirement: a peer address");
        println!("  can always be configured directly.");
    } else {
        println!("  found {} peer(s)", announced.len());
    }
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Daemon(a) => daemon::run(a),
        Cmd::Pair(a) => pair::run(a),
        Cmd::Ping(a) => ping::run(a),
        Cmd::Peers(a) => run_peers(a),
        Cmd::Scan(a) => {
            let index = open_index(&state_dir(&a.state))?;
            let t = Instant::now();
            let st = scan_folder(&index, SRC, &a.path)?;
            report_scan("scanned", &a.path, &st, t.elapsed().as_secs_f64());
            println!(
                "  indexed       {} entries",
                human_count(index.count(SRC).map_err(|e| anyhow::anyhow!("{e}"))?)
            );
            Ok(())
        }

        Cmd::Plan(a) => {
            let (_index, stats, _ops) = prepare(&a)?;
            report_plan(&stats);
            println!();
            if stats.is_empty() {
                println!("  nothing to do");
            } else {
                println!(
                    "  {} operations — run `sync` to carry them out",
                    human_count(stats.total_ops())
                );
            }
            Ok(())
        }

        Cmd::Sync(a) => {
            let (index, stats, ops) = prepare(&a)?;
            report_plan(&stats);

            if stats.is_empty() {
                println!();
                println!("  nothing to do");
                return Ok(());
            }

            println!();
            println!("applying");
            let fs = syncapp_core::fs::RealFs::new();
            let t = Instant::now();
            let exec = Executor::new(&fs, &a.from, &a.to, &index, DST).batch(a.batch);
            let st = exec
                .run(ops)
                .map_err(|e| anyhow::anyhow!("applying: {e}"))?;
            let secs = t.elapsed().as_secs_f64();

            println!(
                "  wrote         {} files, {}  ({secs:.1} s, {:.0} files/sec)",
                human_count(st.written),
                human_bytes(st.bytes_written),
                st.written as f64 / secs.max(1e-9)
            );
            println!("  deleted       {}", human_count(st.deleted));
            if st.vanished > 0 {
                println!(
                    "  vanished      {} source files disappeared before they could be read",
                    human_count(st.vanished)
                );
            }
            println!();
            println!("  done — the destination matches the source");
            Ok(())
        }
    }
}
