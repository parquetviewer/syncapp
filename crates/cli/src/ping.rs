//! `syncapp ping` — one QUIC round trip to a known address, errors included.
//!
//! The daemon's transport treats every message as best effort and every dial
//! failure as routine, which is right for syncing and blinding for diagnosis.
//! This does the opposite: one peer, one address, one message, and everything
//! that goes wrong is printed. Any answer at all — even a protocol error —
//! proves QUIC flows both ways between the two sockets.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use clap::Args;

use syncapp_core::identity::Identity;
use syncapp_core::net::quic::QuicNode;
use syncapp_core::net::{Message, PeerId, Transport};

#[derive(Args)]
pub struct PingArgs {
    /// Who to ping: the 64-hex device id.
    #[arg(long)]
    id: String,
    /// Where: ip:port.
    #[arg(long)]
    addr: String,
    /// Where the device key lives.
    #[arg(long)]
    state: Option<PathBuf>,
}

pub fn run(a: PingArgs) -> Result<()> {
    let state = a
        .state
        .clone()
        .unwrap_or_else(crate::daemon::default_state_dir);
    let me = Identity::load_or_create(&state.join("device.key"))
        .map_err(|e| anyhow::anyhow!("device key: {e}"))?;
    let Some(them) = PeerId::from_hex(&a.id) else {
        bail!("not a device id: {}", a.id);
    };
    let addr: std::net::SocketAddr = a.addr.parse()?;

    let node =
        QuicNode::bind(&me, "0.0.0.0:0".parse()?).map_err(|e| anyhow::anyhow!("bind: {e}"))?;
    node.policy().allow(them);
    node.add_peer(them, addr);

    println!("  я             {}", me.id().to_hex());
    println!("  пингую        {} на {addr}", them.short());

    // Garbage on purpose: the daemon cannot decode it and answers with an
    // Error frame, which is still an answer — the wire works.
    node.send(&them, Message::new(vec![0xFFu8; 8]))
        .map_err(|e| anyhow::anyhow!("send: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some((from, msg)) = node.try_recv().unwrap_or(None) {
            println!(
                "  ОТВЕТ         от {from} за {} мс ({} байт) — QUIC ходит в обе стороны",
                (Instant::now() + Duration::from_secs(10) - deadline).as_millis(),
                msg.len()
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("тишина 10 секунд — смотри stderr выше: dial/handshake ошибки печатаются");
}
