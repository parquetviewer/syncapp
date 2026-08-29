//! `syncapp pair` — the two halves of the pairing conversation.
//!
//! One machine waits (`syncapp pair`), the other asks (`syncapp pair --with
//! <id>`). The id travels out of band — read off the other machine's screen —
//! and everything cryptographic rides on it: the asker pins the id it dials,
//! the waiter reads the asker's id off the TLS certificate, and the human on
//! the waiting side says yes or no. The names in the messages are cosmetic;
//! the ids that get stored are authenticated by the connection.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use clap::Args;

use syncapp_core::identity::Identity;
use syncapp_core::net::discovery::Discovery;
use syncapp_core::net::quic::{PeerPolicy, QuicNode};
use syncapp_core::net::{PeerId, Transport};
use syncapp_core::pairing::{PairMsg, PeerStore, decode, device_name, encode};

#[derive(Args)]
pub struct PairArgs {
    /// Ask the device with this id (64 hex chars, printed by `syncapp pair`
    /// on the other machine). Without it, this side waits to be asked.
    #[arg(long)]
    with: Option<String>,
    /// Where the device key and peer list live.
    #[arg(long)]
    state: Option<PathBuf>,
    /// How long to wait before giving up.
    #[arg(long, default_value_t = 120)]
    seconds: u64,
}

pub fn run(a: PairArgs) -> Result<()> {
    let state = a
        .state
        .clone()
        .unwrap_or_else(crate::daemon::default_state_dir);
    std::fs::create_dir_all(&state)?;
    let me = Identity::load_or_create(&state.join("device.key"))
        .map_err(|e| anyhow::anyhow!("device key: {e}"))?;
    let store = PeerStore::new(&state);

    // Pairing is the one job that must talk to strangers, so the door is open
    // for exactly as long as this command runs. The daemon never does this.
    let node = QuicNode::bind_with_policy(&me, "0.0.0.0:0".parse()?, PeerPolicy::open())
        .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let discovery = Discovery::start(me.id(), node.local_addr().port())
        .map_err(|e| anyhow::anyhow!("mDNS: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(a.seconds);

    match &a.with {
        Some(hex) => ask(hex, &me, &node, &discovery, &store, deadline),
        None => wait(&me, &node, &store, deadline),
    }
}

/// The asking side: find them, ask, wait for the human on the other end.
fn ask(
    hex: &str,
    me: &Identity,
    node: &QuicNode,
    discovery: &Discovery,
    store: &PeerStore,
    deadline: Instant,
) -> Result<()> {
    let Some(them) = PeerId::from_hex(hex) else {
        bail!("not a device id (need 64 hex chars): {hex}");
    };
    println!("  this device   {}", me.id().to_hex());
    println!("  looking for   {} on the LAN...", them.short());

    let mut asked = false;
    while Instant::now() < deadline {
        if !asked && let Some((_, addr)) = discovery.peers().into_iter().find(|(id, _)| *id == them)
        {
            node.add_peer(them, addr);
            let msg = encode(&PairMsg::Request {
                name: device_name(),
            })
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            node.send(&them, syncapp_core::net::Message::new(msg))
                .map_err(|e| anyhow::anyhow!("sending: {e}"))?;
            println!("  found at      {addr}, asking — confirm on the other machine");
            asked = true;
        }

        while let Some((from, msg)) = node.try_recv().unwrap_or(None) {
            // Only the device we dialled has anything to say to us here.
            if from != them {
                continue;
            }
            match decode(&msg.payload) {
                Ok(PairMsg::Accept { name }) => {
                    store.add(them, &name).map_err(|e| anyhow::anyhow!("{e}"))?;
                    println!("  paired with   {} ({name})", them.to_hex());
                    println!("  recorded in   {}", store.path().display());
                    return Ok(());
                }
                Ok(PairMsg::Reject) => bail!("the other machine said no"),
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!(
        "no answer in time — is `syncapp pair` running on the other machine, \
         and are both on the same network?"
    );
}

/// The waiting side: print the id to read out, and put the decision to a human.
fn wait(me: &Identity, node: &QuicNode, store: &PeerStore, deadline: Instant) -> Result<()> {
    println!("  this device   {}", me.id().to_hex());
    println!();
    println!("  On the other machine, run:");
    println!("    syncapp pair --with {}", me.id().to_hex());
    println!();
    println!("  waiting...");

    while Instant::now() < deadline {
        while let Some((from, msg)) = node.try_recv().unwrap_or(None) {
            let Ok(PairMsg::Request { name }) = decode(&msg.payload) else {
                continue;
            };
            // `from` is off the certificate — the payload could not lie about
            // it if it tried, which is why storing it is sound.
            println!();
            println!("  \"{name}\" wants to pair.");
            println!("  its id        {}", from.to_hex());
            print!("  accept? [y/N] ");
            std::io::stdout().flush()?;

            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            let yes = matches!(answer.trim(), "y" | "Y" | "yes");

            let reply = if yes {
                PairMsg::Accept {
                    name: device_name(),
                }
            } else {
                PairMsg::Reject
            };
            let bytes = encode(&reply).map_err(|e| anyhow::anyhow!("{e}"))?;
            let _ = node.send(&from, syncapp_core::net::Message::new(bytes));

            if yes {
                store.add(from, &name).map_err(|e| anyhow::anyhow!("{e}"))?;
                println!("  paired with   {} ({name})", from.to_hex());
                println!("  recorded in   {}", store.path().display());
                return Ok(());
            }
            println!("  declined; still waiting for others...");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    bail!("nobody asked in time");
}
