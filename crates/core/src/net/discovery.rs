//! Finding peers on the LAN.
//!
//! Phase 0 settled that this is LAN-only, which deletes the hard part of
//! discovery outright: no rendezvous server, no NAT traversal, no relay. mDNS
//! is enough, it is what Bonjour and Avahi already run, and Windows 10 speaks
//! it natively.
//!
//! # What is advertised, and what is not
//!
//! The service record carries the device id and the port. **Nothing else** —
//! not a hostname, not a folder name, not a user name. Anything on the local
//! network can see these announcements, so they say only what is needed to
//! attempt a connection, and the connection then proves identity by key
//! (see [`super::tls`]).
//!
//! An advertised id is a claim, not proof. A device announcing someone else's
//! id achieves nothing: dialling it pins the certificate to that id, and it
//! cannot produce one.
//!
//! # Where multicast does not work
//!
//! Some networks block it, and "client isolation" on consumer access points
//! silently drops it. That is why [`super::quic::QuicNode::add_peer`] exists
//! and takes an address directly — manual configuration has to stay possible.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

use super::{Error, PeerId, Result};

const SERVICE: &str = "_syncapp._udp.local.";
const ID_KEY: &str = "id";

/// Bytes of the id used in the instance name.
///
/// A DNS label may not exceed 63 bytes and a full id is 64 hex characters —
/// one over, which makes the mDNS daemon panic rather than complain. The label
/// is only a name; identity comes from the TXT record and is then proved by the
/// TLS handshake, so a prefix is enough to keep instances distinct.
const LABEL_BYTES: usize = 8;

fn hex(id: &PeerId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn label(id: &PeerId) -> String {
    id.0[..LABEL_BYTES]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn unhex(s: &str) -> Option<PeerId> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(PeerId(out))
}

/// Announces this device and collects what others announce.
pub struct Discovery {
    daemon: ServiceDaemon,
    full_name: String,
    found: Arc<Mutex<HashMap<PeerId, SocketAddr>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Discovery {
    /// Starts advertising `id` on `port`, and browsing for others.
    pub fn start(id: PeerId, port: u16) -> Result<Self> {
        let daemon = ServiceDaemon::new().map_err(|e| Error::Io(e.to_string()))?;

        let instance = label(&id);
        let host = format!("{instance}.local.");
        let full_id = hex(&id);
        let props = [(ID_KEY, full_id.as_str())];

        let service = ServiceInfo::new(SERVICE, &instance, &host, (), port, &props[..])
            .map_err(|e| Error::Io(e.to_string()))?
            // Let the daemon fill in the addresses it can actually be reached
            // on rather than guessing at an interface.
            .enable_addr_auto();
        let full_name = service.get_fullname().to_string();
        daemon
            .register(service)
            .map_err(|e| Error::Io(e.to_string()))?;

        let browse = daemon
            .browse(SERVICE)
            .map_err(|e| Error::Io(e.to_string()))?;
        let found: Arc<Mutex<HashMap<PeerId, SocketAddr>>> = Arc::new(Mutex::new(HashMap::new()));
        let thread_found = Arc::clone(&found);
        // A removal announcement carries only the service name, and the name is
        // a truncated id, so the full one has to be remembered from when the
        // service resolved.
        let by_name: Arc<Mutex<HashMap<String, PeerId>>> = Arc::new(Mutex::new(HashMap::new()));
        let thread_by_name = Arc::clone(&by_name);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let me = id;

        let worker = std::thread::spawn(move || {
            use std::sync::atomic::Ordering;
            while !thread_stop.load(Ordering::Relaxed) {
                match browse.recv_timeout(std::time::Duration::from_millis(250)) {
                    Ok(ServiceEvent::ServiceResolved(info)) => {
                        let Some(peer) = info.get_property_val_str(ID_KEY).and_then(unhex) else {
                            continue;
                        };
                        // Our own announcement comes back to us; ignoring it
                        // here keeps every caller from having to.
                        if peer == me {
                            continue;
                        }
                        if let Some(addr) = info.get_addresses().iter().next() {
                            thread_by_name
                                .lock()
                                .unwrap()
                                .insert(info.get_fullname().to_string(), peer);
                            thread_found
                                .lock()
                                .unwrap()
                                .insert(peer, SocketAddr::new(*addr, info.get_port()));
                        }
                    }
                    Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                        if let Some(peer) = thread_by_name.lock().unwrap().remove(&fullname) {
                            thread_found.lock().unwrap().remove(&peer);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {} // a timeout, which is the normal quiet case
                }
            }
        });

        Ok(Self {
            daemon,
            full_name,
            found,
            stop,
            worker: Some(worker),
        })
    }

    /// Peers seen so far, with where to reach them.
    pub fn peers(&self) -> Vec<(PeerId, SocketAddr)> {
        let mut v: Vec<(PeerId, SocketAddr)> = self
            .found
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, *v))
            .collect();
        v.sort_by_key(|(id, _)| *id);
        v
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        // Unregistering is a courtesy to the rest of the network: without it,
        // peers keep the record until it expires.
        let _ = self.daemon.unregister(&self.full_name);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        let _ = self.daemon.shutdown();
    }
}
