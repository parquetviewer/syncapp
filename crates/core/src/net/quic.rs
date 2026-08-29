//! QUIC over the LAN, behind the synchronous [`Transport`] trait.
//!
//! # Why QUIC, on a LAN, where there is no NAT to punch
//!
//! Not for the traversal — Phase 0 settled that this is LAN-only. For the
//! multiplexing. A sync of 1.67M mostly-tiny files is hundreds of concurrent
//! transfers, and on TCP a single lost packet stalls all of them behind it.
//! QUIC streams are independent. TLS 1.3 comes with it rather than bolted on,
//! and connection migration means a laptop moving between access points does
//! not restart a 69 GiB transfer.
//!
//! # Async stays inside
//!
//! `quinn` is async and nothing else in this crate is. Rather than spread a
//! runtime through the engine, this owns one on a private thread and bridges it
//! with channels — which is exactly what the message-oriented, synchronous
//! `Transport` trait was shaped for back in milestone 1.
//!
//! # One stream per message
//!
//! QUIC datagrams cap out around the path MTU and a bundle is four megabytes,
//! so each message is its own unidirectional stream: open, write, finish. That
//! also gives independent delivery for free, which is the reason for choosing
//! QUIC in the first place.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::tls::{AnyKnownPeer, PinnedPeer, peer_id_from_cert};
use super::{Error, Message, PeerId, Result, Transport};
use crate::identity::Identity;

/// Largest message accepted from a peer.
///
/// A bundle targets 4 MiB; this leaves room above that while refusing to let a
/// peer allocate arbitrary memory here by claiming a huge length.
pub const MAX_MESSAGE: usize = 64 * 1024 * 1024;

const ALPN: &[u8] = b"syncapp/1";

fn io<E: std::fmt::Display>(e: E) -> Error {
    Error::Io(e.to_string())
}

/// A self-signed certificate carrying this device's ed25519 key.
///
/// There is no authority and no hostname that means anything; the certificate
/// exists to get the key into the TLS handshake, where the peer checks that it
/// hashes to the id being dialled.
fn self_signed(identity: &Identity) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let pkcs8 = identity.to_pkcs8().map_err(io)?;
    let key_der = PrivatePkcs8KeyDer::from(pkcs8.clone());
    let key_pair =
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &rcgen::PKCS_ED25519).map_err(io)?;

    let params = rcgen::CertificateParams::new(vec!["syncapp".to_string()]).map_err(io)?;
    let cert = params.self_signed(&key_pair).map_err(io)?;

    Ok((
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    ))
}

/// Keep-alives every 5 s, death after 20 quiet ones.
///
/// The two settings separate "busy" from "dead" at the transport level: a peer
/// whose daemon is blocked writing a batch still answers QUIC pings from its
/// network thread, so its connection stays visibly alive — while a peer that
/// rebooted stops answering and the connection errors out in seconds instead
/// of lingering as a cached corpse that swallows frames.
/// How long a dial may take before it is abandoned.
///
/// Inside the ten seconds the session layer waits before retrying, so attempts
/// succeed each other instead of accumulating. Enforced around the handshake
/// rather than by the idle timeout below — see there for why the two had to be
/// separated.
pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

fn transport() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    // Thirty seconds, and deliberately not the eight that bound a dial.
    //
    // These were the same number once, and a saturated link showed why they
    // cannot be. Reconciling 1.7 million paths queues hundreds of megabytes of
    // frames; a keep-alive then waits behind all of it, arrives well past eight
    // seconds, and the connection is declared dead while it is in fact working
    // as hard as the link allows. Measured live: 236 write timeouts and a
    // session that never reached its first `Want`.
    //
    // A dial that hangs is now bounded by `DIAL_TIMEOUT` where the dial
    // happens, which is the only place that ever needed the short one.
    t.max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
        30_000,
    ))));
    Arc::new(t)
}

fn server_config(identity: &Identity) -> Result<ServerConfig> {
    let (cert, key) = self_signed(identity)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io)?
    // Mutual authentication: the dialling side has to present a certificate
    // too, or the server would have no idea who it is talking to.
    .with_client_cert_verifier(Arc::new(AnyKnownPeer::new()))
    .with_single_cert(vec![cert], key)
    .map_err(io)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(io)?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic));
    cfg.transport_config(transport());
    Ok(cfg)
}

fn client_config(identity: &Identity, expect: PeerId) -> Result<ClientConfig> {
    let (cert, key) = self_signed(identity)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(io)?
    .dangerous()
    // "Dangerous" because it replaces the web PKI, which is exactly the point:
    // there is no authority here, and the id *is* the key.
    .with_custom_certificate_verifier(Arc::new(PinnedPeer::new(expect)))
    .with_client_auth_cert(vec![cert], key)
    .map_err(io)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(io)?;
    let mut cfg = ClientConfig::new(Arc::new(quic));
    cfg.transport_config(transport());
    Ok(cfg)
}

enum Cmd {
    Send {
        to: PeerId,
        addr: SocketAddr,
        msg: Message,
    },
    /// Drop the cached connection to a peer, so the next send dials fresh.
    Forget(PeerId),
    Shutdown,
}

/// Who is allowed to connect.
///
/// The TLS layer proves *who* a peer is; it says nothing about whether we want
/// to talk to them. Without this, anything on the LAN can open a connection —
/// it cannot impersonate a known device, but it can arrive as a stranger, and
/// once the protocol above starts serving files that is enough to read a folder.
///
/// Closed by default, deliberately. A default that has to be tightened is one
/// that ships untightened.
#[derive(Clone)]
pub struct PeerPolicy {
    allowed: Arc<Mutex<std::collections::HashSet<PeerId>>>,
    open: Arc<std::sync::atomic::AtomicBool>,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self::closed()
    }
}

impl PeerPolicy {
    /// Only paired devices may connect.
    pub fn closed() -> Self {
        Self {
            allowed: Arc::new(Mutex::new(std::collections::HashSet::new())),
            open: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Anyone may connect.
    ///
    /// For pairing, and for tools like `syncapp peers` whose entire job is to
    /// meet strangers. Never a sensible default for a node serving a folder.
    pub fn open() -> Self {
        let p = Self::closed();
        p.open.store(true, std::sync::atomic::Ordering::Relaxed);
        p
    }

    pub fn allow(&self, id: PeerId) {
        self.allowed.lock().unwrap().insert(id);
    }

    pub fn deny(&self, id: PeerId) {
        self.allowed.lock().unwrap().remove(&id);
    }

    pub fn is_open(&self) -> bool {
        self.open.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn permits(&self, id: &PeerId) -> bool {
        self.is_open() || self.allowed.lock().unwrap().contains(id)
    }

    pub fn allowed_peers(&self) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self.allowed.lock().unwrap().iter().copied().collect();
        v.sort();
        v
    }
}

/// A QUIC endpoint that speaks the synchronous [`Transport`] trait.
pub struct QuicNode {
    id: PeerId,
    addr: SocketAddr,
    /// `Mutex` because `Transport` is `Sync` and a `Receiver` is not.
    inbox: Mutex<std::sync::mpsc::Receiver<(PeerId, Message)>>,
    cmds: tokio::sync::mpsc::UnboundedSender<Cmd>,
    known: Arc<Mutex<HashMap<PeerId, SocketAddr>>>,
    policy: PeerPolicy,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// The same connections the worker caches, reachable from outside it.
    ///
    /// A second map rather than sharing the worker's: that one is behind a
    /// `tokio::sync::Mutex` and can only be taken from async code, while the
    /// caller that needs this is the daemon's synchronous loop. A
    /// `quinn::Connection` is an `Arc` inside, so the clone is a pointer, and
    /// `stats()` is synchronous.
    live: Arc<Mutex<HashMap<PeerId, quinn::Connection>>>,
}

/// Says goodbye on behalf of a [`QuicNode`], from anywhere.
///
/// The peer otherwise learns nothing until its idle timeout expires — thirty
/// seconds of waiting on a machine that has already been switched off. A close
/// frame costs one packet and turns that into an immediate answer.
#[derive(Clone)]
pub struct Goodbye {
    live: Arc<Mutex<HashMap<PeerId, quinn::Connection>>>,
}

impl Goodbye {
    /// Closes every open connection with a reason the peer can read in its log.
    ///
    /// Best effort by construction: `close` only queues the frame, so the
    /// caller should give the endpoint a moment before the process ends. Not
    /// giving it one loses the courtesy and nothing else.
    pub fn send(&self, reason: &[u8]) {
        let Ok(live) = self.live.lock() else { return };
        for conn in live.values() {
            conn.close(0u32.into(), reason);
        }
    }
}

impl QuicNode {
    /// Binds an endpoint that accepts only paired devices.
    ///
    /// `bind` of port 0 takes any free port, which is what the tests want and
    /// what mDNS discovery will advertise.
    pub fn bind(identity: &Identity, bind: SocketAddr) -> Result<Self> {
        Self::bind_with_policy(identity, bind, PeerPolicy::closed())
    }

    /// Binds with an explicit policy.
    pub fn bind_with_policy(
        identity: &Identity,
        bind: SocketAddr,
        policy: PeerPolicy,
    ) -> Result<Self> {
        let id = identity.id();
        let server = server_config(identity)?;
        let secret = identity.secret_bytes();

        let (inbox_tx, inbox_rx) = std::sync::mpsc::channel::<(PeerId, Message)>();
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<SocketAddr>>();
        let known: Arc<Mutex<HashMap<PeerId, SocketAddr>>> = Arc::new(Mutex::new(HashMap::new()));
        let thread_known = Arc::clone(&known);
        let thread_policy = policy.clone();
        let live: Arc<Mutex<HashMap<PeerId, quinn::Connection>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let thread_live = Arc::clone(&live);

        let worker = std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(io(e)));
                    return;
                }
            };

            rt.block_on(async move {
                let endpoint = match Endpoint::server(server, bind) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = ready_tx.send(Err(io(e)));
                        return;
                    }
                };
                // Outbound dials leave from their own ephemeral socket, never
                // from the listening one. Two daemons on fixed ports dialling
                // each other simultaneously otherwise share one *mirrored*
                // four-tuple — 22334↔22334 in both directions — and the two
                // QUIC handshakes garble each other: measured live as raw UDP
                // passing while neither daemon could complete a connection,
                // and both converging the moment only one side dialled.
                let dialer = match Endpoint::client("0.0.0.0:0".parse().unwrap()) {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = ready_tx.send(Err(io(e)));
                        return;
                    }
                };
                let local = match endpoint.local_addr() {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = ready_tx.send(Err(io(e)));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(local));

                let identity = Identity::from_bytes(&secret);
                // One connection per peer, reused: a handshake per message
                // would put the round trips straight back that bundling exists
                // to remove.
                let conns: Arc<tokio::sync::Mutex<HashMap<PeerId, quinn::Connection>>> =
                    Arc::new(tokio::sync::Mutex::new(HashMap::new()));
                let live = thread_live;
                // Peers with a dial already in flight.
                //
                // Every message to an unconnected peer used to start its own
                // handshake, and the session layer retries every ten seconds
                // while a failed handshake takes twenty to give up - so dials
                // to one peer piled up faster than they expired, several always
                // racing, and the endpoint stopped completing any of them.
                // Measured live: `ping` reached the peer in 55 ms while the
                // daemon's own dialer, on the same machine at the same second,
                // timed out against the same address.
                //
                // One dial at a time per peer. The transport promises best
                // effort, so a message that arrives mid-dial is dropped rather
                // than queued: the session that sent it is disposable and the
                // next one re-derives what it needs.
                let dialing: Arc<tokio::sync::Mutex<std::collections::HashSet<PeerId>>> =
                    Arc::new(tokio::sync::Mutex::new(std::collections::HashSet::new()));

                loop {
                    tokio::select! {
                        incoming = endpoint.accept() => {
                            let Some(incoming) = incoming else { break };
                            let tx = inbox_tx.clone();
                            let known = Arc::clone(&thread_known);
                            let policy = thread_policy.clone();
                            let conns = Arc::clone(&conns);
                            let live = Arc::clone(&live);
                            tokio::spawn(async move {
                                if let Ok(conn) = incoming.await
                                    && let Some(peer) = peer_of(&conn)
                                {
                                    // Authorisation, before a single byte of
                                    // protocol. TLS proved who they are; this
                                    // decides whether we wanted to hear from
                                    // them, and a stranger is dropped here
                                    // rather than after it has asked for a file.
                                    if !policy.permits(&peer) {
                                        conn.close(1u32.into(), b"not paired");
                                        return;
                                    }
                                    // The connection's source address is *not*
                                    // recorded as a place to dial. It used to
                                    // be, and it used to be right: source port
                                    // and listening port were the same socket.
                                    // Outbound dials now leave from their own
                                    // ephemeral socket, so an incoming
                                    // connection's source is a client-only
                                    // port that accepts nothing — recording it
                                    // overwrote the peer's real, dialable
                                    // address with a black hole, and the next
                                    // dial timed out against it. Measured
                                    // live: "handshake 10.0.0.5:51979
                                    // timed out", 51979 being the peer's
                                    // dialer. Replies ride the cached
                                    // connection below; dialling stays with
                                    // the address book. The source is recorded
                                    // only when the book holds nothing at all:
                                    // send() refuses peers without an entry,
                                    // and a responder that learned its caller
                                    // from the wire alone must still be able
                                    // to queue replies.
                                    known
                                        .lock()
                                        .unwrap()
                                        .entry(peer)
                                        .or_insert(conn.remote_address());
                                    //
                                    // The incoming connection goes into the
                                    // send cache too. Replies used to *dial the
                                    // address book* instead of answering over
                                    // the connection the request arrived on —
                                    // and a machine with several adapters (VPN,
                                    // WSL) advertises them all over mDNS, so
                                    // the peer's book may hold an unreachable
                                    // one. Both ends then sat in "waiting for
                                    // an answer": each could receive, neither
                                    // could reply. The live connection is the
                                    // one address that is *proven* to work.
                                    conns.lock().await.insert(peer, conn.clone());
                                    if let Ok(mut l) = live.lock() {
                                        l.insert(peer, conn.clone());
                                    }
                                    read_loop(conn, peer, tx).await;
                                }
                            });
                        }

                        cmd = cmd_rx.recv() => {
                            match cmd {
                                None | Some(Cmd::Shutdown) => break,
                                Some(Cmd::Forget(peer)) => {
                                    if let Ok(mut l) = live.lock() {
                                        l.remove(&peer);
                                    }
                                    if let Some(c) = conns.lock().await.remove(&peer) {
                                        c.close(0u32.into(), b"stalled");
                                    }
                                }
                                Some(Cmd::Send { to, addr, msg }) => {
                                    let endpoint = dialer.clone();
                                    let conns = Arc::clone(&conns);
                                    let dialing = Arc::clone(&dialing);
                                    let live = Arc::clone(&live);
                                    let tx = inbox_tx.clone();
                                    let cfg = client_config(&identity, to);
                                    tokio::spawn(async move {
                                        let Ok(cfg) = cfg else { return };
                                        // The lock is taken twice, briefly, and
                                        // never across the handshake. Holding it
                                        // over `connecting.await` deadlocked two
                                        // daemons dialling each other: each held
                                        // its own map for the length of a dial,
                                        // the peer's accepted connection blocked
                                        // on that same map before `read_loop`
                                        // could start, so neither side ever read
                                        // an incoming frame and both dials timed
                                        // out against a peer that was listening
                                        // perfectly well. Measured live as both
                                        // machines deaf while raw UDP flowed.
                                        let existing = {
                                            let map = conns.lock().await;
                                            map.get(&to)
                                                .filter(|c| c.close_reason().is_none())
                                                .cloned()
                                        };
                                        let conn = match existing {
                                            Some(c) => c,
                                            None => {
                                                if !dialing.lock().await.insert(to) {
                                                    // Someone is already dialling. Wait for
                                                    // their connection rather than starting a
                                                    // second one — and rather than dropping
                                                    // this message, which cost eleven of the
                                                    // first fifty frames of every session.
                                                    let mut waited = 0u32;
                                                    loop {
                                                        tokio::time::sleep(
                                                            std::time::Duration::from_millis(50),
                                                        )
                                                        .await;
                                                        waited += 1;
                                                        let ready = {
                                                            let map = conns.lock().await;
                                                            map.get(&to)
                                                                .filter(|c| {
                                                                    c.close_reason().is_none()
                                                                })
                                                                .cloned()
                                                        };
                                                        if let Some(c) = ready {
                                                            if let Err(e) =
                                                                write_message(&c, &msg).await
                                                            {
                                                                eprintln!("quic: write to {to}: {e}");
                                                            }
                                                            return;
                                                        }
                                                        // The dial finished without a
                                                        // connection, or is hopeless.
                                                        if waited > 200
                                                            || !dialing.lock().await.contains(&to)
                                                        {
                                                            return;
                                                        }
                                                    }
                                                }
                                                let _guard = DialGuard {
                                                    peer: to,
                                                    set: Arc::clone(&dialing),
                                                };
                                                    // Failures here are loud on purpose: a
                                                    // swallowed dial error cost a day of
                                                    // guessing which side of a LAN was broken.
                                                    let connecting = match endpoint
                                                        .connect_with(cfg, addr, "syncapp")
                                                    {
                                                        Ok(c) => c,
                                                        Err(e) => {
                                                            eprintln!("quic: dial {addr}: {e}");
                                                            return;
                                                        }
                                                    };
                                                    // Bounded here rather than by the
                                                    // connection's idle timeout, which now
                                                    // has to be generous enough for a
                                                    // saturated link to keep a working
                                                    // connection alive.
                                                    let c = match tokio::time::timeout(
                                                        DIAL_TIMEOUT,
                                                        connecting,
                                                    )
                                                    .await
                                                    {
                                                        Ok(Ok(c)) => c,
                                                        Ok(Err(e)) => {
                                                            eprintln!("quic: handshake {addr}: {e}");
                                                            return;
                                                        }
                                                        Err(_) => {
                                                            eprintln!(
                                                                "quic: handshake {addr}: gave up after {} s",
                                                                DIAL_TIMEOUT.as_secs()
                                                            );
                                                            return;
                                                        }
                                                    };
                                                    // The dialled side may not be
                                                    // who we asked for; the
                                                    // verifier has already
                                                    // rejected that, so reaching
                                                    // here means it is.
                                                // Someone may have connected
                                                // while this dial was in
                                                // flight; theirs wins and this
                                                // one is closed rather than
                                                // leaked.
                                                let mut map = conns.lock().await;
                                                if let Some(other) = map
                                                    .get(&to)
                                                    .filter(|c| c.close_reason().is_none())
                                                {
                                                    // The loser is *not* closed. It was,
                                                    // and closing it tore down live
                                                    // conversations: the peer had already
                                                    // begun sending frames over the very
                                                    // connection this side decided was
                                                    // redundant, and saw "closed by peer:
                                                    // duplicate" mid-sentence. An idle QUIC
                                                    // connection costs a keep-alive and
                                                    // times itself out; a severed one costs
                                                    // a sync.
                                                    other.clone()
                                                } else {
                                                    map.insert(to, c.clone());
                                                    if let Ok(mut l) = live.lock() {
                                                        l.insert(to, c.clone());
                                                    }
                                                    let reader = c.clone();
                                                    tokio::spawn(async move {
                                                        read_loop(reader, to, tx).await;
                                                    });
                                                    c
                                                }
                                            }
                                        };
                                        if let Err(e) = write_message(&conn, &msg).await {
                                            eprintln!("quic: write to {to}: {e}");
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
                endpoint.close(0u32.into(), b"shutdown");
                dialer.close(0u32.into(), b"shutdown");
                endpoint.wait_idle().await;
                dialer.wait_idle().await;
            });
        });

        let addr = ready_rx
            .recv()
            .map_err(|_| Error::Io("endpoint thread died during startup".into()))??;

        Ok(Self {
            id,
            addr,
            inbox: Mutex::new(inbox_rx),
            cmds: cmd_tx,
            known,
            policy,
            worker: Mutex::new(Some(worker)),
            live,
        })
    }

    /// A handle for telling every open connection this side is going away.
    ///
    /// Separate from the node because the caller is a shutdown handler running
    /// on a thread of the system's making, which cannot borrow the daemon's
    /// node — and must not need to. Holding it keeps nothing alive that matters:
    /// a `quinn::Connection` is an `Arc` inside, and closing one that has
    /// already gone is a no-op.
    pub fn goodbye_handle(&self) -> Goodbye {
        Goodbye {
            live: Arc::clone(&self.live),
        }
    }

    /// Pairs a device: from now on it may connect.
    pub fn allow(&self, id: PeerId) {
        self.policy.allow(id);
    }

    /// Unpairs a device. Existing connections are not torn down; the next one
    /// is refused.
    pub fn deny(&self, id: PeerId) {
        self.policy.deny(id);
    }

    pub fn policy(&self) -> &PeerPolicy {
        &self.policy
    }

    /// The address this endpoint is listening on.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Records where a peer can be reached. Discovery fills this in; tests and
    /// manual configuration call it directly.
    pub fn add_peer(&self, id: PeerId, addr: SocketAddr) {
        self.known.lock().unwrap().insert(id, addr);
    }

    /// Bytes this connection has actually put on and taken off the wire, or
    /// `None` when there is no live connection to the peer.
    ///
    /// **The one honest answer to "is this session alive".** A caller watching
    /// protocol frames sees nothing while a wave of blocks is in flight: the
    /// frames entered the send buffer at once and leave over the following
    /// minutes, and the peer asks for more only as they land. On a fast link
    /// that gap is invisible; on 13 Mbit/s it outlasts any frame-based timeout.
    /// Measured live: a daemon abandoned a session as dead while 9 MB crossed
    /// it in the same 45 seconds.
    ///
    /// UDP counters rather than stream ones, because the question is whether
    /// the *link* is moving, and they include the acknowledgements that prove a
    /// silent receiver is still there. The number is per connection and resets
    /// when one replaces it, so callers must treat any change as progress
    /// rather than assuming it only grows.
    pub fn bytes_moved(&self, peer: &PeerId) -> Option<u64> {
        let live = self.live.lock().ok()?;
        let conn = live.get(peer)?;
        if conn.close_reason().is_some() {
            return None;
        }
        let s = conn.stats();
        Some(s.udp_tx.bytes + s.udp_rx.bytes)
    }

    /// Drops the cached connection to a peer, so the next send dials fresh.
    ///
    /// For the caller's stall recovery. A peer that restarted leaves a cached
    /// connection that still *looks* open — QUIC only notices on its idle
    /// timeout — and every frame sent through it meanwhile goes nowhere.
    /// Abandoning a stalled session without also dropping the connection made
    /// the replacement session stall the same way, through the same corpse.
    pub fn forget(&self, id: PeerId) {
        let _ = self.cmds.send(Cmd::Forget(id));
    }
}

impl Drop for QuicNode {
    fn drop(&mut self) {
        let _ = self.cmds.send(Cmd::Shutdown);
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

/// The id behind a connection's certificate.
fn peer_of(conn: &quinn::Connection) -> Option<PeerId> {
    let identity = conn.peer_identity()?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    peer_id_from_cert(certs.first()?)
}

async fn write_message(conn: &quinn::Connection, msg: &Message) -> std::io::Result<()> {
    let mut stream = conn
        .open_uni()
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    stream
        .write_all(&msg.payload)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    // Finishing is what marks the end of the message; the reader length is the
    // stream length, so no framing header is needed.
    stream
        .finish()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    stream.stopped().await.ok();
    Ok(())
}

async fn read_loop(
    conn: quinn::Connection,
    peer: PeerId,
    tx: std::sync::mpsc::Sender<(PeerId, Message)>,
) {
    // The loop ends when the peer goes away, which is ordinary rather than
    // exceptional and needs no reporting.
    loop {
        let mut stream = match conn.accept_uni().await {
            Ok(s) => s,
            Err(e) => {
                // Routine when a peer goes away; loud because a conversation
                // dying mid-sentence has cost days of guessing.
                eprintln!("quic: conversation with {peer} ended: {e}");
                return;
            }
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            match stream.read_to_end(MAX_MESSAGE).await {
                Ok(bytes) => {
                    let _ = tx.send((peer, Message::new(bytes)));
                }
                Err(e) => eprintln!("quic: read from {peer}: {e}"),
            }
        });
    }
}

impl Transport for QuicNode {
    fn local_id(&self) -> PeerId {
        self.id
    }

    fn peers(&self) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self.known.lock().unwrap().keys().copied().collect();
        v.sort();
        v
    }

    fn send(&self, to: &PeerId, msg: Message) -> Result<()> {
        let addr = *self
            .known
            .lock()
            .unwrap()
            .get(to)
            .ok_or(Error::UnknownPeer)?;
        self.cmds
            .send(Cmd::Send { to: *to, addr, msg })
            .map_err(|_| Error::Closed)
    }

    fn recv(&self) -> Result<Option<(PeerId, Message)>> {
        match self.inbox.lock().unwrap().recv() {
            Ok(m) => Ok(Some(m)),
            // Every sender is gone: nothing further can arrive.
            Err(_) => Ok(None),
        }
    }

    fn try_recv(&self) -> Result<Option<(PeerId, Message)>> {
        match self.inbox.lock().unwrap().try_recv() {
            Ok(m) => Ok(Some(m)),
            Err(std::sync::mpsc::TryRecvError::Empty) => Ok(None),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => Ok(None),
        }
    }
}

/// Clears a peer's in-flight dial marker however the dial ends.
///
/// A plain `remove` at the end of the happy path would leak the marker on every
/// timeout and error - which is exactly the case this exists for - and a peer
/// whose first dial failed would never be dialled again.
struct DialGuard {
    peer: PeerId,
    set: Arc<tokio::sync::Mutex<std::collections::HashSet<PeerId>>>,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        let (peer, set) = (self.peer, Arc::clone(&self.set));
        tokio::spawn(async move {
            set.lock().await.remove(&peer);
        });
    }
}
