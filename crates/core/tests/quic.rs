//! Real QUIC between two endpoints, with identity pinned to the device key.
//!
//! Everything else in Phase 2 runs on `SimNet`. This is the one place packets
//! actually move, so what it has to establish is narrow and specific: messages
//! survive the wire intact, and a peer cannot be impersonated.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use syncapp_core::identity::{Identity, peer_id_of, verify};
use syncapp_core::net::quic::{PeerPolicy, QuicNode};
use syncapp_core::net::{Message, PeerId, Transport};

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// A node that accepts anyone.
///
/// These tests are about the wire and about identity, not about pairing —
/// which has its own tests in `safety.rs`. Leaving the default closed policy in
/// place here would make every one of them pass or fail for the wrong reason.
fn open_node(id: &Identity) -> QuicNode {
    QuicNode::bind_with_policy(id, local(), PeerPolicy::open()).unwrap()
}

/// `recv` blocks until the endpoint shuts down, which in a test that expects
/// nothing would be a hang rather than a failure.
fn wait_for(node: &QuicNode, timeout: Duration) -> Option<(PeerId, Message)> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(m) = node.try_recv().unwrap() {
            return Some(m);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

fn body(m: &Message) -> String {
    String::from_utf8_lossy(&m.payload).into_owned()
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

#[test]
fn an_id_is_the_hash_of_the_public_key() {
    let me = Identity::generate();
    assert_eq!(me.id(), peer_id_of(&me.public_key()));

    // Same key, same id, whatever route it took there.
    let restored = Identity::from_bytes(&me.secret_bytes());
    assert_eq!(restored.id(), me.id());

    // Different key, different id.
    assert_ne!(Identity::generate().id(), me.id());
}

#[test]
fn a_signature_proves_possession_of_the_key_behind_an_id() {
    let me = Identity::generate();
    let other = Identity::generate();
    let challenge = b"prove it";

    let sig = me.sign(challenge);
    assert!(verify(&me.id(), &me.public_key(), challenge, &sig).is_ok());

    // A valid signature from the wrong key must not pass as the expected id —
    // checking only the signature would let any key impersonate any peer.
    let other_sig = other.sign(challenge);
    assert!(verify(&me.id(), &other.public_key(), challenge, &other_sig).is_err());
    // And a real signature over different words is still not this one.
    assert!(verify(&me.id(), &me.public_key(), b"something else", &sig).is_err());
}

#[test]
fn an_identity_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.key");

    let first = Identity::load_or_create(&path).unwrap();
    let second = Identity::load_or_create(&path).unwrap();
    assert_eq!(first.id(), second.id(), "a restart changed the device id");
}

// ---------------------------------------------------------------------------
// The wire
// ---------------------------------------------------------------------------

#[test]
fn two_endpoints_exchange_a_message() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();

    let a = open_node(&a_id);
    let b = open_node(&b_id);

    a.add_peer(b.local_id(), b.local_addr());
    a.send(&b.local_id(), Message::new(b"hello over quic".to_vec()))
        .unwrap();

    let (from, msg) = wait_for(&b, Duration::from_secs(10)).expect("nothing arrived");
    assert_eq!(from, a.local_id(), "the sender was misidentified");
    assert_eq!(body(&msg), "hello over quic");
}

#[test]
fn replies_travel_back_over_the_same_connection() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a = open_node(&a_id);
    let b = open_node(&b_id);

    a.add_peer(b.local_id(), b.local_addr());
    a.send(&b.local_id(), Message::new(b"ping".to_vec()))
        .unwrap();

    let (from, msg) = wait_for(&b, Duration::from_secs(10)).expect("ping did not arrive");
    assert_eq!(body(&msg), "ping");

    // B never learned A's address; it answers down the connection A opened.
    b.send(&from, Message::new(b"pong".to_vec())).unwrap();
    let (back, reply) = wait_for(&a, Duration::from_secs(10)).expect("pong did not arrive");
    assert_eq!(back, b.local_id());
    assert_eq!(body(&reply), "pong");
}

/// Bundles target four megabytes, so a message that size has to survive whole.
#[test]
fn a_bundle_sized_message_survives_intact() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a = open_node(&a_id);
    let b = open_node(&b_id);

    let payload: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    a.add_peer(b.local_id(), b.local_addr());
    a.send(&b.local_id(), Message::new(payload.clone()))
        .unwrap();

    let (_, msg) = wait_for(&b, Duration::from_secs(20)).expect("the bundle did not arrive");
    assert_eq!(msg.payload.len(), payload.len());
    assert_eq!(msg.payload, payload, "the payload came back altered");
}

#[test]
fn many_messages_all_arrive() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a = open_node(&a_id);
    let b = open_node(&b_id);

    a.add_peer(b.local_id(), b.local_addr());
    for i in 0..50 {
        a.send(&b.local_id(), Message::new(format!("m{i}").into_bytes()))
            .unwrap();
    }

    let mut seen = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while seen.len() < 50 && Instant::now() < deadline {
        if let Some((_, m)) = b.try_recv().unwrap() {
            seen.insert(body(&m));
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert_eq!(seen.len(), 50, "only {} of 50 arrived", seen.len());
}

/// The trust model in one test: the id is the key, so dialling an id nobody at
/// that address holds must fail rather than connect to whoever is there.
#[test]
fn an_impostor_cannot_answer_for_another_id() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a = open_node(&a_id);
    let b = open_node(&b_id);

    // Point a made-up id at B's real address. B will answer the packets, but it
    // cannot present a certificate hashing to an id it does not hold.
    let impostor = Identity::generate().id();
    a.add_peer(impostor, b.local_addr());
    a.send(&impostor, Message::new(b"you should not see this".to_vec()))
        .unwrap();

    assert!(
        wait_for(&b, Duration::from_secs(3)).is_none(),
        "B accepted traffic addressed to an identity it does not hold"
    );
}

#[test]
fn sending_to_an_unknown_peer_is_an_error() {
    let a = open_node(&Identity::generate());
    let nowhere = Identity::generate().id();
    assert!(a.send(&nowhere, Message::new(b"hello".to_vec())).is_err());
}

#[test]
fn a_node_reports_the_peers_it_knows() {
    let a = open_node(&Identity::generate());
    let b = open_node(&Identity::generate());
    let c = open_node(&Identity::generate());

    assert!(a.peers().is_empty());
    a.add_peer(b.local_id(), b.local_addr());
    a.add_peer(c.local_id(), c.local_addr());

    let peers = a.peers();
    assert_eq!(peers.len(), 2);
    // Sorted, so no decision path ever depends on hash-map order.
    let mut sorted = peers.clone();
    sorted.sort();
    assert_eq!(peers, sorted);
}

/// A reply must travel over the connection the request arrived on, not by
/// dialling the address book.
///
/// A machine with several network adapters (a VPN, WSL) advertises every one of
/// its addresses over mDNS, and the peer's book may end up holding an
/// unreachable one. Observed live: both machines in "waiting for an answer" —
/// each could receive, neither could reply, because replies dialled the dead
/// address instead of answering where the question came from.
#[test]
fn a_reply_reaches_a_peer_whose_advertised_address_is_wrong() {
    let (ida, idb) = (Identity::generate(), Identity::generate());
    let a = open_node(&ida);
    let b = open_node(&idb);

    // a knows where b really is. b's book has a black hole for a — a port
    // nothing listens on, standing in for the VPN adapter's address.
    a.add_peer(idb.id(), b.local_addr());
    b.add_peer(ida.id(), "127.0.0.1:9".parse().unwrap());

    a.send(&idb.id(), Message::new(b"question".to_vec()))
        .unwrap();
    let (from, msg) = wait_for(&b, Duration::from_secs(5)).expect("b never got the question");
    assert_eq!(from, ida.id());
    // The incoming connection taught b a's true address — and in the real
    // daemon mDNS re-poisons the book with the advertised address every tick.
    // Without this line the test passes for the wrong reason.
    b.add_peer(ida.id(), "127.0.0.1:9".parse().unwrap());
    assert_eq!(body(&msg), "question");

    // The reply can only arrive over the live incoming connection.
    b.send(&ida.id(), Message::new(b"answer".to_vec())).unwrap();
    let (from, msg) = wait_for(&a, Duration::from_secs(5))
        .expect("the reply dialled the dead address instead of the live connection");
    assert_eq!(from, idb.id());
    assert_eq!(body(&msg), "answer");
}

/// The transport can say whether a link is moving, when frames cannot.
///
/// The daemon's stall detector used to ask only "have any protocol frames
/// crossed lately", and on a slow link the answer is no for minutes at a time
/// while a wave of blocks drains out of the send buffer — the peer asks for
/// more only as it arrives. Measured live on 13 Mbit/s: a session abandoned as
/// dead while 9 MB crossed it in the same 45 seconds, each sweep throwing away
/// the completed reconciliation of 112 000 files.
///
/// So liveness is a question for the transport, which is the only layer that
/// knows what actually left the machine.
#[test]
fn a_connection_reports_the_bytes_it_has_moved() {
    let a_id = Identity::generate();
    let b_id = Identity::generate();
    let a = open_node(&a_id);
    let b = open_node(&b_id);

    // Nothing dialled yet: there is no connection to ask about.
    assert_eq!(
        a.bytes_moved(&b.local_id()),
        None,
        "reported movement on a peer that has never been dialled"
    );

    a.add_peer(b.local_id(), b.local_addr());
    a.send(&b.local_id(), Message::new(b"first".to_vec()))
        .unwrap();
    wait_for(&b, Duration::from_secs(10)).expect("first message did not arrive");

    let after_first = a
        .bytes_moved(&b.local_id())
        .expect("no connection after a message crossed it");
    assert!(
        after_first > 0,
        "a message crossed and the transport counted no bytes"
    );

    // A megabyte, so the count has to move by more than an acknowledgement.
    a.send(&b.local_id(), Message::new(vec![7u8; 1024 * 1024]))
        .unwrap();
    wait_for(&b, Duration::from_secs(30)).expect("the large message did not arrive");

    let after_second = a
        .bytes_moved(&b.local_id())
        .expect("the connection vanished mid-test");
    assert!(
        after_second > after_first + 1024 * 1024,
        "a megabyte crossed but the count rose by only {} bytes",
        after_second - after_first
    );
}
