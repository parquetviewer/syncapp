//! The network simulator, checked against the misbehaviour it is meant to
//! reproduce.
//!
//! This is the harness every later protocol test depends on, so it needs to be
//! wrong-proof itself: if `SimNet` quietly delivers everything in order, every
//! test above it passes for the wrong reason.

use std::collections::HashSet;

use syncapp_core::net::sim::{Faults, SimNet};
use syncapp_core::net::{Message, PeerId, Transport};

fn peers(n: u8) -> Vec<PeerId> {
    (1..=n).map(PeerId::synthetic).collect()
}

fn msg(s: &str) -> Message {
    Message::new(s.as_bytes().to_vec())
}

fn body(m: &Message) -> String {
    String::from_utf8_lossy(&m.payload).into_owned()
}

#[test]
fn a_perfect_network_delivers_everything_once_in_order() {
    let p = peers(2);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    for i in 0..10 {
        a.send(&p[1], msg(&format!("m{i}"))).unwrap();
    }

    let mut got = Vec::new();
    while let Some((from, m)) = b.recv().unwrap() {
        assert_eq!(from, p[0]);
        got.push(body(&m));
    }
    assert_eq!(got.len(), 10);
    assert_eq!(got[0], "m0");
    assert_eq!(got[9], "m9");
    assert_eq!(net.stats().dropped, 0);
}

/// The whole point of the harness: same seed, same run, every time.
#[test]
fn the_same_seed_produces_the_same_run() {
    fn run(seed: u64) -> (Vec<String>, u64, u64) {
        let p = peers(2);
        let net = SimNet::with_faults(seed, Faults::lossy());
        let a = net.node(p[0]);
        let b = net.node(p[1]);
        for i in 0..200 {
            a.send(&p[1], msg(&format!("m{i}"))).unwrap();
        }
        let mut got = Vec::new();
        while let Some((_, m)) = b.recv().unwrap() {
            got.push(body(&m));
        }
        let s = net.stats();
        (got, s.dropped, s.duplicated)
    }

    let first = run(0xDEADBEEF);
    let second = run(0xDEADBEEF);
    assert_eq!(first, second, "a seed must replay exactly");

    let other = run(0x1234);
    assert_ne!(
        first.0, other.0,
        "different seeds should not produce identical runs"
    );
}

/// A protocol that has only ever seen a perfect network has not been tested.
#[test]
fn a_lossy_network_actually_loses_things() {
    let p = peers(2);
    let net = SimNet::with_faults(7, Faults::lossy());
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    for i in 0..500 {
        a.send(&p[1], msg(&format!("m{i}"))).unwrap();
    }
    let mut got = Vec::new();
    while let Some((_, m)) = b.recv().unwrap() {
        got.push(body(&m));
    }

    let s = net.stats();
    assert!(s.dropped > 0, "nothing was dropped: the faults are inert");
    assert!(s.duplicated > 0, "nothing was duplicated");
    assert_eq!(s.sent, 500);
    // Some arrive twice, so the count is not simply 500 minus the drops.
    let unique: HashSet<&String> = got.iter().collect();
    assert!(unique.len() < 500, "with 10% loss, everything arrived");
    assert!(
        got.len() > unique.len(),
        "duplicates never reached the inbox"
    );
}

#[test]
fn delay_reorders_messages() {
    let p = peers(2);
    let net = SimNet::with_faults(
        3,
        Faults {
            drop_percent: 0,
            duplicate_percent: 0,
            max_delay: 50,
        },
    );
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    for i in 0..100 {
        a.send(&p[1], msg(&format!("{i:03}"))).unwrap();
    }
    let mut got = Vec::new();
    while let Some((_, m)) = b.recv().unwrap() {
        got.push(body(&m));
    }

    assert_eq!(got.len(), 100, "delay must not lose anything");
    let mut sorted = got.clone();
    sorted.sort();
    assert_eq!(sorted.len(), 100);
    assert_ne!(got, sorted, "delay produced no reordering at all");
}

#[test]
fn a_partition_cuts_both_directions() {
    let p = peers(3);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    let b = net.node(p[1]);
    let c = net.node(p[2]);

    net.partition(&[&[p[0]], &[p[1], p[2]]]);

    a.send(&p[1], msg("a to b")).unwrap();
    b.send(&p[0], msg("b to a")).unwrap();
    b.send(&p[2], msg("b to c")).unwrap();
    net.settle();

    assert!(b.try_recv().unwrap().is_none(), "the split leaked into b");
    assert!(a.try_recv().unwrap().is_none(), "the split leaked into a");
    // Inside one group everything still works.
    assert_eq!(
        c.try_recv().unwrap().map(|(_, m)| body(&m)).as_deref(),
        Some("b to c")
    );

    // And each side sees only its own.
    assert_eq!(a.peers(), Vec::<PeerId>::new());
    assert_eq!(b.peers(), vec![p[2]]);
}

/// A message already on the wire when the cable is pulled does not arrive later
/// — it is gone, the same as in life.
#[test]
fn a_partition_discards_what_was_in_flight() {
    let p = peers(2);
    let net = SimNet::with_faults(
        1,
        Faults {
            max_delay: 100,
            ..Faults::perfect()
        },
    );
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    a.send(&p[1], msg("in flight")).unwrap();
    assert_eq!(net.in_flight(), 1);

    net.partition(&[&[p[0]], &[p[1]]]);
    assert_eq!(net.in_flight(), 0, "the message survived the split");

    net.heal();
    net.settle();
    assert!(b.try_recv().unwrap().is_none(), "it arrived after healing");
}

#[test]
fn healing_restores_delivery() {
    let p = peers(2);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    net.partition(&[&[p[0]], &[p[1]]]);
    a.send(&p[1], msg("lost")).unwrap();
    net.settle();
    assert!(b.try_recv().unwrap().is_none());

    net.heal();
    a.send(&p[1], msg("delivered")).unwrap();
    assert_eq!(
        b.recv().unwrap().map(|(_, m)| body(&m)).as_deref(),
        Some("delivered")
    );
}

#[test]
fn peers_are_listed_in_a_stable_order() {
    let p = peers(4);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    for id in &p[1..] {
        net.node(*id);
    }
    // Hash-map iteration order must never reach a decision path.
    let first = a.peers();
    for _ in 0..20 {
        assert_eq!(a.peers(), first);
    }
    assert_eq!(first.len(), 3);
    assert!(!first.contains(&p[0]), "a node listed itself");
}

#[test]
fn a_closed_network_stops_delivering() {
    let p = peers(2);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    let b = net.node(p[1]);

    a.send(&p[1], msg("before")).unwrap();
    net.close();

    // Already queued traffic is still readable; new sends fail.
    assert!(a.send(&p[1], msg("after")).is_err());
    // recv returns None rather than hanging, which is what "closed" has to mean
    // in a single-threaded simulation.
    let _ = b.recv();
    assert!(b.recv().unwrap().is_none());
}

#[test]
fn sending_to_a_stranger_is_an_error() {
    let p = peers(2);
    let net = SimNet::new(1);
    let a = net.node(p[0]);
    assert!(a.send(&PeerId::synthetic(99), msg("hello")).is_err());
}

/// Three nodes, everyone talking to everyone, on a bad network. Nothing here
/// asserts a protocol — it asserts the harness can run a mesh without hanging
/// or losing track of its own accounting.
#[test]
fn a_three_node_mesh_settles() {
    let p = peers(3);
    let net = SimNet::with_faults(42, Faults::lossy());
    let nodes: Vec<_> = p.iter().map(|id| net.node(*id)).collect();

    for (i, node) in nodes.iter().enumerate() {
        for (j, other) in p.iter().enumerate() {
            if i != j {
                for k in 0..20 {
                    node.send(other, msg(&format!("{i}->{j}#{k}"))).unwrap();
                }
            }
        }
    }
    net.settle();

    let mut received = 0u64;
    for node in &nodes {
        while node.try_recv().unwrap().is_some() {
            received += 1;
        }
    }

    let s = net.stats();
    assert_eq!(s.sent, 120);
    assert_eq!(received, s.delivered);
    assert!(s.dropped > 0 && s.delivered > 0);
    assert_eq!(net.in_flight(), 0, "settle left something on the wire");
}
