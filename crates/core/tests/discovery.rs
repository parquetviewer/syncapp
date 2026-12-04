//! mDNS discovery, on whatever network the test happens to run on.
//!
//! Deliberately light. Multicast behaviour depends on the machine, the
//! interfaces and the switch, so asserting that two daemons find each other
//! would be a test that fails for reasons having nothing to do with this code.
//! What is checked is that advertising starts, does not panic, and cleans up.

use std::time::Duration;

use syncapp_core::identity::Identity;
use syncapp_core::net::discovery::{Discovery, moved_to};

#[test]
fn advertising_starts_and_stops_cleanly() {
    let me = Identity::generate();
    let d = Discovery::start(me.id(), 45001).expect("mDNS daemon did not start");
    // Nothing has been seen yet, and asking must not block or panic.
    let _ = d.peers();
    std::thread::sleep(Duration::from_millis(200));
    drop(d);
}

/// Two daemons find each other.
///
/// This asserts rather than reports, which it did not originally: an earlier
/// version saw nothing and the conclusion drawn was "multicast does not loop
/// back to the same host". That was wrong. The daemon was panicking on a DNS
/// label one byte over the 63-byte limit — the id is 64 hex characters — and
/// dying silently in its own thread. A test that shrugs at zero results hides
/// exactly that kind of failure, so this one does not.
#[test]
fn two_nodes_find_each_other() {
    let a = Identity::generate();
    let b = Identity::generate();
    let da = Discovery::start(a.id(), 45002).expect("start a");
    let _db = Discovery::start(b.id(), 45003).expect("start b");

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline && !da.peers().iter().any(|(id, _)| *id == b.id()) {
        std::thread::sleep(Duration::from_millis(100));
    }

    let seen = da.peers();
    println!("  discovery saw {} peer(s)", seen.len());
    for (id, addr) in &seen {
        println!("    {id} at {addr}");
        // A node must never report itself, whatever else it finds.
        assert_ne!(*id, a.id(), "a node discovered itself");
    }
    assert!(
        seen.iter().any(|(id, _)| *id == b.id()),
        "the second daemon was never found — if multicast is genuinely blocked \
         here this will be a false failure, but silence has already hidden one \
         real bug"
    );
}

fn at(s: &str) -> std::net::SocketAddr {
    s.parse().unwrap()
}

/// The Mac this was written for: DHCP gave it the next address, the panel kept
/// dialling the old one, and it was also announcing its VPN tunnel.
#[test]
fn a_typed_address_follows_the_peer_within_its_subnet() {
    let typed = at("192.168.1.5:22335");
    let announced = [at("10.8.0.1:22335"), at("192.168.1.6:22335")];
    assert_eq!(moved_to(typed, &announced), Some(at("192.168.1.6:22335")));
}

#[test]
fn nothing_else_a_peer_announces_moves_a_typed_address() {
    let typed = at("192.168.1.5:22335");
    // Still announcing the address that was typed: it has not moved.
    assert_eq!(moved_to(typed, &[typed]), None);
    // Its tunnel, which this machine cannot route to.
    assert_eq!(moved_to(typed, &[at("10.8.0.1:22335")]), None);
    // The machine's other daemon, or a `syncapp pair` run left in the cache.
    assert_eq!(moved_to(typed, &[at("192.168.1.6:22336")]), None);
    assert_eq!(moved_to(typed, &[at("[fe80::1]:22335")]), None);
    assert_eq!(moved_to(typed, &[]), None);
}

#[test]
fn the_choice_does_not_depend_on_announcement_order() {
    let typed = at("192.168.1.5:22335");
    let (a, b) = (at("192.168.1.6:22335"), at("192.168.1.7:22335"));
    assert_eq!(moved_to(typed, &[a, b]), moved_to(typed, &[b, a]));
}
