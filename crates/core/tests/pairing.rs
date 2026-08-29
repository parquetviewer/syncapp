//! Pairing: the conversation, the store, and the boundary with the session
//! protocol.

use syncapp_core::net::PeerId;
use syncapp_core::pairing::{PairMsg, PeerStore, decode, encode};

#[test]
fn every_message_survives_a_round_trip() {
    for msg in [
        PairMsg::Request {
            name: "a-laptop".into(),
        },
        PairMsg::Accept {
            name: "DESKTOP-WIN".into(),
        },
        PairMsg::Reject,
    ] {
        let bytes = encode(&msg).unwrap();
        assert_eq!(decode(&bytes).unwrap(), msg);
    }
}

/// The two protocols share a transport, and each must refuse the other's
/// bytes at the first byte rather than misreading them. postcard is not
/// self-describing, so this is the only thing standing between "wrong
/// protocol" and "plausible nonsense".
#[test]
fn the_two_protocols_refuse_each_other() {
    let pair = encode(&PairMsg::Request { name: "x".into() }).unwrap();
    assert!(
        syncapp_core::wire::decode(&pair).is_err(),
        "a pairing message decoded as a session frame"
    );

    let frame = syncapp_core::wire::encode(&syncapp_core::wire::Frame::Done).unwrap();
    assert!(
        decode(&frame).is_err(),
        "a session frame decoded as a pairing message"
    );
}

#[test]
fn the_store_round_trips_and_survives_a_hand_edit() {
    let dir = tempfile::tempdir().unwrap();
    let store = PeerStore::new(dir.path());

    // Empty until something is paired; a missing file is not an error.
    assert!(store.load().unwrap().is_empty());

    let (a, b) = (PeerId::synthetic(1), PeerId::synthetic(2));
    store.add(a, "laptop").unwrap();
    store.add(b, "desktop").unwrap();
    assert_eq!(
        store.load().unwrap(),
        vec![(a, "laptop".to_string()), (b, "desktop".to_string())]
    );

    // Pairing again with a new name updates rather than duplicates.
    store.add(a, "renamed laptop").unwrap();
    let peers = store.load().unwrap();
    assert_eq!(peers.len(), 2);
    assert!(peers.contains(&(a, "renamed laptop".to_string())));

    // The file is the manual fallback, so a hand edit has to hold up:
    // comments, blank lines, a typo line, and an id with no name.
    let c = PeerId::synthetic(3);
    let extra = format!("\n# added by hand\nnot-a-valid-id oops\n{}\n", c.to_hex());
    let mut text = std::fs::read_to_string(store.path()).unwrap();
    text.push_str(&extra);
    std::fs::write(store.path(), text).unwrap();

    let peers = store.load().unwrap();
    assert_eq!(peers.len(), 3, "the hand-added peer was not read");
    assert!(peers.contains(&(c, String::new())));

    store.remove(&a).unwrap();
    assert_eq!(store.load().unwrap().len(), 2);
    // Removing an id that is not there is the desired state, not an error.
    store.remove(&a).unwrap();
}

/// A truncated id must not quietly become a different id.
#[test]
fn a_truncated_id_is_refused_not_padded() {
    let full = PeerId::synthetic(9).to_hex();
    assert!(PeerId::from_hex(&full).is_some());
    assert!(PeerId::from_hex(&full[..63]).is_none());
    assert!(PeerId::from_hex(&format!("{full}0")).is_none());
    assert!(PeerId::from_hex("").is_none());
    // And parsing is the inverse of printing.
    assert_eq!(PeerId::from_hex(&full).unwrap().to_hex(), full);
}
