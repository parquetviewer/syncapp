//! The wire format.
//!
//! `postcard` is not self-describing, which is the right trade for a protocol
//! where both ends are the same program — and a trap if a mismatch is ever
//! decoded rather than refused. Most of what follows is about that trap.

use syncapp_core::index::{Claim, ContentHash};
use syncapp_core::net::{Message, PeerId};
use syncapp_core::recon::{Batch, Fingerprint, ItemRef, Listing, Msg, Range, RangeClaim};
use syncapp_core::transfer::{Bundle, BundledFile};
use syncapp_core::versions::VersionVector;
use syncapp_core::wire::{Error, Frame, Talk, VERSION, decode, decode_in, encode, encode_in};

fn hash(n: u8) -> ContentHash {
    ContentHash::from_stored([n; 32])
}

fn claim(n: u8) -> Claim {
    Claim::Live(hash(n))
}

fn block(n: u8) -> syncapp_core::transfer::BlockHash {
    syncapp_core::transfer::BlockHash::from_stored([n; 32])
}

fn vv(entries: &[(u8, u64)]) -> VersionVector {
    let mut v = VersionVector::new();
    for (device, counter) in entries {
        v.set(PeerId::synthetic(*device), *counter);
    }
    v
}

fn roundtrip(frame: Frame) {
    let bytes = encode(&frame).expect("encode");
    let back = decode(&bytes).expect("decode");
    assert_eq!(back, frame, "{} did not survive the wire", frame.kind());
}

#[test]
fn every_frame_survives_a_round_trip() {
    roundtrip(Frame::Hello {
        folder: 7,
        protocol: VERSION,
        files: 1_778_489,
        bytes: 98_573_221_888,
    });
    roundtrip(Frame::Done);
    roundtrip(Frame::Locate {
        prefix: "egor".into(),
        children: vec![
            syncapp_core::recon::ChildClaim {
                name: "readme.md".into(),
                file: true,
                files: 1,
                bytes: 2_048,
                fingerprint: Fingerprint::of("egor/readme.md", &claim(4)),
            },
            syncapp_core::recon::ChildClaim {
                name: "source".into(),
                file: false,
                files: 1_240,
                bytes: 98_304_000,
                fingerprint: Fingerprint::of("egor/source/main.py", &claim(5)),
            },
        ],
        answer: true,
    });
    roundtrip(Frame::Held {
        deletions: 10_080,
        reason: "10080 deletions in one batch, at or above the limit of 10000".into(),
        paths: vec![
            "export-tg/exports/чат/photo_1.jpg".into(),
            "notes.txt".into(),
        ],
    });
    roundtrip(Frame::Error("something went wrong".into()));
    roundtrip(Frame::Want {
        paths: vec!["a/b.txt".into(), "c.bin".into()],
    });
    roundtrip(Frame::Bundle(Bundle {
        files: vec![
            BundledFile {
                path: "small.txt".into(),
                content: Some(b"hello".to_vec()),
                was: None,
                version: vv(&[(1, 4), (2, 9)]),
            },
            BundledFile {
                path: "nested/deep.bin".into(),
                content: Some(vec![0u8, 1, 2, 255]),
                was: None,
                version: VersionVector::new(),
            },
            // A deletion: no bytes, but the hash of what it removed.
            BundledFile {
                path: "gone.txt".into(),
                content: None,
                was: Some(hash(9)),
                version: vv(&[(3, 1)]),
            },
        ],
    }));
    roundtrip(Frame::BlockMap {
        path: "big.bin".into(),
        blocks: vec![block(1), block(2), block(3)],
        hash: hash(4),
        version: vv(&[(7, 42)]),
    });
    roundtrip(Frame::Unsent {
        paths: vec!["logs/app.log".into(), "profile/places.sqlite".into()],
    });
    roundtrip(Frame::WantBlocks {
        path: "big.bin".into(),
        indices: vec![0, 3, 17],
    });
    roundtrip(Frame::Blocks {
        path: "big.bin".into(),
        blocks: vec![(0, vec![9u8; 128]), (3, vec![7u8; 64])],
    });
}

/// The reconciliation types are the most nested thing on the wire, so they get
/// their own round trip rather than riding on the generic one.
#[test]
fn a_reconciliation_exchange_survives() {
    let mut fp = Fingerprint::ZERO;
    fp.add(Fingerprint::of("some/path", &claim(4)));

    let frame = Frame::Recon(Msg::Exchange(Batch {
        claims: vec![RangeClaim {
            range: Range {
                lo: "aaa".into(),
                hi: Some("zzz".into()),
            },
            count: 1234,
            fingerprint: fp,
        }],
        listings: vec![Listing {
            range: Range::all(),
            items: vec![ItemRef {
                path: "x/y.txt".into(),
                hash: claim(5),
            }],
        }],
        wants: vec![Range {
            lo: "m".into(),
            hi: None,
        }],
    }));
    roundtrip(frame);
    roundtrip(Frame::Recon(Msg::Done));
}

/// An unbounded upper bound is not the same as an empty one, and a format that
/// blurs them would silently reconcile the wrong slice of the key space.
#[test]
fn an_open_ended_range_stays_open_ended() {
    let open = Frame::Recon(Msg::Exchange(Batch {
        claims: vec![RangeClaim {
            range: Range {
                lo: "k".into(),
                hi: None,
            },
            count: 0,
            fingerprint: Fingerprint::ZERO,
        }],
        ..Default::default()
    }));
    let closed = Frame::Recon(Msg::Exchange(Batch {
        claims: vec![RangeClaim {
            range: Range {
                lo: "k".into(),
                hi: Some(String::new()),
            },
            count: 0,
            fingerprint: Fingerprint::ZERO,
        }],
        ..Default::default()
    }));

    assert_ne!(
        encode(&open).unwrap(),
        encode(&closed).unwrap(),
        "an unbounded range encoded the same as one bounded by the empty string"
    );
}

// ---------------------------------------------------------------------------
// Refusing what it cannot understand
// ---------------------------------------------------------------------------

/// The trap. postcard would happily decode a differently-shaped struct into
/// plausible nonsense, so a version mismatch has to be caught here.
#[test]
fn a_frame_from_another_protocol_version_is_refused() {
    let mut bytes = encode(&Frame::Done).unwrap();
    bytes[0] = VERSION.wrapping_add(1);

    match decode(&bytes) {
        Err(Error::Version { theirs }) => assert_eq!(theirs, VERSION.wrapping_add(1)),
        other => panic!("a foreign version decoded as {other:?}"),
    }
}

#[test]
fn an_empty_frame_is_refused() {
    assert!(matches!(decode(&[]), Err(Error::Empty)));
}

#[test]
fn a_truncated_frame_is_refused() {
    let bytes = encode(&Frame::Want {
        paths: vec!["a".into(), "b".into(), "c".into()],
    })
    .unwrap();
    // Keep the version byte and lose most of the body.
    let truncated = &bytes[..bytes.len() / 2];
    assert!(
        decode(truncated).is_err(),
        "half a frame decoded without complaint"
    );
}

#[test]
fn garbage_is_refused_rather_than_guessed_at() {
    let mut bytes = vec![VERSION];
    bytes.extend_from_slice(&[0xFF; 64]);
    // Whatever this does, it must not be a successful decode of something
    // nobody sent.
    if let Ok(frame) = decode(&bytes) {
        panic!("random bytes decoded as {}", frame.kind());
    }
}

// ---------------------------------------------------------------------------
// The transport boundary
// ---------------------------------------------------------------------------

#[test]
fn a_frame_converts_to_a_message_and_back() {
    let frame = Frame::Want {
        paths: vec!["one".into(), "two".into()],
    };
    let msg: Message = frame.clone().into();
    let back = Frame::try_from(&msg).expect("decode from message");
    assert_eq!(back, frame);
}

/// Bundles target four megabytes and the transport caps a message at sixty-four,
/// so the format has to carry a realistic one without complaint.
#[test]
fn a_bundle_sized_frame_encodes() {
    let files: Vec<BundledFile> = (0..1000)
        .map(|i| BundledFile {
            path: format!("f{i:04}.dat"),
            content: Some(vec![(i % 251) as u8; 4096]),
            was: None,
            version: vv(&[(1, i as u64)]),
        })
        .collect();
    let frame = Frame::Bundle(Bundle { files });

    let bytes = encode(&frame).expect("a 4 MiB bundle failed to encode");
    assert!(
        bytes.len() > 4_000_000,
        "the payload vanished: {} bytes",
        bytes.len()
    );
    assert_eq!(decode(&bytes).expect("decode"), frame);
}

/// A frame says which conversation it is part of, and says it from the
/// sender's side: what the sender calls its own, the reader must not.
#[test]
fn a_conversation_name_travels_and_changes_sides() {
    let frame = Frame::Want {
        paths: vec!["a.txt".into()],
    };
    for ours in [true, false] {
        let sent = Talk {
            id: 0xDEAD_BEEF_0000_0001,
            ours,
        };
        let bytes = encode_in(Some(sent), &frame).unwrap();
        let (got, back) = decode_in(&bytes).unwrap();
        assert_eq!(back, frame);
        assert_eq!(
            got,
            Some(Talk {
                id: sent.id,
                ours: !ours
            })
        );
        // A reader that does not care about names still gets the frame.
        assert_eq!(decode(&bytes).unwrap(), frame);
    }
    // No name at all is a thing a frame can say too.
    let bytes = encode(&frame).unwrap();
    assert_eq!(decode_in(&bytes).unwrap(), (None, frame.clone()));

    // A marker this build does not know is refused, not guessed at, and so
    // is a frame that ends inside its own header.
    let mut odd = encode_in(Some(Talk { id: 1, ours: true }), &frame).unwrap();
    odd[1] = 9;
    assert!(matches!(decode_in(&odd), Err(Error::Malformed(_))));
    let named = encode_in(Some(Talk { id: 1, ours: true }), &frame).unwrap();
    assert!(matches!(decode_in(&named[..5]), Err(Error::Malformed(_))));
    assert!(matches!(decode_in(&[VERSION]), Err(Error::Malformed(_))));
}
