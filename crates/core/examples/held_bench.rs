//! How long a held-batch report takes, against an index shaped like a moved
//! folder: `n` files under `chat/`, the same bytes under `old/chat/`, and a
//! bulk of unrelated files around them.
//!
//!     cargo run --release -p syncapp-core --example held_bench -- 100000 1000000

use std::time::Instant;

use syncapp_core::held::{HeldReport, Side};
use syncapp_core::index::{FileMeta, Index};

fn main() {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let bulk: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(500_000);
    let dir = tempfile::tempdir().unwrap();
    let index = Index::open_default(&dir.path().join("index.redb")).unwrap();

    let meta = |i: usize, salt: u8| FileMeta {
        size: 1000 + i as u64,
        mtime_ns: 1,
        file_id: 0,
        content_hash: syncapp_core::index::ContentHash::of(
            &[&i.to_le_bytes()[..], &[salt]].concat(),
        ),
        version: 1,
        generation: 1,
        flags: 0,
    };
    let t = Instant::now();
    let mut ing = index.ingest().unwrap();
    for i in 0..n {
        let sub = i % 37;
        ing.put(1, &format!("ex/chat/{sub}/photo_{i:07}.jpg"), &meta(i, 1))
            .unwrap();
        ing.put(
            1,
            &format!("ex/old/chat/{sub}/photo_{i:07}.jpg"),
            &meta(i, 1),
        )
        .unwrap();
    }
    for i in 0..bulk {
        ing.put(1, &format!("bulk/{}/{i:08}.dat", i % 1000), &meta(i, 2))
            .unwrap();
    }
    ing.commit().unwrap();
    println!(
        "built {} rows in {:.1} s",
        2 * n + bulk,
        t.elapsed().as_secs_f64()
    );

    let mut batch: Vec<String> = (0..n)
        .map(|i| format!("ex/chat/{}/photo_{i:07}.jpg", i % 37))
        .collect();
    batch.sort();
    for _ in 0..3 {
        let t = Instant::now();
        let r = HeldReport::build(&index, 1, &batch, Side::Holding).unwrap();
        println!(
            "report over {} of {}: {:.3} s — copied {}, only {}, common {:?}, moved to {:?}",
            r.examined,
            r.total,
            t.elapsed().as_secs_f64(),
            r.copied,
            r.only,
            r.common,
            r.common_moved_to
        );
    }
}
