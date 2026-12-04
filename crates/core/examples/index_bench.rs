//! Does the index hold 2M files under 200 MiB?
//!
//! That is the demanding Phase 1 target: below what Phase 0 spent on the path
//! list alone (398 MiB, §3). Synthetic entries on purpose — this measures the
//! store, not the walker, and milestone 3 wires up the real one.
//!
//! ```text
//! cargo run -p syncapp-core --release --example index_bench -- [files] [batch] [cache_mib]
//! ```

use std::time::Instant;

use syncapp_core::index::{FileMeta, Index};
use syncapp_core::util::{Rng, human_bytes, human_count, peak_rss_bytes};

const FOLDER: u64 = 1;

/// Paths shaped like a real tree: two levels of fan-out, a plausible name, an
/// extension. Length matters — it is most of the key, and keys are most of the
/// index.
fn synth_path(i: u64) -> String {
    const EXT: [&str; 6] = ["rs", "png", "txt", "json", "bin", "md"];
    let d1 = i / 4096 % 256;
    let d2 = i / 16 % 256;
    format!(
        "project_{d1:03}/module_{d2:03}/source_file_{i:08}.{}",
        EXT[(i % 6) as usize]
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let files: u64 = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);
    let batch: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100_000);
    let cache_mib: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);
    // Compaction costs tens of seconds and is not wanted while tuning.
    let do_compact: bool = args.get(4).map(|s| s != "0").unwrap_or(true);

    let dir = std::env::temp_dir().join("syncapp-index-bench");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create bench dir");
    let db_path = dir.join("index.redb");

    println!("  files       {}", human_count(files));
    println!("  batch       {}", human_count(batch));
    println!("  page cache  {cache_mib} MiB");
    println!("  path        {}", db_path.display());
    println!();

    let mut index = Index::open(&db_path, cache_mib * 1024 * 1024).expect("open index");

    // ---- ingest -----------------------------------------------------------
    let mut rng = Rng::new(0x1DEA);
    let started = Instant::now();
    let mut done = 0u64;
    let mut sample_paths: Vec<String> = Vec::new();
    let mut sample_ids: Vec<u64> = Vec::new();
    let mut sample_hash = [0u8; 32];

    while done < files {
        let end = (done + batch).min(files);
        let mut ing = index.ingest().expect("begin ingest");
        for i in done..end {
            let path = synth_path(i);
            let mut content_hash = [0u8; 32];
            content_hash[0..8].copy_from_slice(&rng.next_u64().to_le_bytes());
            content_hash[8..16].copy_from_slice(&i.to_le_bytes());

            let meta = FileMeta {
                size: 1024 + rng.below(60 * 1024),
                mtime_ns: 1_700_000_000_000_000_000 + i as i64,
                file_id: i + 1,
                content_hash: syncapp_core::index::ContentHash::from_stored(content_hash),
                version: 1,
                generation: 1,
                flags: 0,
            };
            // Keep a scattered handful to probe lookups with afterwards.
            if i % (files / 20).max(1) == 0 {
                sample_paths.push(path.clone());
                sample_ids.push(meta.file_id);
                sample_hash = content_hash;
            }
            ing.put(FOLDER, &path, &meta).expect("put");
        }
        ing.commit().expect("commit");
        done = end;

        let el = started.elapsed();
        print!(
            "\r  ingested {} / {}  ({:.0}/sec, {})   ",
            human_count(done),
            human_count(files),
            done as f64 / el.as_secs_f64(),
            human_bytes(peak_rss_bytes().unwrap_or(0))
        );
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }
    let ingest_time = started.elapsed();
    println!();
    println!();

    let grown = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

    // Copy-on-write leaves the file much larger than its contents. Measure both:
    // the grown size is what a scan actually costs in disk space, the compacted
    // size is what the data is worth.
    let t = Instant::now();
    if do_compact {
        index.compact().expect("compact");
    }
    let compact_time = t.elapsed();
    let on_disk = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let rss = peak_rss_bytes().unwrap_or(0);

    // ---- lookups ----------------------------------------------------------
    let t = Instant::now();
    for p in &sample_paths {
        let got = index.get(FOLDER, p).expect("get");
        assert!(got.is_some(), "missing {p}");
    }
    let get_ns = t.elapsed().as_nanos() as f64 / sample_paths.len().max(1) as f64;

    let t = Instant::now();
    for id in &sample_ids {
        let got = index.path_of(FOLDER, *id).expect("path_of");
        assert!(got.is_some(), "missing id {id}");
    }
    let byid_ns = t.elapsed().as_nanos() as f64 / sample_ids.len().max(1) as f64;

    let t = Instant::now();
    let hits = index
        .by_hash(&syncapp_core::index::ContentHash::from_stored(sample_hash))
        .expect("by_hash");
    let byhash_us = t.elapsed().as_secs_f64() * 1e6;

    let t = Instant::now();
    let sub = index.scan_prefix(FOLDER, "project_001/").expect("scan");
    let scan_ms = t.elapsed().as_secs_f64() * 1e3;

    // ---- report -----------------------------------------------------------
    let target_rss = 200 * 1024 * 1024u64;
    println!("== ingest ==");
    println!("  entries          {}", human_count(files));
    println!("  time             {:.1} s", ingest_time.as_secs_f64());
    println!(
        "  rate             {:.0} entries/sec",
        files as f64 / ingest_time.as_secs_f64()
    );
    println!("  on disk, grown   {}", human_bytes(grown));
    println!(
        "  after compaction {}  ({:.1} s)",
        human_bytes(on_disk),
        compact_time.as_secs_f64()
    );
    println!("  bytes per entry  {}", on_disk / files.max(1));
    println!();
    println!("== memory ==");
    println!("  peak RSS         {}", human_bytes(rss));
    println!("  target           {}", human_bytes(target_rss));
    println!(
        "  verdict          {}",
        if rss <= target_rss {
            "PASS"
        } else {
            "OVER TARGET"
        }
    );
    println!();
    println!("== lookups ==");
    println!("  get by path      {get_ns:.0} ns");
    println!("  path by file id  {byid_ns:.0} ns");
    println!("  by content hash  {byhash_us:.0} us  ({} hit)", hits.len());
    println!(
        "  prefix scan      {scan_ms:.1} ms  ({} entries)",
        human_count(sub.len() as u64)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
