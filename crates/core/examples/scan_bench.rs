//! Walk, hash and index a real tree — twice.
//!
//! The first pass is the cold cost. The second is the one that matters day to
//! day: if the stat tuple is trusted, it should read no file contents at all,
//! and the difference between the two is the whole argument for keeping an
//! index. Phase 0's targets, on the same hardware: cold scan of 2M files under
//! 6 m 30 s on SATA, and under 200 MiB resident for the entire process — not
//! just the index, which measured 98 MiB on its own.
//!
//! ```text
//! cargo run -p syncapp-core --release --example scan_bench -- <path> [threads]
//! ```

use std::path::PathBuf;
use std::time::Instant;

use syncapp_core::index::Index;
use syncapp_core::scanner::{ScanStats, Scanner};
use syncapp_core::util::{human_bytes, human_count, peak_rss_bytes};
use syncapp_core::walk;

const FOLDER: u64 = 1;

fn report(label: &str, st: &ScanStats, elapsed: std::time::Duration, w: &walk::WalkStats) {
    use std::sync::atomic::Ordering::Relaxed;
    let secs = elapsed.as_secs_f64();
    println!();
    println!("== {label} ==");
    println!("  files seen        {}", human_count(st.seen));
    println!("  directories       {}", human_count(w.dirs.load(Relaxed)));
    println!(
        "  symlinks          {}",
        human_count(w.symlinks.load(Relaxed))
    );
    println!(
        "  unchanged         {}  (contents never read)",
        human_count(st.unchanged)
    );
    println!(
        "  hashed            {}  ({})",
        human_count(st.hashed),
        human_bytes(st.bytes_hashed)
    );
    println!(
        "  vanished mid-scan {}  ({:.3}%)",
        human_count(st.vanished),
        st.vanished_ratio() * 100.0
    );
    println!("  deleted           {}", human_count(st.deleted));
    if st.errors > 0 {
        println!("  errors            {}", human_count(st.errors));
    }
    if w.errors.load(Relaxed) > 0 {
        println!(
            "  walk errors       {}",
            human_count(w.errors.load(Relaxed))
        );
    }
    println!("  elapsed           {secs:.1} s");
    println!("  files/sec         {:.0}", st.seen as f64 / secs);
    if st.bytes_hashed > 0 {
        println!(
            "  MiB/sec hashed    {:.1}",
            st.bytes_hashed as f64 / (1024.0 * 1024.0) / secs
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(args.get(1).cloned().unwrap_or_else(|| {
        eprintln!("usage: scan_bench <path> [threads]");
        std::process::exit(2);
    }));
    let threads: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    if !root.is_dir() {
        eprintln!("not a directory: {}", root.display());
        std::process::exit(2);
    }

    let db_dir = std::env::temp_dir().join("syncapp-scan-bench");
    let _ = std::fs::remove_dir_all(&db_dir);
    std::fs::create_dir_all(&db_dir).expect("create bench dir");
    let db_path = db_dir.join("index.redb");

    println!("  root     {}", root.display());
    println!("  index    {}", db_path.display());
    println!(
        "  threads  {}",
        if threads == 0 {
            "auto".into()
        } else {
            threads.to_string()
        }
    );

    let index = Index::open_default(&db_path).expect("open index");

    // ---- cold ------------------------------------------------------------
    let w = walk::walk(&root, threads);
    let stats = w.stats.clone();
    let t = Instant::now();
    let cold = Scanner::new(&index, FOLDER)
        .scan(w, |e| walk::hash_file(&root, e))
        .expect("cold scan");
    let cold_time = t.elapsed();
    report("cold scan", &cold, cold_time, &stats);
    let rss_cold = peak_rss_bytes().unwrap_or(0);
    let disk = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);

    // ---- warm ------------------------------------------------------------
    let w = walk::walk(&root, threads);
    let stats = w.stats.clone();
    let t = Instant::now();
    let warm = Scanner::new(&index, FOLDER)
        .scan(w, |e| walk::hash_file(&root, e))
        .expect("warm scan");
    let warm_time = t.elapsed();
    report("warm scan", &warm, warm_time, &stats);

    // ---- verdict ---------------------------------------------------------
    let rss = peak_rss_bytes().unwrap_or(0);
    let target = 200 * 1024 * 1024u64;
    println!();
    println!("== totals ==");
    println!("  index on disk     {}", human_bytes(disk));
    println!("  bytes per file    {}", disk / cold.seen.max(1));
    println!("  peak RSS (cold)   {}", human_bytes(rss_cold));
    println!("  peak RSS (both)   {}", human_bytes(rss));
    println!("  target            {}", human_bytes(target));
    println!(
        "  memory verdict    {}",
        if rss <= target { "PASS" } else { "OVER TARGET" }
    );
    println!(
        "  warm speedup      {:.1}x  ({:.1} s against {:.1} s)",
        cold_time.as_secs_f64() / warm_time.as_secs_f64().max(1e-9),
        warm_time.as_secs_f64(),
        cold_time.as_secs_f64()
    );
    println!(
        "  warm re-reads     {}  {}",
        human_count(warm.hashed),
        if warm.hashed == 0 {
            "- nothing was opened, which is the point"
        } else {
            "- files whose stat moved between the two passes"
        }
    );

    let _ = std::fs::remove_dir_all(&db_dir);
}
