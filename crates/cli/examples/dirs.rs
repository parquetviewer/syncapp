//! Live index entries counted per directory, for finding where two indexes
//! disagree. Read only.
//!
//! Run it on both machines and diff the output: the deepest directory whose
//! counts differ is where the missing file is. Counting per directory rather
//! than dumping paths keeps the answer small enough to carry over a slow link.
//!
//! cargo run --release --example dirs -- <index.redb> <folder-id>
use std::collections::HashMap;

use syncapp_core::index::Index;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let index = Index::open_default(std::path::Path::new(&a[0])).expect("открыть индекс");
    let rows = index
        .scan_prefix(a[1].parse().unwrap(), "")
        .expect("scan_prefix");

    let mut per_dir: HashMap<&str, u64> = HashMap::new();
    let mut live = 0u64;
    for (path, meta) in &rows {
        if meta.is_deleted() {
            continue;
        }
        live += 1;
        // Every ancestor, so a difference can be followed downwards.
        let mut end = 0;
        for (i, c) in path.char_indices() {
            if c == '/' {
                *per_dir.entry(&path[..i]).or_insert(0) += 1;
                end = i;
            }
        }
        let _ = end;
        *per_dir.entry("").or_insert(0) += 1;
    }

    let mut dirs: Vec<(&&str, &u64)> = per_dir.iter().collect();
    dirs.sort();
    for (dir, n) in dirs {
        println!("{n}\t{dir}");
    }
    eprintln!("живых записей: {live}, каталогов: {}", per_dir.len());
}
