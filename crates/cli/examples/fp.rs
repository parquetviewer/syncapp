//! Per-directory fingerprints of an index, tombstones included — for finding
//! WHERE two indexes disagree when their counts happen to match. Read only.
//!
//! Summary mode:  fp <index.redb> <folder-id>
//!   one line per directory: xor-of-entry-hashes, entry count, dir
//! Dump mode:     fp <index.redb> <folder-id> <prefix>
//!   every entry under the prefix: live/tomb, hash prefix, path
use syncapp_core::index::Index;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let index = Index::open_default(std::path::Path::new(&a[0])).expect("open index");
    let folder = a[1].parse().unwrap();

    if let Some(prefix) = a.get(2) {
        for (path, meta) in index.scan_prefix(folder, prefix).expect("scan") {
            let h: String = meta.claim().fingerprint_bytes()[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!(
                "{} {} {}",
                if meta.is_deleted() { "tomb" } else { "live" },
                h,
                path
            );
        }
        return;
    }

    use std::collections::HashMap;
    let mut acc: HashMap<String, ([u8; 16], u64)> = HashMap::new();
    for (path, meta) in index.scan_prefix(folder, "").expect("scan") {
        let mut hasher = blake3::Hasher::new();
        hasher.update(path.as_bytes());
        hasher.update(&meta.claim().fingerprint_bytes());
        let digest = hasher.finalize();
        let h: [u8; 16] = digest.as_bytes()[..16].try_into().unwrap();
        // Fold into every ancestor, so a difference can be walked downward.
        let mut fold = |dir: &str| {
            let e = acc.entry(dir.to_string()).or_insert(([0u8; 16], 0));
            for i in 0..16 {
                e.0[i] ^= h[i];
            }
            e.1 += 1;
        };
        fold("");
        for (i, c) in path.char_indices() {
            if c == '/' {
                fold(&path[..i]);
            }
        }
    }
    let mut rows: Vec<_> = acc.into_iter().collect();
    rows.sort_by(|x, y| x.0.cmp(&y.0));
    for (dir, (h, n)) in rows {
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex} {n}\t{dir}");
    }
}
