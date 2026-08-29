//! Считает записи индекса под заданным префиксом. Только чтение.
//!
//! cargo run --release --example idx -- <index.redb> <folder-id> <префикс>
use syncapp_core::index::Index;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let index = Index::open_default(std::path::Path::new(&a[0])).expect("открыть индекс");
    let rows = index
        .scan_prefix(a[1].parse().unwrap(), &a[2])
        .expect("scan_prefix");
    let live = rows.iter().filter(|(_, m)| !m.is_deleted()).count();
    println!(
        "под «{}»: {} записей, из них живых {}",
        a[2],
        rows.len(),
        live
    );
    for (p, m) in rows.iter().take(12) {
        println!(
            "   {} {}",
            if m.is_deleted() {
                "надгробие"
            } else {
                "живой    "
            },
            p
        );
    }
}
