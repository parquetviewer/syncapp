//! Печатает вектор версий и хэш одного пути из индекса. Только чтение.
//!
//! cargo run --release --example vv -- <index.redb> <folder-id> <путь>
use syncapp_core::index::Index;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (db, folder, path) = (&a[0], a[1].parse::<u64>().unwrap(), &a[2]);
    let index = Index::open_default(std::path::Path::new(db)).expect("открыть индекс");
    let meta = index.get(folder, path).expect("get");
    let vv = index.version_of(folder, path).expect("version");
    match meta {
        Some(m) => {
            let h: String = m.content_hash.as_bytes()[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            println!("путь     {path}");
            println!("хэш      {h}");
            println!("размер   {}", m.size);
            println!("mtime    {} ns", m.mtime_ns);
            println!("флаги    {}", m.flags);
            println!("версия   {}", m.version);
            println!("история  {vv:?}");
        }
        None => println!("{path}: в индексе нет"),
    }
}
