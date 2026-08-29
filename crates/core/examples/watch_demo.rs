//! The warm-start loop, end to end, against the real platform change feed.
//!
//! Scan a folder once, start watching, change some files, then bring the index
//! up to date **without walking the tree**. That is the whole point of the
//! watcher, and this is the smallest program that proves it works.
//!
//! ```text
//! cargo run -p syncapp-core --release --example watch_demo -- [scratch dir]
//! ```

use std::path::{Path, PathBuf};
use std::time::Instant;

use syncapp_core::index::Index;
use syncapp_core::scanner::{ScanEntry, Scanner};
use syncapp_core::util::human_count;
use syncapp_core::walk;
use syncapp_core::watcher::Watcher;

#[cfg(windows)]
use syncapp_core::watcher::usn::UsnWatcher;

const FOLDER: u64 = 1;

#[cfg(windows)]
fn start_watcher(root: &Path) -> Box<dyn Watcher> {
    Box::new(UsnWatcher::new(root).expect("open USN journal"))
}

#[cfg(target_os = "macos")]
fn start_watcher(root: &Path) -> Box<dyn Watcher> {
    Box::new(syncapp_core::watcher::fsevents::FsEventsWatcher::new(root).expect("start FSEvents"))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn start_watcher(_root: &Path) -> Box<dyn Watcher> {
    eprintln!("no change feed implemented for this platform");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = args
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap().join("watch-demo"));

    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("sub")).expect("create scratch dir");
    for i in 0..20 {
        std::fs::write(root.join(format!("f{i:02}.txt")), format!("original {i}"))
            .expect("seed file");
    }
    std::fs::write(root.join("sub/nested.txt"), "nested").expect("seed nested");

    let db_dir = std::env::temp_dir().join("syncapp-watch-demo");
    let _ = std::fs::remove_dir_all(&db_dir);
    std::fs::create_dir_all(&db_dir).expect("create index dir");
    let index = Index::open_default(&db_dir.join("index.redb")).expect("open index");

    println!("  root   {}", root.display());
    println!();

    // ---- 1. the one full scan ---------------------------------------------
    let t = Instant::now();
    let st = Scanner::new(&index, FOLDER)
        .scan(walk::walk(&root, 0), |e| walk::hash_file(&root, e))
        .expect("scan");
    println!(
        "  full scan     {} files in {:.0} ms",
        human_count(st.seen),
        t.elapsed().as_secs_f64() * 1000.0
    );

    // ---- 2. start watching, then change things ----------------------------
    let mut watcher = start_watcher(&root);

    std::fs::write(root.join("f03.txt"), "MODIFIED").expect("modify");
    std::fs::remove_file(root.join("f07.txt")).expect("delete");
    std::fs::write(root.join("brand_new.txt"), "new file").expect("create");
    std::fs::rename(root.join("f11.txt"), root.join("renamed.txt")).expect("rename");
    std::fs::write(root.join("sub/nested.txt"), "nested CHANGED").expect("modify nested");

    println!("  changed       1 modified, 1 deleted, 1 created, 1 renamed, 1 nested");
    println!();

    // ---- 3. poll ----------------------------------------------------------
    //
    // The USN journal is synchronous: whatever happened is already in it, and
    // the first poll returns everything. FSEvents is not — it delivers through
    // a run loop, so a poll issued immediately after the writes can legitimately
    // come back empty. Polling until something arrives keeps the demo honest on
    // both rather than making macOS look broken.
    let t = Instant::now();
    let settle = std::time::Duration::from_secs(5);
    let mut changes = syncapp_core::watcher::Changes::default();
    loop {
        changes.merge(watcher.poll().expect("poll"));
        if !changes.is_empty() || t.elapsed() > settle {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let poll_ms = t.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  poll          {} raw records -> {} distinct in {poll_ms:.1} ms",
        human_count(changes.records),
        human_count(changes.len() as u64)
    );
    if changes.needs_rescan {
        println!("  the feed lost track; a full rescan would be required");
        return;
    }

    // A deletion carries no name. On macOS the index supplies it from the file
    // id; on Windows the id is unknowable and the containing directory is
    // re-listed instead.
    let unresolved = changes.resolve_ids(&index, FOLDER).expect("resolve ids");
    println!(
        "  resolved      {} paths, {} dirs to re-list, {} ids the index had never seen",
        human_count(changes.paths.len() as u64),
        human_count(changes.dirs.len() as u64),
        human_count(unresolved as u64)
    );

    // ---- 4. bring the index up to date without walking --------------------
    let mut present: Vec<ScanEntry> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    for p in &changes.paths {
        match walk::stat_entry(&root, p) {
            Some(e) => present.push(e),
            None => gone.push(p.clone()),
        }
    }
    gone.extend(
        changes
            .deletions_in_dirs(&index, FOLDER, |d| walk::list_dir(&root, d))
            .expect("dir deletions"),
    );
    gone.sort();
    gone.dedup();

    let t = Instant::now();
    let st = Scanner::new(&index, FOLDER)
        .apply_changes(present, &gone, |e| walk::hash_file(&root, e))
        .expect("apply");
    let apply_ms = t.elapsed().as_secs_f64() * 1000.0;

    println!(
        "  applied       {} hashed, {} unchanged, {} deleted in {apply_ms:.1} ms",
        human_count(st.hashed),
        human_count(st.unchanged),
        human_count(st.deleted)
    );

    // Only now is it safe to save the position: the changes it covers are in
    // the index. Saving earlier would lose them on a crash in between.
    index
        .set_watch_position(FOLDER, &watcher.position())
        .expect("save position");

    // ---- 5. check ---------------------------------------------------------
    println!();
    let mut wrong = 0;
    let mut check = |what: &str, ok: bool| {
        println!("  {:<28} {}", what, if ok { "ok" } else { "WRONG" });
        if !ok {
            wrong += 1;
        }
    };
    check(
        "modified file updated",
        index
            .get(FOLDER, "f03.txt")
            .unwrap()
            .is_some_and(|m| m.size == "MODIFIED".len() as u64),
    );
    check(
        // A tombstone, not an absence, since deletions began to propagate.
        "deleted file tombstoned",
        index
            .get(FOLDER, "f07.txt")
            .unwrap()
            .is_some_and(|m| m.is_deleted()),
    );
    check(
        "created file indexed",
        index.get(FOLDER, "brand_new.txt").unwrap().is_some(),
    );
    check(
        "rename: old name tombstoned",
        index
            .get(FOLDER, "f11.txt")
            .unwrap()
            .is_some_and(|m| m.is_deleted()),
    );
    check(
        "rename: new name present",
        index.get(FOLDER, "renamed.txt").unwrap().is_some(),
    );
    check(
        "nested change picked up",
        index
            .get(FOLDER, "sub/nested.txt")
            .unwrap()
            .is_some_and(|m| m.size == "nested CHANGED".len() as u64),
    );
    check(
        "untouched file left alone",
        index.get(FOLDER, "f05.txt").unwrap().is_some(),
    );
    check("total count right", index.count(FOLDER).unwrap() == 21);

    println!();
    println!(
        "  {}",
        if wrong == 0 {
            "PASS - the index is current without a single directory walk"
        } else {
            "FAIL"
        }
    );

    let _ = std::fs::remove_dir_all(&db_dir);
    let _ = std::fs::remove_dir_all(&root);
    if wrong > 0 {
        std::process::exit(1);
    }
}
