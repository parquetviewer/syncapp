//! Random work on two peers, then the two properties that matter: they end up
//! holding the same files, and nothing anybody wrote is lost.
//!
//! Every other test in this crate is a scenario somebody thought of, and every
//! bug the live pair found was a scenario nobody had: a conflict over a file
//! big enough to travel as a block map, a revival landing mid-session, a
//! daemon killed between the bytes and the record. This one thinks of them by
//! the thousand. Each case is a seeded run of creations, edits, partial edits
//! of large files, deletions, renames of files and directories, copies and
//! touches on either peer, with sizes drawn around the boundaries that change
//! the code path (64 KiB, one block, two); between them the peers catch up by
//! full scan, by change feed, or not at all, and sync — sometimes to the end,
//! sometimes cut off part-way, sometimes while files are still changing.
//!
//! # The oracle
//!
//! The test keeps a history of its own. A write makes a version, and a version
//! is *superseded* when a person replaces it on a machine that holds it — by
//! writing over it, deleting it or moving it away. Two refinements keep the
//! history to what the engine can know. A person's own write that no index has
//! seen yet, replaced again, supersedes only that person's version: the same
//! bytes written independently on the other machine are not theirs to
//! replace. And bytes put back before the index looked are a replacement
//! undone — a file moved away and back between two looks at the disk is, to
//! the engine, a file nobody touched, and so it is to the test. Whatever is not
//! superseded is a head. At the end:
//!
//! - both folders are identical;
//! - a path whose heads include content holds one of them, and every other
//!   head with content is in a conflict copy on one of the two machines;
//! - a path whose heads are all deletions is gone;
//! - each index describes exactly what is on its disk;
//! - and a sync after that moves nothing.
//!
//! # What it still finds
//!
//! A few cases in a thousand outside the default seeds, all of one kind and
//! none losing bytes: two machines act on the same path within one sync — one
//! deletes or revives while the other's version is mid-conflict — and with no
//! clock to order them the engine keeps a file that was deleted, or puts the
//! older of two versions in the folder and the newer in the conflict folder.
//! Some are the oracle's own limits rather than the engine's. Recording more
//! history on the losing side removes some and adds others; the choice made is
//! the one that measured fewer. Seeds 10491, 12778 and 3554 are examples worth
//! replaying when the version rules change.
//!
//! A failure prints the seed and the operations; `SYNCAPP_FUZZ_SEED=<seed>`
//! replays that one case, `SYNCAPP_FUZZ_CASES=<n>` runs more, starting from
//! `SYNCAPP_FUZZ_FROM`, and `SYNCAPP_FUZZ_PATH=<path>` traces one path.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use syncapp_core::fs::RealFs;
use syncapp_core::index::{FolderId, Index};
use syncapp_core::net::PeerId;
use syncapp_core::safety::DeletionGuard;
use syncapp_core::scanner::Scanner;
use syncapp_core::session::{Session, SessionStats};
use syncapp_core::watcher::Collector;
use syncapp_core::{CONTROL_DIR, walk};

const FOLDER: FolderId = 1;
const DIRS: &[&str] = &["", "d0", "d1", "d1/e", "d2"];
const TOP: &[&str] = &["d0", "d1", "d2", "d3", "d4"];
const NAMES: &[&str] = &["f0.txt", "f1.txt", "f2.bin", "f3.bin", "f4.py"];

struct Peer {
    _dir: tempfile::TempDir,
    root: PathBuf,
    index: Index,
    device: PeerId,
}

fn peer(tag: u8) -> Peer {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("folder");
    std::fs::create_dir_all(&root).unwrap();
    let index = Index::open(&dir.path().join("index.redb"), 4 << 20).expect("index");
    Peer {
        _dir: dir,
        root,
        index,
        device: PeerId::synthetic(tag),
    }
}

/// One write, as the test's own history knows it.
struct Version {
    path: String,
    content: Vec<u8>,
    hash: [u8; 32],
    /// Which peer's person wrote it.
    author: usize,
    /// The peers whose person replaced it, one bit each.
    superseded: u8,
    /// The same, for replacements of a copy an index had seen — the only
    /// ones the engine can carry over to an identical copy elsewhere.
    seen: u8,
    /// When it was written, on the counter `World::counter` runs.
    born: u64,
    /// Bytes put at a path whose deletion the author's index had seen: a
    /// revival — a restoration, or anything else moved or written there —
    /// which is its own event even when another machine holds the same bytes.
    /// Anything else with the same bytes as another machine's file is, to the
    /// engine, the same file.
    restored: bool,
    /// Replaced by a person on the other machine whose copy held the same
    /// bytes, with no way for the engine to order the two: a revival there
    /// carries nothing the replacing side could have received, so the
    /// replacement and the revival are concurrent to it, while the test's
    /// clock says otherwise. Either outcome is right; neither is checked.
    ambiguous: bool,
    /// The bytes it was written over, for an edit. A version whose bytes are
    /// exactly what an edit at the same path was made from is not lost: the
    /// edit carries it forward, whichever order the two happened in, and the
    /// edit's own fate is checked as its own.
    from: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug)]
enum CatchUp {
    Scan,
    Feed,
    Stale,
}

struct World {
    rng: StdRng,
    seed: u64,
    counter: u64,
    /// The counter when the latest session started: what another machine
    /// wrote before it could have reached this one, and nothing after.
    synced_at: u64,
    versions: Vec<Version>,
    /// Each peer's writes since its index last looked, by path: the versions
    /// only that peer's person can have replaced.
    own: [BTreeMap<String, Vec<u8>>; 2],
    /// Revivals on the other machine that a person's edit here replaced, kept
    /// with the edit until an index sees it. Replaced again first, the edit
    /// never existed for the engine: what it sees is the path emptying, which
    /// it cannot order against the revival.
    pending: [BTreeMap<String, Vec<usize>>; 2],
    /// What a change feed would have reported since the index last caught up.
    dirty: [BTreeSet<String>; 2],
    trees: [BTreeSet<String>; 2],
    log: Vec<String>,
    /// What the write in progress replaces. See [`Version::from`].
    from: Option<[u8; 32]>,
}

impl World {
    fn new(seed: u64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
            seed,
            counter: 0,
            synced_at: 0,
            versions: Vec::new(),
            own: Default::default(),
            pending: Default::default(),
            dirty: Default::default(),
            trees: Default::default(),
            log: Vec::new(),
            from: None,
        }
    }

    fn size(&mut self) -> usize {
        match self.rng.gen_range(0..100) {
            0..=2 => 0,
            3..=59 => self.rng.gen_range(1..400),
            60..=81 => self.rng.gen_range(65_537..140_000),
            82..=93 => *[65_535, 65_536, 65_537, 1_048_576, 1_048_577]
                .choose(&mut self.rng)
                .unwrap(),
            _ => self.rng.gen_range(1_048_577..2_300_000),
        }
    }

    /// Bytes nobody has written before, so a version is known by its content.
    fn body(&mut self, len: usize) -> Vec<u8> {
        self.counter += 1;
        if len == 0 {
            return Vec::new();
        }
        let tag = format!("[{}:{}]", self.seed, self.counter);
        tag.bytes().cycle().take(len.max(tag.len())).collect()
    }

    /// Peer `n`'s person is replacing `old` at `path`.
    /// `edit`: new bytes are going in, rather than the path emptying. An edit
    /// is made from the bytes it replaces, so it replaces every copy of them —
    /// a revival of the same bytes elsewhere included; only a deletion leaves
    /// a revival standing as the concurrent event it is.
    fn replacing(
        &mut self,
        peers: &[Peer; 2],
        n: usize,
        path: &str,
        old: Option<&[u8]>,
        edit: bool,
    ) {
        if let Some(old) = old {
            // Their own write, and no index has it yet: nobody else's copy of
            // the same bytes is theirs to replace.
            let own = self.own[n].get(path).is_some_and(|o| o == old)
                && indexed(&peers[n], path) != Some(*blake3::hash(old).as_bytes());
            // And of the other machine's versions with these bytes, only one
            // that is the same file to the engine: the same bytes written
            // there on their own are, a restoration there since the last sync
            // is a different event this person never saw.
            let unseen = if own {
                self.pending[n].remove(path).unwrap_or_default()
            } else {
                self.pending[n].remove(path);
                Vec::new()
            };
            for i in unseen {
                let v = &mut self.versions[i];
                v.superseded &= !(1 << n);
                v.seen &= !(1 << n);
                v.ambiguous = true;
            }
            let synced_at = self.synced_at;
            // The other machine's revival, received here: the row holds its
            // bytes with the revival's mark, its own bytes as parent — or
            // with a history that has seen everything the other machine's has.
            let old_hash = syncapp_core::index::ContentHash::of(old);
            let other = &peers[1 - n];
            let received_revival = indexed(&peers[n], path) == Some(*old_hash.as_bytes())
                && (peers[n].index.version_of(FOLDER, path).unwrap().parent() == Some(&old_hash)
                    || (indexed(other, path) == Some(*old_hash.as_bytes())
                        && matches!(
                            peers[n]
                                .index
                                .version_of(FOLDER, path)
                                .unwrap()
                                .compare(&other.index.version_of(FOLDER, path).unwrap()),
                            syncapp_core::versions::Order::Equal
                                | syncapp_core::versions::Order::Newer
                        )));
            let mut replaced_revivals = Vec::new();
            for (i, v) in self.versions.iter_mut().enumerate() {
                if v.path != path || v.content != old {
                    continue;
                }
                if v.author == n || (!own && (!v.restored || edit || received_revival)) {
                    v.superseded |= 1 << n;
                    if !own {
                        v.seen |= 1 << n;
                    }
                    if v.author != n && v.restored && edit {
                        replaced_revivals.push(i);
                    }
                } else if !own && v.born < synced_at {
                    v.ambiguous = true;
                }
            }
            if !replaced_revivals.is_empty() {
                self.pending[n].insert(path.to_string(), replaced_revivals);
            }
        }
        self.own[n].remove(path);
    }

    /// Peer `n`'s person put `content` at `path`. Bytes the peer's index
    /// already holds there were never gone as far as the engine knows: the
    /// replacement of them is undone, and nothing new was written.
    fn wrote(&mut self, peers: &[Peer; 2], n: usize, path: &str, content: &[u8]) {
        let hash = *blake3::hash(content).as_bytes();
        if indexed(&peers[n], path) == Some(hash) {
            for v in &mut self.versions {
                if v.path == path && v.hash == hash {
                    v.superseded &= !(1 << n);
                }
            }
            return;
        }
        let restored = peers[n]
            .index
            .get(FOLDER, path)
            .unwrap()
            .is_some_and(|m| m.is_deleted());
        // The same bytes at the same path, seen here for the first time, are
        // to the engine the same file as the other machine's — however they
        // got here. If that one was already replaced, so is this.
        let inherited = if restored {
            0
        } else {
            self.versions
                .iter()
                .filter(|v| v.author != n && v.path == path && v.hash == hash)
                .fold(0, |acc, v| acc | v.seen)
        };
        self.versions.push(Version {
            path: path.to_string(),
            content: content.to_vec(),
            hash,
            author: n,
            superseded: inherited,
            seen: inherited,
            born: self.counter,
            restored,
            ambiguous: false,
            from: self.from.take(),
        });
        self.own[n].insert(path.to_string(), content.to_vec());
    }

    fn new_path(&mut self, p: &Peer) -> String {
        let mut dirs: Vec<String> = DIRS.iter().map(|d| d.to_string()).collect();
        dirs.extend(dirs_of(p));
        let dir = dirs.choose(&mut self.rng).unwrap().clone();
        let name = NAMES.choose(&mut self.rng).unwrap();
        if dir.is_empty() {
            name.to_string()
        } else {
            format!("{dir}/{name}")
        }
    }

    fn free_path(&mut self, p: &Peer) -> Option<String> {
        (0..10)
            .map(|_| self.new_path(p))
            .find(|path| !full(p, path).exists() && !blocked(p, path))
    }

    /// Writes `content` at `path` on peer `n`, as a person or a program would.
    fn write(&mut self, peers: &[Peer; 2], n: usize, path: &str, content: &[u8]) {
        let p = &peers[n];
        if blocked(p, path) {
            return;
        }
        let old = read(p, path);
        self.replacing(peers, n, path, old.as_deref(), true);
        self.from = old.as_deref().map(|o| *blake3::hash(o).as_bytes());
        let f = full(p, path);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, content).unwrap();
        self.wrote(peers, n, path, content);
        self.dirty[n].insert(path.to_string());
    }

    fn op(&mut self, peers: &[Peer; 2], n: usize) {
        let p = &peers[n];
        let files = files_of(p);
        let pick = |w: &mut World| files.choose(&mut w.rng).cloned();
        match self.rng.gen_range(0..100) {
            // A new file, or a whole new content over an old one.
            0..=34 => {
                let path = if !files.is_empty() && self.rng.gen_bool(0.4) {
                    pick(self).unwrap()
                } else {
                    self.new_path(p)
                };
                let len = self.size();
                let body = self.body(len);
                self.log.push(format!("{n}: write {path} ({len} B)"));
                self.write(peers, n, &path, &body);
            }
            // A few bytes changed inside a large file: most of its blocks stay.
            35..=44 => {
                let large: Vec<String> = files
                    .iter()
                    .filter(|f| read(p, f).is_some_and(|c| c.len() > 2_000))
                    .cloned()
                    .collect();
                let Some(path) = large.choose(&mut self.rng).cloned() else {
                    return;
                };
                let mut body = read(p, &path).unwrap();
                let stamp = self.body(40);
                let at = self.rng.gen_range(0..body.len() - stamp.len());
                body[at..at + stamp.len()].copy_from_slice(&stamp);
                if self.rng.gen_bool(0.3) {
                    body.extend_from_slice(&stamp);
                }
                self.log.push(format!("{n}: patch {path} at {at}"));
                self.write(peers, n, &path, &body);
            }
            45..=56 => {
                let Some(path) = pick(self) else { return };
                let old = read(p, &path).unwrap();
                self.replacing(peers, n, &path, Some(&old), false);
                std::fs::remove_file(full(p, &path)).unwrap();
                self.dirty[n].insert(path.clone());
                self.log.push(format!("{n}: delete {path}"));
            }
            57..=66 => {
                let Some(from) = pick(self) else { return };
                let Some(to) = self.free_path(p) else { return };
                let content = read(p, &from).unwrap();
                std::fs::create_dir_all(full(p, &to).parent().unwrap()).unwrap();
                std::fs::rename(full(p, &from), full(p, &to)).unwrap();
                self.replacing(peers, n, &from, Some(&content), false);
                self.wrote(peers, n, &to, &content);
                self.dirty[n].insert(from.clone());
                self.dirty[n].insert(to.clone());
                self.log.push(format!("{n}: move {from} -> {to}"));
            }
            67..=74 => {
                let dirs = dirs_of(p);
                let Some(from) = dirs.choose(&mut self.rng).cloned() else {
                    return;
                };
                let Some(to) = TOP
                    .iter()
                    .map(|t| t.to_string())
                    .find(|t| !full(p, t).exists() && !t.starts_with(&from))
                else {
                    return;
                };
                let moved: Vec<(String, Vec<u8>)> = files
                    .iter()
                    .filter(|f| f.starts_with(&format!("{from}/")))
                    .map(|f| (f.clone(), read(p, f).unwrap()))
                    .collect();
                std::fs::rename(full(p, &from), full(p, &to)).unwrap();
                for (old, content) in moved {
                    let new = format!("{to}{}", &old[from.len()..]);
                    self.replacing(peers, n, &old, Some(&content), false);
                    self.wrote(peers, n, &new, &content);
                }
                self.trees[n].insert(from.clone());
                self.trees[n].insert(to.clone());
                self.log.push(format!("{n}: move dir {from} -> {to}"));
            }
            // The same bytes written again: the mtime moves, nothing else.
            75..=82 => {
                let Some(path) = pick(self) else { return };
                let content = read(p, &path).unwrap();
                std::fs::write(full(p, &path), &content).unwrap();
                self.dirty[n].insert(path.clone());
                self.log.push(format!("{n}: touch {path}"));
            }
            83..=90 => {
                let Some(from) = pick(self) else { return };
                let Some(to) = self.free_path(p) else { return };
                let content = read(p, &from).unwrap();
                self.log.push(format!("{n}: copy {from} -> {to}"));
                self.write(peers, n, &to, &content);
            }
            // Both machines arrive at the same bytes on their own.
            _ => {
                let path = self.new_path(p);
                let len = self.size();
                let body = self.body(len);
                self.log.push(format!("both: write {path} ({len} B)"));
                self.write(peers, 0, &path, &body);
                self.write(peers, 1, &path, &body);
            }
        }
    }

    fn catch_up(&mut self, peers: &[Peer; 2], n: usize, how: CatchUp) {
        let p = &peers[n];
        self.log.push(format!("{n}: index {how:?}"));
        if matches!(how, CatchUp::Stale) {
            return;
        }
        match how {
            CatchUp::Stale => unreachable!(),
            CatchUp::Scan => {
                Scanner::new(&p.index, FOLDER)
                    .device(p.device)
                    .scan(walk::walk(&p.root, 0), |e| walk::hash_file(&p.root, e))
                    .expect("scan");
            }
            CatchUp::Feed => {
                let mut c = Collector::new();
                for path in &self.dirty[n] {
                    c.insert_path(path.clone());
                }
                for t in &self.trees[n] {
                    c.insert_tree(t.clone());
                }
                c.finish()
                    .apply(&p.index, FOLDER, &p.root, p.device)
                    .expect("feed");
            }
        }
        self.own[n].clear();
        self.pending[n].clear();
        self.dirty[n].clear();
        self.trees[n].clear();
    }

    fn any_catch_up(&mut self) -> CatchUp {
        match self.rng.gen_range(0..100) {
            0..=49 => CatchUp::Scan,
            50..=84 => CatchUp::Feed,
            _ => CatchUp::Stale,
        }
    }
}

fn full(p: &Peer, rel: &str) -> PathBuf {
    walk::full_path(&p.root, rel)
}

/// What peer `p`'s index holds at `rel`, if it is a live file.
fn indexed(p: &Peer, rel: &str) -> Option<[u8; 32]> {
    p.index
        .get(FOLDER, rel)
        .unwrap()
        .filter(|m| !m.is_deleted())
        .map(|m| *m.content_hash.as_bytes())
}

fn live_rows(p: &Peer) -> BTreeMap<String, [u8; 32]> {
    let mut rows = BTreeMap::new();
    p.index
        .for_each(FOLDER, |path, meta| {
            if !meta.is_deleted() {
                rows.insert(path.to_string(), *meta.content_hash.as_bytes());
            }
            Ok(())
        })
        .unwrap();
    rows
}

fn read(p: &Peer, rel: &str) -> Option<Vec<u8>> {
    let f = full(p, rel);
    f.is_file().then(|| std::fs::read(f).unwrap())
}

/// A file on the way: some ancestor of `rel` is a file, or `rel` is a
/// directory. Neither can be written as a file.
fn blocked(p: &Peer, rel: &str) -> bool {
    if full(p, rel).is_dir() {
        return true;
    }
    let mut at = String::new();
    for part in rel.split('/').take(rel.split('/').count() - 1) {
        if !at.is_empty() {
            at.push('/');
        }
        at.push_str(part);
        if full(p, &at).is_file() {
            return true;
        }
    }
    false
}

fn files_of(p: &Peer) -> Vec<String> {
    let mut v: Vec<String> = walk::walk(&p.root, 0).map(|e| e.path).collect();
    v.sort();
    v
}

fn dirs_of(p: &Peer) -> Vec<String> {
    fn go(root: &Path, rel: &str, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(root.join(rel)) else {
            return;
        };
        for e in entries.flatten() {
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if rel.is_empty() && name == CONTROL_DIR {
                continue;
            }
            let sub = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            out.push(sub.clone());
            go(root, &sub, out);
        }
    }
    let mut out = Vec::new();
    go(&p.root, "", &mut out);
    out.sort();
    out
}

fn tree(p: &Peer) -> BTreeMap<String, Vec<u8>> {
    files_of(p)
        .into_iter()
        .map(|f| {
            let c = read(p, &f).unwrap();
            (f, c)
        })
        .collect()
}

fn conflict_copies(p: &Peer) -> Vec<Vec<u8>> {
    let dir = p.root.join(CONTROL_DIR).join("conflicts");
    std::fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .map(|e| std::fs::read(e.path()).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

struct Outcome {
    stats: (SessionStats, SessionStats),
    error: Option<String>,
    /// Both sides said they were finished. A session that was not cut and
    /// did not fail has no other way to end: one that simply stops talking
    /// is a daemon waiting two minutes for its stall detector, and deletions
    /// that are never applied because they wait for the end.
    done: bool,
}

/// One session between the two peers, started by `first`. `cut` abandons it
/// after that many frames; `live` keeps working on the folders while it runs.
fn session(
    peers: &[Peer; 2],
    w: &mut World,
    fs: &RealFs,
    first: usize,
    cut: Option<usize>,
    live: bool,
) -> Outcome {
    let (x, y) = (&peers[first], &peers[1 - first]);
    w.counter += 1;
    w.synced_at = w.counter;
    let mut sa = Session::new(fs, &x.index, FOLDER, &x.root)
        .deletion_guard(DeletionGuard::disabled())
        .device(x.device);
    let mut sb = Session::new(fs, &y.index, FOLDER, &y.root)
        .deletion_guard(DeletionGuard::disabled())
        .device(y.device);
    let mut run = || -> syncapp_core::session::Result<()> {
        let mut to_b = sa.start()?;
        let mut to_a = Vec::new();
        let mut moved = 0usize;
        loop {
            if cut.is_some_and(|c| moved >= c) || moved > 100_000 {
                return Ok(());
            }
            if live && w.rng.gen_bool(0.2) {
                let n = w.rng.gen_range(0..2);
                w.op(peers, n);
            }
            let (mut next_a, mut next_b) = (Vec::new(), Vec::new());
            for f in to_b.drain(..) {
                moved += 1;
                next_a.extend(sb.handle(f)?);
            }
            for f in to_a.drain(..) {
                moved += 1;
                next_b.extend(sa.handle(f)?);
            }
            if next_a.is_empty() && next_b.is_empty() {
                next_b.extend(sa.nudge());
                next_a.extend(sb.nudge());
                if next_a.is_empty() && next_b.is_empty() {
                    return Ok(());
                }
            }
            to_a = next_a;
            to_b = next_b;
        }
    };
    let error = run().err().map(|e| e.to_string());
    let (s1, s2) = (sa.stats(), sb.stats());
    let stats = if first == 0 { (s1, s2) } else { (s2, s1) };
    w.log.push(format!(
        "  -> received {}+{}, deleted {}+{}, conflicts {}+{}{}",
        stats.0.files_received,
        stats.1.files_received,
        stats.0.deletions_applied,
        stats.1.deletions_applied,
        stats.0.conflicts,
        stats.1.conflicts,
        error
            .as_deref()
            .map(|e| format!(", error: {e}"))
            .unwrap_or_default()
    ));
    probe(peers, w);
    let done = sa.is_done() && sb.is_done();
    Outcome { stats, error, done }
}

/// With `SYNCAPP_FUZZ_PATH` set, what each peer holds there, after each step.
fn probe(peers: &[Peer; 2], w: &mut World) {
    let Ok(path) = std::env::var("SYNCAPP_FUZZ_PATH") else {
        return;
    };
    let short = |h: &[u8]| {
        h[..3]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    for (n, p) in peers.iter().enumerate() {
        let disk = read(p, &path)
            .map(|c| format!("{} B {}", c.len(), short(blake3::hash(&c).as_bytes())))
            .unwrap_or_else(|| "-".into());
        let row = match p.index.get(FOLDER, &path).unwrap() {
            Some(m) if m.is_deleted() => {
                format!("deleted (was {})", short(m.content_hash.as_bytes()))
            }
            Some(m) => short(m.content_hash.as_bytes()),
            None => "-".into(),
        };
        let vv = p.index.version_of(FOLDER, &path).unwrap();
        w.log
            .push(format!("     [{n}] disk {disk} | index {row} {vv:?}"));
    }
    let heads: Vec<String> = w
        .versions
        .iter()
        .filter(|v| v.path == path)
        .map(|v| {
            format!(
                "{}{}@{}",
                if v.superseded != 0 { "~" } else { "" },
                short(&v.hash),
                v.author
            )
        })
        .collect();
    w.log.push(format!("     versions {heads:?}"));
}

fn quiet(o: &Outcome) -> bool {
    let (a, b) = &o.stats;
    o.error.is_none()
        && a.files_received + b.files_received == 0
        && a.deletions_applied + b.deletions_applied == 0
        && a.conflicts + b.conflicts == 0
        && a.quarantined + b.quarantined == 0
}

/// Runs one seeded case; `Err` says what broke.
fn case(seed: u64) -> Result<(), (String, Vec<String>)> {
    let fs = RealFs::new();
    let peers = [peer(b'a'), peer(b'b')];
    let mut w = World::new(seed);
    let steps = w.rng.gen_range(4..36);

    for _ in 0..steps {
        probe(&peers, &mut w);
        match w.rng.gen_range(0..100) {
            0..=59 => {
                let n = w.rng.gen_range(0..2);
                w.op(&peers, n);
            }
            60..=69 => {
                let n = w.rng.gen_range(0..2);
                let how = w.any_catch_up();
                w.catch_up(&peers, n, how);
            }
            _ => {
                for n in 0..2 {
                    let how = w.any_catch_up();
                    w.catch_up(&peers, n, how);
                }
                let first = w.rng.gen_range(0..2);
                let cut = w.rng.gen_bool(0.2).then(|| w.rng.gen_range(1..30));
                let live = w.rng.gen_bool(0.2);
                w.log.push(format!(
                    "sync from {first}{}{}",
                    cut.map(|c| format!(", cut at {c}")).unwrap_or_default(),
                    if live { ", files changing" } else { "" }
                ));
                let o = session(&peers, &mut w, &fs, first, cut, live);
                if cut.is_none() && o.error.is_none() && !o.done {
                    return Err((
                        "a session fell silent before both sides were finished".into(),
                        w.log,
                    ));
                }
                if let Some(e) = o.error {
                    w.log.push(format!("  session error: {e}"));
                }
            }
        }
    }

    // Nothing changes from here on. A correct pair settles in one sync and
    // proves it with the next.
    let mut settled = false;
    for round in 1..=3 {
        for n in 0..2 {
            w.catch_up(&peers, n, CatchUp::Scan);
        }
        let first = w.rng.gen_range(0..2);
        let o = session(&peers, &mut w, &fs, first, None, false);
        let (a, b) = &o.stats;
        w.log.push(format!(
            "settle {round} from {first}: received {}+{}, deleted {}+{}, conflicts {}+{}{}",
            a.files_received,
            b.files_received,
            a.deletions_applied,
            b.deletions_applied,
            a.conflicts,
            b.conflicts,
            o.error
                .as_deref()
                .map(|e| format!(", error: {e}"))
                .unwrap_or_default()
        ));
        if o.error.is_some() {
            return Err(("a session failed with nothing changing".into(), w.log));
        }
        if !o.done {
            return Err(("a session never finished with nothing changing".into(), w.log));
        }
        if quiet(&o) {
            settled = true;
            break;
        }
    }
    if !settled {
        return Err(("the pair never settles".into(), w.log));
    }

    let (ta, tb) = (tree(&peers[0]), tree(&peers[1]));
    if ta != tb {
        let only: Vec<String> = ta
            .keys()
            .chain(tb.keys())
            .filter(|k| ta.get(*k) != tb.get(*k))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        return Err((format!("the folders differ at {only:?}"), w.log));
    }

    for (n, p) in peers.iter().enumerate() {
        let indexed = live_rows(p);
        let on_disk: BTreeMap<String, [u8; 32]> = ta
            .iter()
            .map(|(k, v)| (k.clone(), *blake3::hash(v).as_bytes()))
            .collect();
        if indexed != on_disk {
            return Err((
                format!("peer {n}'s index does not describe its disk"),
                w.log,
            ));
        }
    }

    let copies: Vec<Vec<u8>> = peers.iter().flat_map(conflict_copies).collect();
    let mut paths: BTreeSet<String> = ta.keys().cloned().collect();
    paths.extend(w.versions.iter().map(|v| v.path.clone()));
    for path in paths {
        let heads: Vec<&Vec<u8>> = w
            .versions
            .iter()
            .filter(|v| v.path == path && v.superseded == 0 && !v.ambiguous)
            .map(|v| &v.content)
            .collect();
        let either: Vec<&Vec<u8>> = w
            .versions
            .iter()
            .filter(|v| v.path == path && v.superseded == 0 && v.ambiguous)
            .map(|v| &v.content)
            .collect();
        let held = ta.get(&path);
        // A path with heads may still be empty: the head that won was deleted
        // by someone who saw it, and the rest lost conflicts and sit in
        // conflict copies. The check below that every head is somewhere is
        // what catches a path emptied wrongly.
        match held {
            Some(c) if either.contains(&c) => {}
            Some(_) if heads.is_empty() => {
                return Err((format!("{path} came back after it was deleted"), w.log));
            }
            Some(c) if !heads.contains(&c) => {
                return Err((
                    format!("{path} holds a version somebody had already replaced"),
                    w.log,
                ));
            }
            _ => {}
        }
        let carried: Vec<[u8; 32]> = w
            .versions
            .iter()
            .filter(|v| v.path == path)
            .filter_map(|v| v.from)
            .collect();
        for h in heads {
            if held != Some(h)
                && !copies.contains(h)
                && !carried.contains(blake3::hash(h).as_bytes())
            {
                return Err((
                    format!(
                        "a version of {path} ({} B) was lost: not in the folder, not in a conflict copy",
                        h.len()
                    ),
                    w.log,
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn random_work_on_two_peers_converges_without_loss() {
    let one = std::env::var("SYNCAPP_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    let cases: u64 = std::env::var("SYNCAPP_FUZZ_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(150);
    let from: u64 = std::env::var("SYNCAPP_FUZZ_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let seeds: Vec<u64> = match one {
        Some(s) => vec![s],
        None => (from..from + cases).collect(),
    };
    let mut failures = Vec::new();
    for seed in seeds {
        if let Err((what, log)) = case(seed) {
            failures.push((seed, what, log));
        }
    }
    if let Some((seed, what, log)) = failures.first() {
        let summary: Vec<String> = failures
            .iter()
            .map(|(s, w, _)| format!("  seed {s}: {w}"))
            .collect();
        panic!(
            "{} of the cases failed:\n{}\n\nfirst, seed {seed}: {what}\n{}",
            failures.len(),
            summary.join("\n"),
            log.join("\n")
        );
    }
}
