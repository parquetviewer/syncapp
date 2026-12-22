//! The real parallel directory walk.
//!
//! Produces [`ScanEntry`] values for [`crate::scanner::Scanner`]. Kept separate
//! from the scanner so the scanning logic can be tested against synthetic
//! entries, and so this file stays the only place that knows how a platform
//! reports file identity.
//!
//! # Backpressure is not optional
//!
//! Phase 0 measured the walk at ~1.1M entries/sec and the index at ~37k/sec
//! (§3, milestone 2). Handing them an unbounded channel would let two million
//! entries pile up in it — hundreds of megabytes, against a 200 MiB budget for
//! the whole process. The channel is bounded so the walk blocks on the index
//! instead of racing ahead of it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::UNIX_EPOCH;

use ignore::{WalkBuilder, WalkState};

use crate::index::FileId;
use crate::scanner::ScanEntry;

/// Entries in flight between the walk and the consumer. Enough to keep the
/// index fed without letting the walk run away with memory.
const QUEUE: usize = 8192;

/// Counters the walk itself owns. Anything content-related belongs to the
/// scanner.
#[derive(Debug, Default)]
pub struct WalkStats {
    pub dirs: AtomicU64,
    pub symlinks: AtomicU64,
    /// Directories that could not be read, permissions being the usual cause.
    pub errors: AtomicU64,
    /// Temporaries of the engine's own, left by a write that was cut off. Not
    /// part of the folder; [`crate::scanner::Scanner::scan_folder`] removes
    /// the old ones.
    pub leftovers: std::sync::Mutex<Vec<PathBuf>>,
}

pub struct Walk {
    rx: std::sync::mpsc::Receiver<ScanEntry>,
    pub stats: Arc<WalkStats>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Iterator for Walk {
    type Item = ScanEntry;
    fn next(&mut self) -> Option<ScanEntry> {
        self.rx.recv().ok()
    }
}

impl Drop for Walk {
    fn drop(&mut self) {
        // Draining first stops the walker threads blocking on a full channel
        // forever when a consumer gives up early.
        while self.rx.recv().is_ok() {}
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Starts walking `root`. Symlinks are not followed.
///
/// `threads` of 0 means one per logical CPU. Phase 0 found no benefit beyond
/// that on cold reads — the drive is the limit, not concurrency (§3).
pub fn walk(root: &Path, threads: usize) -> Walk {
    walk_with(root, threads, None)
}

/// [`walk`], pruning anything the folder's `.syncignore` matches.
///
/// Pruning here rather than filtering afterwards is the point: an ignored
/// `.git/` holds hundreds of thousands of objects, and not descending is the
/// difference between a rule that costs a name check and one that still walks
/// the tree it exists to skip. The scanner filters again on its side —
/// entries reach it from watcher feeds too, which never pass through here.
pub fn walk_with(
    root: &Path,
    threads: usize,
    rules: Option<std::sync::Arc<crate::ignore_rules::IgnoreRules>>,
) -> Walk {
    walk_from(root, root.to_path_buf(), threads, rules)
}

/// Walks one subdirectory, `dir`, relative to the folder `root`: the entries
/// come out with folder-relative paths, and the folder's rules apply as they
/// would in a full walk — the directory itself included, so a tree moved to
/// a place the rules ignore is not walked at all.
///
/// For a directory that moved, whose files the change feed cannot name. See
/// [`crate::watcher::Changes::trees`].
pub fn walk_under(
    root: &Path,
    dir: &str,
    threads: usize,
    rules: Option<std::sync::Arc<crate::ignore_rules::IgnoreRules>>,
) -> Walk {
    let start = full_path(root, dir);
    let ignored = is_control_path(dir)
        || rules
            .as_ref()
            .is_some_and(|r| r.matches_dir(Path::new(dir)));
    if ignored || !start.is_dir() {
        // Nothing to walk: an empty walk, so callers need no special case.
        let (_tx, rx) = sync_channel::<ScanEntry>(1);
        return Walk {
            rx,
            stats: Arc::new(WalkStats::default()),
            handle: None,
        };
    }
    walk_from(root, start, threads, rules)
}

fn walk_from(
    root: &Path,
    start: PathBuf,
    threads: usize,
    rules: Option<std::sync::Arc<crate::ignore_rules::IgnoreRules>>,
) -> Walk {
    let (tx, rx) = sync_channel::<ScanEntry>(QUEUE);
    let stats = Arc::new(WalkStats::default());
    let root = root.to_path_buf();
    let thread_stats = Arc::clone(&stats);

    let handle = std::thread::spawn(move || {
        WalkBuilder::new(&start)
            .threads(threads)
            .hidden(false)
            .parents(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .follow_links(false)
            // The engine's own directory is not part of the folder. Skipping it
            // is load-bearing rather than tidy: the trash holds files a deletion
            // just removed, so syncing it would hand every peer back the file
            // that was deleted, and quarantined conflict losers would be
            // re-shared as though they had won.
            .filter_entry({
                let root = root.clone();
                move |e| {
                    // Judged by the path from the folder root, not by depth:
                    // a walk can start below the root, and `.syncapp` is only
                    // the engine's at the top.
                    let Ok(rel) = e.path().strip_prefix(&root) else {
                        return true;
                    };
                    if rel.as_os_str().is_empty() {
                        return true; // the root itself is never a rule's subject
                    }
                    if rel == Path::new(crate::CONTROL_DIR) {
                        return false;
                    }
                    let Some(rules) = &rules else { return true };
                    let is_dir = e.file_type().is_some_and(|t| t.is_dir());
                    if is_dir {
                        !rules.matches_dir(rel)
                    } else {
                        !rules.matches(&rel.to_string_lossy().replace('\\', "/"))
                    }
                }
            })
            .build_parallel()
            .run(|| {
                let tx: SyncSender<ScanEntry> = tx.clone();
                let stats = Arc::clone(&thread_stats);
                let root = root.clone();
                Box::new(move |result| {
                    let entry = match result {
                        Ok(e) => e,
                        Err(_) => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            return WalkState::Continue;
                        }
                    };
                    let ft = match entry.file_type() {
                        Some(ft) => ft,
                        None => return WalkState::Continue, // the root itself
                    };
                    if ft.is_symlink() {
                        stats.symlinks.fetch_add(1, Ordering::Relaxed);
                        return WalkState::Continue;
                    }
                    if ft.is_dir() {
                        stats.dirs.fetch_add(1, Ordering::Relaxed);
                        return WalkState::Continue;
                    }
                    if !ft.is_file() {
                        return WalkState::Continue;
                    }

                    let meta = match entry.metadata() {
                        Ok(m) => m,
                        // Vanished between listing and stat. Routine on a live
                        // folder; the scanner counts the same race one step
                        // later, when it opens the file.
                        Err(_) => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            return WalkState::Continue;
                        }
                    };

                    let path = match relative(&root, entry.path()) {
                        Some(p) => p,
                        None => return WalkState::Continue,
                    };
                    if is_temp_path(&path) {
                        if let Ok(mut l) = stats.leftovers.lock() {
                            l.push(entry.path().to_path_buf());
                        }
                        return WalkState::Continue;
                    }

                    let scan_entry = ScanEntry {
                        path,
                        size: meta.len(),
                        mtime_ns: mtime_ns(&meta),
                        file_id: file_id(&meta),
                    };
                    // Blocks when the consumer is behind, which is the point.
                    // An error means the consumer is gone.
                    if tx.send(scan_entry).is_err() {
                        return WalkState::Quit;
                    }
                    WalkState::Continue
                })
            });
    });

    Walk {
        rx,
        stats,
        handle: Some(handle),
    }
}

/// Path relative to the root, `/`-separated.
///
/// Deliberately *not* Unicode-normalised. Phase 0 found macOS and Windows
/// disagree on NFD versus NFC, and a file named `é` will ping-pong forever
/// between them if the two ends compare different byte sequences. The fix
/// belongs on the wire — normalise to NFC when talking to a peer — while the
/// local index has to keep the on-disk form, because that is what will be
/// opened. Normalising here would break the second requirement to satisfy the
/// first.
fn relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut out = String::with_capacity(rel.as_os_str().len());
    for (i, comp) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&comp.as_os_str().to_string_lossy());
    }
    if out.is_empty() { None } else { Some(out) }
}

pub(crate) fn mtime_ns(meta: &std::fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_nanos().min(i64::MAX as u128) as i64,
            // Before 1970. Rare, but a negative timestamp is still a stable
            // comparison key, which is all this is used for.
            Err(e) => -(e.duration().as_nanos().min(i64::MAX as u128) as i64),
        },
        Err(_) => 0,
    }
}

/// The platform's stable file identity, or 0 when the walk cannot get one
/// cheaply.
#[cfg(unix)]
pub(crate) fn file_id(meta: &std::fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

/// Always zero on Windows.
///
/// `MetadataExt::file_index` would give it, and a `std::fs::metadata` call has
/// already opened a handle and asked — but it sits behind the unstable
/// `windows_by_handle` feature and is not available on stable. Fetching it
/// separately means `GetFileInformationByHandle` per file at ~100 µs, or 200
/// seconds across a 2M-file corpus, which is more than the scan itself.
///
/// The consequence is real and not merely cosmetic: the index's `byid` table
/// stays empty on Windows, so a deletion — which the journal reports as a bare
/// file reference number, the file being gone — cannot be turned back into a
/// path that way. It is recovered instead through the record's *parent*
/// reference number: the containing directory usually still exists and can be
/// opened, and re-listing it against the index finds what disappeared. See
/// [`crate::watcher::Changes::dirs`].
#[cfg(windows)]
pub(crate) fn file_id(_meta: &std::fs::Metadata) -> FileId {
    0
}

/// Direct children of one directory, as paths relative to the root.
///
/// Used to work out what a directory lost: the watcher can say "something in
/// here changed" when it cannot say what, and comparing this against the index
/// is what turns that into a list of deletions.
pub fn list_dir(root: &Path, rel: &str) -> std::io::Result<Vec<String>> {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        full_path(root, rel)
    };
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push(if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        });
    }
    Ok(out)
}

/// Whether a folder-relative path belongs to the engine rather than the folder.
///
/// The walk above prunes [`crate::CONTROL_DIR`] before descending into it, which
/// is the fast way to say this and only works when walking from the root. The
/// change feed does not walk: it is handed paths, and among them every write the
/// daemon itself makes — into the trash, into partials, into the conflict
/// quarantine. Those need the same answer, so the rule is written once here and
/// the walk's pruning is checked against it in the tests.
///
/// Keeping them out is load-bearing rather than tidy. A quarantined conflict
/// loser that gets indexed becomes an ordinary file: it syncs to the peer, lands
/// in *that* machine's quarantine directory, and now the copy that lost has been
/// handed to everybody — precisely what putting it outside the folder was meant
/// to prevent. Trash entries are worse: they hand back the file a deletion just
/// removed.
///
/// So is a temporary the applier is writing beside its destination: for the
/// moment it exists it is half of somebody else's file.
pub fn is_control_path(rel: &str) -> bool {
    let rel = rel.strip_prefix('/').unwrap_or(rel);
    if is_temp_path(rel) {
        return true;
    }
    match rel.strip_prefix(crate::CONTROL_DIR) {
        // The directory itself, or anything beneath it. A file merely *starting*
        // with those characters — `.syncapp-notes.txt` — is an ordinary file.
        Some(rest) => rest.is_empty() || rest.starts_with(['/', '\\']),
        None => false,
    }
}

/// How the name of every temporary the engine writes into the folder begins.
///
/// A file is staged beside its destination, not in [`crate::CONTROL_DIR`]:
/// that is what gives it the destination's volume, so the rename stays atomic,
/// and the destination directory's inherited permissions. It used to be called
/// `<name>.tmp`, which is a name people use — receiving `report.txt` wrote
/// over a `report.txt.tmp` of the user's own and then renamed it away.
pub const TEMP_PREFIX: &str = ".syncapp-tmp-";

/// The temporary for a destination: short and of one length whatever the
/// destination is called, so a name already as long as the disk allows can
/// still be staged.
pub fn temp_name(rel: &str) -> String {
    let hash = blake3::hash(rel.as_bytes()).to_hex();
    format!("{TEMP_PREFIX}{}", &hash[..24])
}

/// Whether a folder-relative path is one of those.
pub fn is_temp_path(rel: &str) -> bool {
    rel.rsplit(['/', '\\'])
        .next()
        .is_some_and(|n| n.starts_with(TEMP_PREFIX))
}

/// Whether the folder itself can be read at all.
///
/// Asked before anything missing from it is called deleted. A drive that was
/// unplugged and a share that dropped answer "not found" for every path in
/// them, exactly as a folder somebody emptied does.
pub fn folder_is_there(root: &Path) -> bool {
    std::fs::read_dir(root).is_ok()
}

/// What stands on disk at a path the index or the change feed named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Look {
    /// A file, under exactly this name.
    File(ScanEntry),
    /// Nothing of this name: deleted, moved away, or renamed in case only.
    Gone,
    /// The disk would not say: no permission, a device error. **Not** a
    /// deletion — the file may be there in full.
    Unknown,
}

/// Answers [`Look`] for many paths, reading each directory at most once.
///
/// Every deletion this engine records passes through here, because a deletion
/// is the one conclusion that travels: recorded wrongly on one machine, it
/// removes a file from all of them. "The walk did not list it" and "it could
/// not be opened" both used to count.
pub struct Looker<'a> {
    root: &'a Path,
    spellings: Spellings,
}

impl<'a> Looker<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self {
            root,
            spellings: Spellings::default(),
        }
    }

    pub fn look(&mut self, rel: &str) -> Look {
        match std::fs::metadata(full_path(self.root, rel)) {
            Ok(m) if m.is_file() => {
                if self.elsewhere(rel) {
                    return Look::Gone;
                }
                Look::File(ScanEntry {
                    path: rel.to_string(),
                    size: m.len(),
                    mtime_ns: mtime_ns(&m),
                    file_id: file_id(&m),
                })
            }
            // A directory, or something that is no file at all, stands there.
            Ok(_) => Look::Gone,
            Err(e) if is_absent(&e) => Look::Gone,
            Err(_) => Look::Unknown,
        }
    }

    /// Whether anything, file or directory, stands at exactly this name — or
    /// might, when the disk will not say.
    pub fn stands(&mut self, rel: &str) -> bool {
        match std::fs::metadata(full_path(self.root, rel)) {
            Ok(_) => !self.elsewhere(rel),
            Err(e) => !is_absent(&e),
        }
    }

    fn elsewhere(&mut self, rel: &str) -> bool {
        let root = self.root;
        self.spellings
            .other(rel, |dir| {
                let at = if dir.is_empty() {
                    root.to_path_buf()
                } else {
                    full_path(root, dir)
                };
                let mut names = Vec::new();
                for e in std::fs::read_dir(at).ok()? {
                    names.push(e.ok()?.file_name().to_string_lossy().into_owned());
                }
                Some(names)
            })
            .is_some()
    }
}

/// An error that says there is no such file, rather than that it could not be
/// got at. A path running through what is now a file is absent too.
pub(crate) fn is_absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// How names are really spelled on disk.
///
/// Windows and macOS open `notes.txt` when asked for `Notes.txt`. The index
/// holds those as two paths, so after a rename that changed only the case both
/// looked alive — and the deletion of the old spelling, reaching the other
/// machine, removed the file under the new one.
#[derive(Debug, Default)]
pub(crate) struct Spellings {
    /// Per directory: lower-cased name → the spellings present. `None` where
    /// the directory could not be read.
    dirs: HashMap<String, Option<HashMap<String, Vec<String>>>>,
}

impl Spellings {
    /// The name `rel` really goes by, when that is a different one.
    ///
    /// Only for a path the disk answered for. `None` means "as asked, or
    /// cannot tell": another spelling has to be *seen* before the one asked
    /// for is called absent, so a file created since the directory was read is
    /// not mistaken for one that has gone.
    pub(crate) fn other(
        &mut self,
        rel: &str,
        mut list: impl FnMut(&str) -> Option<Vec<String>>,
    ) -> Option<String> {
        let mut actual = String::with_capacity(rel.len());
        let mut differs = false;
        for want in rel.split('/') {
            let names = self.dirs.entry(actual.clone()).or_insert_with(|| {
                let mut by_lower: HashMap<String, Vec<String>> = HashMap::new();
                for n in list(&actual)? {
                    by_lower.entry(n.to_lowercase()).or_default().push(n);
                }
                Some(by_lower)
            });
            let found = names
                .as_ref()
                .and_then(|m| m.get(&want.to_lowercase()))
                .filter(|v| !v.iter().any(|n| n == want))
                .and_then(|v| v.first());
            if !actual.is_empty() {
                actual.push('/');
            }
            match found {
                Some(n) => {
                    differs = true;
                    actual.push_str(n);
                }
                None => actual.push_str(want),
            }
        }
        differs.then_some(actual)
    }

    /// Forgets everything read, after the names were changed.
    pub(crate) fn clear(&mut self) {
        self.dirs.clear();
    }
}

/// Whether a path that arrived from a peer names something inside the folder,
/// and something this machine may be asked to write, delete or read there.
///
/// Every path off the wire is joined onto the folder root before anything is
/// done with it, and a join does not confine. `..` climbs out of the folder,
/// an absolute path or a drive letter replaces the root outright, and on
/// Windows a backslash is a separator that splitting on `/` never saw. With
/// none of that checked, a paired machine — compromised, or simply running a
/// bug — could write into the Startup folder, delete through a tombstone for
/// `../`, or read the device key through a block request, none of which
/// pairing for one folder was ever meant to allow.
///
/// The engine's own directory is refused too: a peer has no business in this
/// machine's trash, quarantine or partial transfers.
pub fn is_safe_rel(rel: &str) -> bool {
    // Comfortably above any real path, and a bound on what a peer can make
    // this side allocate per name.
    const MAX: usize = 4096;
    if rel.is_empty() || rel.len() > MAX || rel.contains('\0') {
        return false;
    }
    // On Windows a backslash separates and a colon names a drive or a data
    // stream. Elsewhere both are ordinary characters in a file name.
    if cfg!(windows) && rel.contains(['\\', ':']) {
        return false;
    }
    let sane = rel.split('/').all(|c| {
        !c.is_empty() && c != "." && c != ".." && !(cfg!(windows) && is_windows_device(c))
    });
    sane && !is_control_path(rel)
}

/// `CON`, `NUL`, `COM1` and the rest, with or without an extension: names
/// Windows opens as devices rather than files, wherever they are.
fn is_windows_device(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

/// Stats one path the watcher named. `None` when no file could be found there.
///
/// Says nothing about *why*, so it is not the thing to decide a deletion on:
/// that is [`Looker`].
pub fn stat_entry(root: &Path, rel: &str) -> Option<ScanEntry> {
    let full = full_path(root, rel);
    let meta = std::fs::metadata(&full).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(ScanEntry {
        path: rel.to_string(),
        size: meta.len(),
        mtime_ns: mtime_ns(&meta),
        file_id: file_id(&meta),
    })
}

/// Reads and hashes a file. The scanner calls this only when stat says
/// something moved.
pub fn hash_file(root: &Path, entry: &ScanEntry) -> std::io::Result<crate::index::ContentHash> {
    let path = full_path(root, &entry.path);
    // Phase 0: small files are faster read whole, and blake3's parallel path
    // must not be used inside an already-parallel context — it splits
    // recursively on the calling worker and overflows its stack (§3).
    const SMALL: u64 = 256 * 1024;
    if entry.size <= SMALL {
        let buf = std::fs::read(&path)?;
        Ok(crate::index::ContentHash::of(&buf))
    } else {
        let f = std::fs::File::open(&path)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(f)?;
        Ok(crate::index::ContentHash::finish(&hasher))
    }
}

pub fn full_path(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for comp in rel.split('/') {
        p.push(comp);
    }
    p
}
