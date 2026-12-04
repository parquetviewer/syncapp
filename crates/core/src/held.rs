//! What a held deletion would remove, in terms a person can judge.
//!
//! The guard holds a batch and asks a human, and for a long time the question
//! arrived with nothing to answer it with: a count, the guard's reason, and a
//! button. "11 140 deletions in one sync, at or above the limit of 10 000"
//! says that something large happened and nothing about what. The person
//! either pressed the button blind or went through two machines' folders by
//! hand to find out — the very digging the panel exists to save.
//!
//! Two things answer it.
//!
//! **Where.** Which directories the batch is in, and whether it is all of
//! each: "export-tg/exports/x — the whole folder" is recognisable at a glance
//! as the folder that was moved yesterday, and "the root — the whole folder"
//! is recognisable as a disaster.
//!
//! **Whether anything would be lost.** A folder that was moved or renamed is,
//! to the guard, a mass deletion of its old paths — and every one of those
//! files still exists under its new name. The index knows that without
//! reading a byte, because content hashes are indexed. A file whose bytes live
//! on elsewhere in the folder costs nothing to delete; a file that is the only
//! copy is the one worth a second look, and the report puts those first.
//!
//! The same report serves both machines. On the one holding the batch the
//! question is about its own live files. On the one whose deletions were
//! refused it is about what that machine deleted — a tombstone remembers the
//! bytes it removed — and whether those bytes are still there under another
//! name, which is what a move looks like from the side that made it.

use std::collections::{HashMap, HashSet};

use crate::index::{ContentHash, FolderId, Index, Result, Snapshot};

/// Paths looked up in the index, at most.
///
/// Each costs a handful of B-tree lookups; at this many the report takes
/// around a second, which is acceptable once per hold and not much more.
/// A larger batch — a wiped folder, typically — is examined as an evenly
/// spaced sample, which the report says. The directory breakdown is always
/// computed over every path: that part is arithmetic on strings.
pub const EXAMINE_MAX: usize = 50_000;

/// Directories a report lists by name; the rest are summed into one line.
pub const GROUPS_MAX: usize = 30;

/// Candidate copies looked at per file. A hash shared by more files than this
/// is either empty content, which is handled before any lookup, or something
/// duplicated so widely that the first few candidates already answer the
/// question.
const CANDIDATES_MAX: usize = 64;

/// Which machine is asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Side {
    /// The machine whose files the batch would remove. Each path is a live
    /// file here, and the question is whether its bytes survive elsewhere.
    #[default]
    Holding,
    /// The machine whose deletions were refused. Each path is a tombstone
    /// here, remembering the bytes it removed, and the question is whether
    /// those bytes are still here under another name.
    Deleting,
}

/// What became of one file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// The same bytes are live at this other path, outside the batch.
    CopyAt(String),
    /// Empty content. Nothing to lose, and nothing worth looking up — every
    /// empty file in the folder shares the hash.
    Empty,
    /// No other path in the folder holds these bytes.
    Only,
    /// Nothing to compare: not a live file here on the holding side, or a
    /// tombstone that does not remember what it removed on the deleting side.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFile {
    pub path: String,
    /// What the file holds, or held. On the deleting side a tombstone keeps
    /// no size, so this is the copy's when there is one and zero otherwise.
    pub size: u64,
    pub standing: Standing,
}

/// One directory of the batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldGroup {
    /// Relative to the folder. A child of [`HeldReport::common`], or that
    /// directory itself when `direct`.
    pub dir: String,
    /// The files lying directly in `dir`, not in any subdirectory of it.
    pub direct: bool,
    /// Paths of the batch in this group.
    pub files: u64,
    /// Of those examined: bytes that survive elsewhere, or empty files.
    pub safe: u64,
    /// Of those examined: the only copy.
    pub only: u64,
    /// Live files under `dir` on this machine, in the batch or not. On the
    /// holding side, equal to `files` means the batch is the whole directory;
    /// on the deleting side, zero means the directory is gone from here.
    pub live: u64,
    /// Where most of the copies are, laid out as they were here: what a
    /// directory that was moved or renamed looks like.
    pub moved_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeldReport {
    pub side: Side,
    /// Paths in the batch.
    pub total: u64,
    /// Paths looked up. Equal to `total` unless the batch was larger than
    /// [`EXAMINE_MAX`] and a sample was taken.
    pub examined: u64,
    /// Of those examined, by standing.
    pub copied: u64,
    pub empty: u64,
    pub only: u64,
    pub unknown: u64,
    /// Bytes in the files that are the only copy.
    pub only_bytes: u64,
    /// The deepest directory holding the whole batch. Empty is the folder
    /// itself.
    pub common: String,
    /// Live files under `common` on this machine.
    pub common_live: u64,
    /// Where the copies of the whole batch are, when they sit together.
    pub common_moved_to: Option<String>,
    /// The batch by child of `common`, largest first.
    pub groups: Vec<HeldGroup>,
    /// What did not fit in `groups`: how many directories, how many files.
    pub more_groups: u64,
    pub more_files: u64,
    /// Every file examined: the only copies first, then those with nothing
    /// to compare, then the rest, each by path.
    pub files: Vec<HeldFile>,
}

impl HeldReport {
    /// Examines a batch against this machine's index.
    ///
    /// `paths` is the batch as the guard held it. Order does not matter for
    /// the answer, but a sorted batch samples evenly across the folder when
    /// it is too large to examine whole.
    pub fn build(index: &Index, folder: FolderId, paths: &[String], side: Side) -> Result<Self> {
        let snap = index.snapshot()?;
        let in_batch: HashSet<&str> = paths.iter().map(String::as_str).collect();

        let mut report = HeldReport {
            side,
            total: paths.len() as u64,
            ..Default::default()
        };

        let common = common_dir(paths.iter().map(String::as_str));
        let mut groups: HashMap<GroupKey, Tally> = HashMap::new();
        for p in paths {
            groups.entry(group_key(&common, p)).or_default().files += 1;
        }

        let empty_hash = ContentHash::of(b"");
        let mut common_images: HashMap<String, u64> = HashMap::new();
        for p in sample(paths, EXAMINE_MAX) {
            let file = examine(&snap, folder, p, side, &empty_hash, &in_batch)?;
            let key = group_key(&common, p);
            let gdir = group_dir(&common, &key);
            let tally = groups.entry(key).or_default();
            match &file.standing {
                Standing::CopyAt(q) => {
                    report.copied += 1;
                    tally.safe += 1;
                    tally.copied += 1;
                    if let Some(image) = image_of(&gdir, p, q) {
                        *tally.images.entry(image).or_default() += 1;
                    }
                    if let Some(image) = image_of(&common, p, q) {
                        *common_images.entry(image).or_default() += 1;
                    }
                }
                Standing::Empty => {
                    report.empty += 1;
                    tally.safe += 1;
                }
                Standing::Only => {
                    report.only += 1;
                    report.only_bytes += file.size;
                    tally.only += 1;
                }
                Standing::Unknown => report.unknown += 1,
            }
            report.files.push(file);
        }
        report.examined = report.files.len() as u64;
        report.common_moved_to = dominant(&common_images, report.copied);

        // One pass over the common directory counts what lives under each
        // group, so "the whole directory" is a measured claim.
        snap.for_each_under(folder, &common, |path, meta| {
            if meta.is_deleted() {
                return;
            }
            report.common_live += 1;
            if let Some(t) = groups.get_mut(&group_key(&common, path)) {
                t.live += 1;
            }
        })?;

        let mut listed: Vec<HeldGroup> = groups
            .into_iter()
            .map(|(key, t)| HeldGroup {
                dir: group_dir(&common, &key),
                direct: matches!(key, GroupKey::Direct),
                files: t.files,
                safe: t.safe,
                only: t.only,
                live: t.live,
                moved_to: dominant(&t.images, t.copied),
            })
            .collect();
        listed.sort_by(|a, b| b.files.cmp(&a.files).then_with(|| a.dir.cmp(&b.dir)));
        for g in listed.iter().skip(GROUPS_MAX) {
            report.more_groups += 1;
            report.more_files += g.files;
        }
        listed.truncate(GROUPS_MAX);
        report.groups = listed;
        report.common = common;

        report.files.sort_by(|a, b| {
            rank(&a.standing)
                .cmp(&rank(&b.standing))
                .then_with(|| a.path.cmp(&b.path))
        });
        Ok(report)
    }

    /// Nothing examined would be lost: every file is empty or has its bytes
    /// elsewhere in the folder. The shape of a move or a rename.
    pub fn nothing_lost(&self) -> bool {
        self.examined > 0 && self.only == 0 && self.unknown == 0
    }
}

/// The order files are listed in: what deserves a look first.
fn rank(s: &Standing) -> u8 {
    match s {
        Standing::Only => 0,
        Standing::Unknown => 1,
        Standing::CopyAt(_) => 2,
        Standing::Empty => 3,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GroupKey {
    /// A file directly in the common directory.
    Direct,
    /// A child directory of the common one, by name.
    Child(String),
}

#[derive(Debug, Default)]
struct Tally {
    files: u64,
    safe: u64,
    /// The part of `safe` that has a copy, which is what `images` is out of.
    copied: u64,
    only: u64,
    live: u64,
    images: HashMap<String, u64>,
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

/// The deepest directory containing every path, compared by whole
/// components — `a/bc` and `a/bd` share `a`, not `a/b`.
fn common_dir<'a>(paths: impl IntoIterator<Item = &'a str>) -> String {
    let mut common: Option<Vec<&str>> = None;
    for p in paths {
        let dir = parent(p);
        let parts: Vec<&str> = if dir.is_empty() {
            Vec::new()
        } else {
            dir.split('/').collect()
        };
        common = Some(match common {
            None => parts,
            Some(mut c) => {
                let same = c.iter().zip(&parts).take_while(|(x, y)| x == y).count();
                c.truncate(same);
                c
            }
        });
        if common.as_ref().is_some_and(|c| c.is_empty()) {
            break;
        }
    }
    common.unwrap_or_default().join("/")
}

/// `path` relative to directory `dir`, or `None` when it is not under it.
fn under<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    if dir.is_empty() {
        return Some(path);
    }
    path.strip_prefix(dir)?.strip_prefix('/')
}

fn group_key(common: &str, path: &str) -> GroupKey {
    match under(common, path).and_then(|rel| rel.split_once('/')) {
        Some((child, _)) => GroupKey::Child(child.to_string()),
        None => GroupKey::Direct,
    }
}

fn group_dir(common: &str, key: &GroupKey) -> String {
    match key {
        GroupKey::Direct => common.to_string(),
        GroupKey::Child(c) if common.is_empty() => c.clone(),
        GroupKey::Child(c) => format!("{common}/{c}"),
    }
}

/// Where directory `dir` is in the tree of copy `q`, judging by file `p`:
/// when `q` ends with the part of `p` below `dir`, whatever precedes it is
/// that directory's new place. A copy under a different name says nothing
/// about where the directory went — it is a duplicate, not a move.
fn image_of(dir: &str, p: &str, q: &str) -> Option<String> {
    let rel = under(dir, p)?;
    if q == rel {
        return Some(String::new());
    }
    let place = q.strip_suffix(rel)?.strip_suffix('/')?;
    // A copy laid out exactly where the original is cannot be one: it would
    // be the original.
    (place != dir).then(|| place.to_string())
}

/// The image most copies agree on, when it is most of them.
fn dominant(images: &HashMap<String, u64>, of: u64) -> Option<String> {
    let (image, n) = images
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))?;
    (*n * 2 > of).then(|| image.clone())
}

/// Up to `max` paths, evenly spaced across the batch.
fn sample(paths: &[String], max: usize) -> impl Iterator<Item = &str> {
    let n = paths.len();
    let take = n.min(max);
    (0..take).map(move |i| paths[i * n / take.max(1)].as_str())
}

fn examine(
    snap: &Snapshot,
    folder: FolderId,
    path: &str,
    side: Side,
    empty_hash: &ContentHash,
    in_batch: &HashSet<&str>,
) -> Result<HeldFile> {
    let unknown = |path: &str| HeldFile {
        path: path.to_string(),
        size: 0,
        standing: Standing::Unknown,
    };
    let Some(meta) = snap.get(folder, path)? else {
        return Ok(unknown(path));
    };
    // The hash the batch is about: what the file holds on the holding side,
    // what the tombstone remembers removing on the deleting side. All zeros
    // is no content hash — an old tombstone that did not record what it
    // removed, or damage — and has nothing to compare.
    let wanted = match side {
        Side::Holding => !meta.is_deleted(),
        Side::Deleting => meta.is_deleted(),
    };
    if !wanted || meta.content_hash.is_zero() {
        return Ok(unknown(path));
    }
    let hash = meta.content_hash;
    let size = if meta.is_deleted() { 0 } else { meta.size };
    if hash == *empty_hash {
        return Ok(HeldFile {
            path: path.to_string(),
            size: 0,
            standing: Standing::Empty,
        });
    }

    // The candidate that shares the longest tail with this path: a moved
    // directory keeps its insides, so `old/x/photos/1.jpg` is the copy of
    // `x/photos/1.jpg` that says where `x` went, and some unrelated duplicate
    // of the same picture is not.
    let mut best: Option<(usize, String, u64)> = None;
    for q in snap.paths_with_hash(folder, &hash, CANDIDATES_MAX)? {
        if q == path || in_batch.contains(q.as_str()) {
            continue;
        }
        // The hash table is a lead, not a fact: confirm the row it points at
        // is live and still holds these bytes.
        let Some(m) = snap.get(folder, &q)? else {
            continue;
        };
        if m.is_deleted() || m.content_hash != hash {
            continue;
        }
        let tail = shared_tail(path, &q);
        if best.as_ref().is_none_or(|(t, _, _)| tail > *t) {
            best = Some((tail, q, m.size));
        }
    }
    Ok(match best {
        Some((_, q, copy_size)) => HeldFile {
            path: path.to_string(),
            size: if size == 0 { copy_size } else { size },
            standing: Standing::CopyAt(q),
        },
        None => HeldFile {
            path: path.to_string(),
            size,
            standing: Standing::Only,
        },
    })
}

/// Trailing path components two paths have in common.
fn shared_tail(a: &str, b: &str) -> usize {
    a.rsplit('/')
        .zip(b.rsplit('/'))
        .take_while(|(x, y)| x == y)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_common_directory_is_compared_by_whole_components() {
        assert_eq!(common_dir(["a/bc/1", "a/bd/2"]), "a");
        assert_eq!(common_dir(["a/b/1", "a/b/c/2"]), "a/b");
        assert_eq!(common_dir(["x/1", "y/2"]), "");
        assert_eq!(common_dir(["top.txt"]), "");
        assert_eq!(common_dir(["a/b/c/1"]), "a/b/c");
        assert_eq!(common_dir(std::iter::empty::<&str>()), "");
    }

    #[test]
    fn a_moved_directory_is_found_by_the_layout_of_its_copies() {
        assert_eq!(
            image_of("ex/x", "ex/x/photos/1.jpg", "ex/old/x/photos/1.jpg").as_deref(),
            Some("ex/old/x")
        );
        // Renamed in place.
        assert_eq!(
            image_of("ex/x", "ex/x/a.txt", "ex/y/a.txt").as_deref(),
            Some("ex/y")
        );
        // Moved to the folder root.
        assert_eq!(image_of("ex/x", "ex/x/a.txt", "a.txt").as_deref(), Some(""));
        // A duplicate under another name says nothing about where `x` went.
        assert_eq!(image_of("ex/x", "ex/x/a.txt", "backup/b.txt"), None);
        // A suffix match has to fall on a component boundary.
        assert_eq!(image_of("ex/x", "ex/x/a.txt", "ex/olda.txt"), None);
    }

    #[test]
    fn a_large_batch_is_sampled_evenly() {
        let paths: Vec<String> = (0..10).map(|i| format!("p{i}")).collect();
        let got: Vec<&str> = sample(&paths, 5).collect();
        assert_eq!(got, ["p0", "p2", "p4", "p6", "p8"]);
        let all: Vec<&str> = sample(&paths, 50).collect();
        assert_eq!(all.len(), 10);
        assert_eq!(sample(&[], 5).count(), 0);
    }

    #[test]
    fn the_tail_two_paths_share_is_counted_in_components() {
        assert_eq!(shared_tail("x/photos/1.jpg", "old/x/photos/1.jpg"), 3);
        assert_eq!(shared_tail("x/a.txt", "y/a.txt"), 1);
        assert_eq!(shared_tail("x/a.txt", "x/b.txt"), 0);
    }
}
