//! Warm start: learning what changed without walking the tree.
//!
//! Phase 0's headline result was that both platforms can do this — the Windows
//! USN journal replays changes since a saved position unprivileged (§1), and
//! macOS FSEvents replays them from a saved event id (§2). A restarted daemon
//! reads a delta in under a millisecond instead of spending seven minutes
//! rescanning.
//!
//! # What a change feed can and cannot tell you
//!
//! Neither feed is self-describing, and the shape of this API follows from
//! that rather than from taste.
//!
//! * **macOS flags are a union over a path's lifetime, not a description of
//!   what just happened.** A file created before the mark still reports
//!   `Created`; one that exists reports `Removed|Renamed`. Events arrive sorted
//!   by path, not by time.
//! * **The unprivileged Windows journal omits filenames entirely.** It carries
//!   file reference numbers, and a deletion cannot be resolved back to a path
//!   through the filesystem because the file is gone.
//! * **Renames appear as two unrelated events on macOS**, rejoinable only by
//!   inode.
//!
//! So a poll returns a *dirty set*: paths that might have changed, plus ids
//! whose paths are no longer knowable. Deciding what actually happened is the
//! scanner's job — `stat` the path and compare against the index — and it is
//! the only way that is correct on either platform.

use std::collections::{BTreeSet, HashSet};

use crate::index::FileId;

pub mod mem;

#[cfg(windows)]
pub mod usn;

#[cfg(target_os = "macos")]
pub mod fsevents;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("watcher: {0}")]
    Platform(String),
    #[error("watcher: {0}")]
    Io(#[from] std::io::Error),
    #[error("watcher: index: {0}")]
    Index(#[from] crate::index::Error),
}

/// What a poll found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Changes {
    /// Paths, relative to the watched root, that may have changed. Candidates,
    /// not conclusions.
    pub paths: BTreeSet<String>,
    /// Changes known only by file id. On macOS a deletion arrives this way and
    /// the path comes from the index's `byid` table, because the file no longer
    /// exists to be asked.
    pub ids: BTreeSet<FileId>,
    /// Directories that lost something, when *what* they lost is unknowable.
    ///
    /// This is the Windows deletion path. The journal reports a bare file
    /// reference number and the file is gone, so it cannot be opened — but the
    /// record also carries the **parent** reference number, and the directory
    /// usually still exists. Re-listing it and comparing against the index is
    /// what identifies the missing file.
    ///
    /// Only direct children matter; a nested directory produces its own records.
    pub dirs: BTreeSet<String>,
    /// Directories whose whole subtree changed without a record for anything
    /// inside it: ones that were renamed or moved.
    ///
    /// Neither feed reports the files inside a directory that moves. Their own
    /// entries are not touched — only the directory's is — so the journal has
    /// one record for the directory and none for its ten thousand files, and
    /// FSEvents one event for each of its two names. Both watchers used to
    /// skip directory events as "reported alongside their contents", which is
    /// true of a creation and false of a move: the moved files never reached
    /// the index under their new paths, the old ones stayed in it as live
    /// rows, and the folder check compared two equally stale indexes and
    /// called them agreed. The consumer walks a tree that exists, and takes
    /// everything the index holds under one that does not.
    pub trees: BTreeSet<String>,
    /// The feed lost track and the whole watched root has to be rescanned.
    ///
    /// On Windows this means the journal wrapped or was recreated. On macOS it
    /// means `MustScanSubDirs` — which Phase 0 measured as naming the *watch
    /// root* rather than a subtree (§2), so there is no cheaper recovery than a
    /// full pass, and watch roots are kept narrow precisely to bound it.
    pub needs_rescan: bool,
    /// Raw records read before deduplication. Diagnostic only: Phase 0 saw ~3
    /// per file change, and 604 records collapsing to 201 ids is normal.
    pub records: u64,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        !self.needs_rescan
            && self.paths.is_empty()
            && self.ids.is_empty()
            && self.dirs.is_empty()
            && self.trees.is_empty()
    }

    /// Distinct things to look at.
    pub fn len(&self) -> usize {
        self.paths.len() + self.ids.len() + self.dirs.len() + self.trees.len()
    }

    /// Marks the whole root dirty and drops the detail, which is now noise.
    pub fn require_rescan(&mut self) {
        self.needs_rescan = true;
        self.paths.clear();
        self.ids.clear();
        self.dirs.clear();
        self.trees.clear();
    }

    pub fn merge(&mut self, other: Changes) {
        self.records += other.records;
        if other.needs_rescan {
            self.require_rescan();
            return;
        }
        if self.needs_rescan {
            return;
        }
        self.paths.extend(other.paths);
        self.ids.extend(other.ids);
        self.dirs.extend(other.dirs);
        self.trees.extend(other.trees);
    }

    /// Works out what the dirty directories lost.
    ///
    /// `list` returns the direct children a directory has now; anything the
    /// index still holds for that directory and that is not in the listing has
    /// been deleted. Returns those paths, ready for
    /// [`crate::scanner::Scanner::apply_changes`].
    pub fn deletions_in_dirs<F>(
        &self,
        index: &crate::index::Index,
        folder: crate::index::FolderId,
        mut list: F,
    ) -> crate::index::Result<Vec<String>>
    where
        F: FnMut(&str) -> std::io::Result<Vec<String>>,
    {
        let mut gone = Vec::new();
        for dir in &self.dirs {
            // A directory that no longer exists takes everything under it, and
            // the prefix scan below already covers that case.
            //
            // One that could not be *read* takes nothing: that says nothing
            // about what is in it.
            let present: HashSet<String> = match list(dir) {
                Ok(names) => names.into_iter().collect(),
                Err(e) if crate::walk::is_absent(&e) => HashSet::new(),
                Err(_) => continue,
            };
            // Only direct children: a nested directory reports its own. Read
            // as children rather than as the whole subtree filtered down — a
            // deletion at the root of a two-million-file folder used to load
            // every row in it to look at the few dozen lying directly there.
            let (files, _) = index.children(folder, dir)?;
            for (path, meta) in files {
                if !meta.is_deleted() && !present.contains(&path) {
                    gone.push(path);
                }
            }
        }
        Ok(gone)
    }

    /// The incremental path: turns a dirty set into index updates without
    /// walking the folder, and returns how many entries it touched.
    ///
    /// What each kind of candidate means: a path that exists is stat-ed and
    /// handed to the scanner, a path that does not is a deletion; a dirty
    /// directory is re-listed against the index, both for files and for whole
    /// subdirectories that vanished; a tree that exists is walked, and one
    /// that does not takes its subtree with it. Anything less than a rescan
    /// can do no better, and a rescan is what a lost feed gets.
    pub fn apply(
        mut self,
        index: &crate::index::Index,
        folder: crate::index::FolderId,
        root: &std::path::Path,
        device: crate::net::PeerId,
    ) -> crate::index::Result<u64> {
        use crate::scanner::Scanner;
        use crate::walk;

        // An edit to the rules file means the set of visible paths changed in
        // a way no dirty-path diff can express — newly ignored entries must be
        // forgotten, newly visible trees walked. The full scan does both, so
        // the edit is routed into the same recovery path a lost journal takes.
        if self
            .paths
            .iter()
            .any(|p| p == crate::ignore_rules::IGNORE_FILE)
        {
            self.needs_rescan = true;
        }

        // A feed that names files in a folder which is no longer there would
        // have every one of them deleted. The caller keeps its place and asks
        // again; see [`crate::index::Error::Unreachable`].
        let unreachable = || crate::index::Error::Unreachable(root.display().to_string());
        if !walk::folder_is_there(root) {
            return Err(unreachable());
        }
        // Reloaded each time: the file is human-sized, and a fresh read costs
        // less than any staleness bug.
        let rules = crate::ignore_rules::IgnoreRules::try_load(root)
            .map_err(|e| {
                crate::index::Error::Unreachable(format!(
                    "{}: {e}",
                    crate::ignore_rules::IGNORE_FILE
                ))
            })?
            .map(std::sync::Arc::new);
        if self.needs_rescan {
            // The feed lost track; the full pass is the only honest recovery.
            let st = Scanner::new(index, folder)
                .device(device)
                .rules(rules)
                .scan_folder(root)?;
            return Ok(st.seen + st.deleted);
        }

        self.resolve_ids(index, folder)?;

        let mut looker = walk::Looker::new(root);
        let mut present = Vec::new();
        let mut gone: Vec<String> = Vec::new();
        for p in &self.paths {
            match looker.look(p) {
                walk::Look::File(e) => present.push(e),
                walk::Look::Gone => gone.push(p.clone()),
                // Nothing is known about it, so nothing is said. The next
                // event, or the hourly scan, asks again.
                walk::Look::Unknown => {}
            }
        }
        gone.extend(self.deletions_in_dirs(index, folder, |d| walk::list_dir(root, d))?);

        // Deleted *directories*. Neither feed spells these out per file —
        // FSEvents names the directory, and the USN journal cannot resolve a
        // parent that is itself gone — so a dirty path, dirty dir or tree
        // whose disk entry no longer exists means everything the index holds
        // under it is gone too. A moved directory's old name arrives this way
        // from FSEvents: as a tree that is not there.
        for p in self.paths.iter().chain(&self.dirs).chain(&self.trees) {
            if p.is_empty() || looker.stands(p) {
                continue;
            }
            gone.extend(live_under(index, folder, p)?);
        }

        // The Windows shape of the same event: the journal reports a deletion
        // in a *parent* that still exists, and the thing deleted was a
        // subdirectory. The parent's file listing cannot show it — a directory
        // is not an index entry — so the index's own idea of the parent's
        // subdirectories is checked against the disk, and a vanished one takes
        // its subtree. A moved directory's old name arrives this way from the
        // journal: the directory it left is marked dirty.
        for d in &self.dirs {
            let (_, subdirs) = index.children(folder, d)?;
            for sub in subdirs {
                let sd = if d.is_empty() {
                    sub
                } else {
                    format!("{d}/{sub}")
                };
                if looker.stands(&sd) {
                    continue;
                }
                gone.extend(live_under(index, folder, &sd)?);
            }
        }

        // Directories renamed or moved into place: walked whole, because
        // nothing inside them produced a record of its own. Streamed into the
        // scanner rather than collected — a moved tree can be most of the
        // folder.
        let moved: Vec<walk::Walk> = self
            .trees
            .iter()
            // One renamed in case only is reported under both names, and the
            // disk would walk it under either.
            .filter(|t| looker.stands(t))
            .map(|t| walk::walk_under(root, t, 0, rules.clone()))
            .collect();

        gone.sort();
        gone.dedup();
        // A path the index never held is not a deletion, just noise from the
        // feed.
        gone.retain(|p| {
            index
                .get(folder, p)
                .ok()
                .flatten()
                .is_some_and(|m| !m.is_deleted())
        });
        // And the last word belongs to the disk. Everything above *infers* an
        // absence — from a listing, from a parent that has gone — and a file
        // that is there after all, a link the listing leaves out for one, is
        // looked at like any other.
        let named: HashSet<String> = present.iter().map(|e| e.path.clone()).collect();
        gone.retain(|p| match looker.look(p) {
            walk::Look::Gone => true,
            walk::Look::File(e) => {
                if !named.contains(p) {
                    present.push(e);
                }
                false
            }
            walk::Look::Unknown => false,
        });
        if !gone.is_empty() && !walk::folder_is_there(root) {
            return Err(unreachable());
        }

        let st = Scanner::new(index, folder)
            .device(device)
            .rules(rules)
            .apply_changes(
                present.into_iter().chain(moved.into_iter().flatten()),
                &gone,
                |e| walk::hash_file(root, e),
            )?;
        Ok(st.hashed + st.unchanged + st.deleted)
    }

    /// Turns ids into paths using the index, leaving unresolvable ones behind.
    ///
    /// An id the index has never seen is genuinely unknowable: a file that was
    /// created and deleted between two polls, which by definition needs no
    /// action. That is the only case, and dropping it is correct rather than
    /// merely convenient.
    pub fn resolve_ids(
        &mut self,
        index: &crate::index::Index,
        folder: crate::index::FolderId,
    ) -> crate::index::Result<usize> {
        let mut unresolved = 0usize;
        let ids: Vec<FileId> = self.ids.iter().copied().collect();
        for id in ids {
            match index.path_of(folder, id)? {
                Some(p) => {
                    self.paths.insert(p);
                    self.ids.remove(&id);
                }
                None => unresolved += 1,
            }
        }
        Ok(unresolved)
    }
}

/// Every live path the index holds under directory `dir`.
fn live_under(
    index: &crate::index::Index,
    folder: crate::index::FolderId,
    dir: &str,
) -> crate::index::Result<Vec<String>> {
    Ok(index
        .scan_prefix(folder, &format!("{dir}/"))?
        .into_iter()
        .filter(|(_, meta)| !meta.is_deleted())
        .map(|(path, _)| path)
        .collect())
}

/// A saved position in the change feed, persisted alongside the index.
///
/// Opaque on purpose: a USN plus a journal id on Windows, an event id on macOS.
/// The only thing a caller does with it is store it and hand it back.
pub type Position = Vec<u8>;

pub trait Watcher: Send {
    /// Everything since the last poll, or since the position this was created
    /// with.
    fn poll(&mut self) -> Result<Changes>;

    /// The position to persist. Save this **after** the changes it covers have
    /// been applied to the index, never before — the same ordering rule the
    /// applier follows, and for the same reason. Losing a position costs a
    /// rescan; advancing past unapplied changes loses them silently.
    fn position(&self) -> Position;
}

/// Deduplicates raw feed records into a dirty set.
///
/// Phase 0 measured ~3 journal records per file change — `FILE_CREATE`,
/// `DATA_EXTEND`, `CLOSE` — so collapsing before doing any work is not an
/// optimisation but the difference between one stat and three.
#[derive(Debug, Default)]
pub struct Collector {
    paths: BTreeSet<String>,
    ids: HashSet<FileId>,
    dirs: BTreeSet<String>,
    trees: BTreeSet<String>,
    records: u64,
    rescan: bool,
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts one raw feed record.
    ///
    /// Separate from inserting a path because deduplication happens in between:
    /// several records collapse to one file, and the raw count is worth keeping
    /// to see how much collapsing is going on.
    pub fn bump_records(&mut self) {
        self.records += 1;
    }

    pub fn insert_path(&mut self, path: impl Into<String>) {
        if !self.rescan {
            self.paths.insert(path.into());
        }
    }

    pub fn insert_id(&mut self, id: FileId) {
        if !self.rescan && id != 0 {
            self.ids.insert(id);
        }
    }

    /// Marks a directory as having lost something unidentifiable.
    pub fn insert_dir(&mut self, dir: impl Into<String>) {
        if !self.rescan {
            self.dirs.insert(dir.into());
        }
    }

    /// Marks a directory whose whole subtree changed at once. See
    /// [`Changes::trees`].
    pub fn insert_tree(&mut self, dir: impl Into<String>) {
        if !self.rescan {
            self.trees.insert(dir.into());
        }
    }

    /// Counts a record and inserts its path, for feeds that name every event.
    pub fn record_path(&mut self, path: impl Into<String>) {
        self.bump_records();
        self.insert_path(path);
    }

    pub fn require_rescan(&mut self) {
        self.rescan = true;
        self.paths.clear();
        self.ids.clear();
        self.dirs.clear();
        self.trees.clear();
    }

    pub fn finish(self) -> Changes {
        Changes {
            paths: self.paths,
            ids: self.ids.into_iter().collect(),
            dirs: self.dirs,
            trees: self.trees,
            needs_rescan: self.rescan,
            records: self.records,
        }
    }
}
