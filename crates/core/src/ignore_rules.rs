//! User-defined ignore rules: a `.syncignore` at the folder root.
//!
//! [`crate::versions::is_regenerable`] hard-codes the one pattern that was
//! measured to make convergence impossible (`__pycache__`). This module is the
//! same idea handed to the user: paths matching the rules are **invisible to
//! the engine**, not deleted by it — never indexed, never offered, never
//! fetched, and never removed on a peer's say-so.
//!
//! # Why invisible rather than deleted
//!
//! The dangerous moment is turning a rule *on* over a live folder. Every
//! matching path is already in the index, so the next sweep would tombstone
//! them all and hand every peer a deletion — enabling an ignore for `.git/`
//! would delete the very history it was meant to protect. So the scanner
//! *forgets* matching entries instead ([`crate::index::Index::forget_matching`]):
//! the row disappears without a tombstone, and nothing propagates. Measured on
//! the folder that motivated this: two machines both running an agent moved
//! `sergey/.git/refs/heads/main` independently, the hash tiebreak picked an
//! old commit, and both checkouts went backwards.
//!
//! # Where the rules are enforced
//!
//! The same four places as [`crate::versions::is_regenerable`], and for the
//! same reasons:
//!
//! - the walk prunes matching directories, so `.git/` costs nothing to skip;
//! - [`crate::scanner::Scanner`] refuses matching entries from any feed, and
//!   forgets what the index already holds;
//! - [`crate::session::Session`] neither requests nor accepts matching paths,
//!   which protects against a peer running a build without the rules;
//! - deletions arriving from a peer are not applied to matching paths.
//!
//! The file itself syncs like any other — one edit reaches every machine — and
//! is immune to its own rules, so a rule like `*` cannot orphan the machines
//! from each other.

use std::path::Path;

use ignore::gitignore::{Gitignore, GitignoreBuilder};

/// The rules file, at the root of the synced folder. Gitignore syntax.
pub const IGNORE_FILE: &str = ".syncignore";

/// Compiled rules for one folder. Cheap to build: the file is human-sized.
#[derive(Debug)]
pub struct IgnoreRules {
    gi: Gitignore,
}

impl IgnoreRules {
    /// Loads `<root>/.syncignore`. `None` when the file does not exist —
    /// the common case, and the zero-cost one.
    ///
    /// A file that exists but fails to parse still yields rules: gitignore
    /// syntax has no fatal errors, bad lines are skipped, which matches what
    /// git itself does and never turns a typo into "sync everything".
    pub fn load(root: &Path) -> Option<IgnoreRules> {
        let file = root.join(IGNORE_FILE);
        if !file.is_file() {
            return None;
        }
        let mut b = GitignoreBuilder::new(root);
        // An I/O error reading the file is reported by `add`; treat it the
        // same as absence rather than guessing at rules that cannot be read.
        if b.add(&file).is_some() {
            return None;
        }
        match b.build() {
            Ok(gi) if gi.num_ignores() > 0 => Some(IgnoreRules { gi }),
            _ => None,
        }
    }

    /// Whether `rel` — an index-style path, forward slashes — is ignored.
    ///
    /// A path under an ignored directory matches through
    /// `matched_path_or_any_parents`, so a rule `.git/` covers every file
    /// inside without the walk having to have pruned it: entries can also
    /// arrive from a watcher feed or a peer, which never went through the walk.
    pub fn matches(&self, rel: &str) -> bool {
        // The rules file is immune to itself: ignoring it would freeze the
        // rules on every other machine at whatever they held last.
        if rel == IGNORE_FILE {
            return false;
        }
        self.gi
            .matched_path_or_any_parents(Path::new(rel), false)
            .is_ignore()
    }

    /// The same question for a directory, asked by the walk so a matching
    /// tree is pruned instead of visited.
    pub fn matches_dir(&self, rel: &Path) -> bool {
        self.gi.matched_path_or_any_parents(rel, true).is_ignore()
    }
}
