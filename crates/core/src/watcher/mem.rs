//! A watcher that reports whatever it is told to.
//!
//! Lets the rescan path be tested without a platform change feed — including
//! the cases that are awkward to provoke for real, like a journal that wrapped
//! or an id the index has never seen.

use std::collections::VecDeque;

use super::{Changes, Position, Result, Watcher};

#[derive(Debug, Default)]
pub struct MemWatcher {
    queued: VecDeque<Changes>,
    position: u64,
}

impl MemWatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues one poll's worth of changes.
    pub fn push(&mut self, c: Changes) -> &mut Self {
        self.queued.push_back(c);
        self
    }

    /// Convenience for the common case.
    pub fn push_paths<I, S>(&mut self, paths: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut c = Changes::default();
        for p in paths {
            c.paths.insert(p.into());
            c.records += 1;
        }
        self.push(c)
    }

    pub fn push_rescan(&mut self) -> &mut Self {
        self.push(Changes {
            needs_rescan: true,
            ..Default::default()
        })
    }

    pub fn pending(&self) -> usize {
        self.queued.len()
    }
}

impl Watcher for MemWatcher {
    fn poll(&mut self) -> Result<Changes> {
        self.position += 1;
        Ok(self.queued.pop_front().unwrap_or_default())
    }

    fn position(&self) -> Position {
        self.position.to_le_bytes().to_vec()
    }
}
