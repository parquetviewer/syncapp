//! syncapp engine core.
//!
//! Every decision here was fixed by measurement on a real corpus rather than
//! by taste; where one is surprising, the module that owns it says what the
//! measurement was.
//!
//! Milestone 1 is [`fs`] and [`applier`]: the filesystem seam, the crash
//! simulator behind it, and enough of an applier to have something to crash.
//! Everything else — index, scanner, watcher — builds on top.

/// The engine's own directory inside a synced folder.
///
/// Holds the trash, quarantined conflict losers, and partially transferred
/// files. **Never synced** — [`walk::walk`] skips it, and it has to, or a
/// deletion recovered into the trash on one machine would propagate to every
/// other machine as a new file, and a quarantined conflict loser would be
/// re-shared as though it had won.
pub const CONTROL_DIR: &str = ".syncapp";

pub mod applier;
pub mod fs;
pub mod held;
pub mod hub;
pub mod identity;
pub mod ignore_rules;
pub mod index;
pub mod net;
pub mod pairing;
pub mod recon;
pub mod safety;
pub mod scanner;
pub mod session;
pub mod stop;
pub mod sync;
pub mod transfer;
pub mod util;
pub mod versions;
pub mod walk;
pub mod watcher;
pub mod wire;
