//! Working out what two indexes disagree about, without either sending its own.
//!
//! Phase 0 named sending a full index on every connect as one of the things
//! that makes existing tools painful at this scale: on a million files it is
//! minutes of traffic to discover that nothing changed. Range-based set
//! reconciliation makes the cost proportional to the *differences* instead.
//!
//! # How
//!
//! Both sides can summarise any range of paths as a [`Fingerprint`] — a
//! commutative hash over the entries in it. So:
//!
//! 1. A sends "the whole key space has fingerprint F over N items".
//! 2. B compares against its own. Equal means the two are identical over that
//!    range and neither says another word about it — the common case after the
//!    first sync, settled in one message.
//! 3. Different, and small enough, means B sends the actual items and the
//!    difference is read off directly.
//! 4. Different and large means B splits the range into pieces of roughly equal
//!    size *by its own item counts*, and sends fingerprints for those.
//!
//! Each round narrows by a constant factor, so one changed file among a million
//! is found in a handful of round trips carrying a few kilobytes.
//!
//! # Why the fingerprint must be commutative
//!
//! Two peers walk their own storage, and nothing guarantees the same physical
//! order — nor should it. Addition modulo 2^256 over per-item hashes gives the
//! same answer whatever order the items arrive in.
//!
//! **Addition rather than XOR**, deliberately. XOR is the usual shortcut and it
//! is weaker: any item present twice cancels itself out, so a bug that
//! duplicates an entry produces a fingerprint that says everything is fine.
//! Addition has no such blind spot, and costs four `u64` adds.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::index::{Claim, FolderId, Index, Result};

/// Commutative 256-bit summary of a set of entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Fingerprint([u64; 4]);

impl Fingerprint {
    pub const ZERO: Fingerprint = Fingerprint([0; 4]);

    /// The contribution one entry makes. Depends on both the path and the
    /// content, so a file that moved and a file that changed are both visible.
    pub fn of(path: &str, claim: &Claim) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(path.as_bytes());
        h.update(&claim.fingerprint_bytes());
        let b = *h.finalize().as_bytes();
        Fingerprint([
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            u64::from_le_bytes(b[24..32].try_into().unwrap()),
        ])
    }

    /// Adds an entry in. Order-independent, which is the whole point.
    pub fn add(&mut self, other: Fingerprint) {
        let mut carry = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(other.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            self.0[i] = s2;
            carry = (c1 as u64) + (c2 as u64);
        }
        // The final carry falls off the end: this is arithmetic modulo 2^256.
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
}

/// The whole folder as a single claim: how many entries it holds and a 256-bit
/// summary of them.
///
/// Two folders hold the same paths with the same content exactly when these
/// match — the summary is a sum of per-entry hashes over path *and* content, so
/// a file that moved and a file that changed both show. It is the same figure
/// reconciliation opens with; asking for it on its own is asking the only
/// question that can be answered without trusting anything either side has been
/// keeping track of.
pub fn whole_folder(index: &Index, folder: FolderId) -> Result<RangeClaim> {
    claim_in(index, folder, Range::all())
}

/// The same summary over one range, for a check aimed at a subfolder.
pub fn claim_in(index: &Index, folder: FolderId, range: Range) -> Result<RangeClaim> {
    Reconciler::new(index, folder).claim_for(range)
}

/// Live files under a range, and their bytes. Alongside the claim because a
/// summary answers "are these the same" and a person also wants to know how
/// big "these" is — in the figures the rest of the panel uses.
///
/// Not the claim's own count. That one covers every row, tombstones included,
/// as the fingerprint must; set beside "files here", which counts what is on
/// disk, it read "не хватает 61 412" about two folders the same check had
/// just called identical — the gap being exactly the tombstones.
pub fn live_in(index: &Index, folder: FolderId, range: &Range) -> Result<(u64, u64)> {
    let (mut files, mut bytes) = (0u64, 0u64);
    index.for_range(folder, &range.lo, range.hi.as_deref(), |_, meta| {
        if !meta.is_deleted() {
            files += 1;
            bytes += meta.size;
        }
        Ok(())
    })?;
    Ok((files, bytes))
}

/// One immediate child of a prefix, summarised the way a whole range is.
///
/// A subfolder, by name; or one file lying directly in the prefix, by name,
/// with `file` set; or — when there are more of those than
/// [`FILES_LISTED`] — all of them together under the empty name. `files`
/// counts live ones and `bytes` their size; the fingerprint covers tombstones
/// too, like every other fingerprint here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildClaim {
    pub name: String,
    pub file: bool,
    pub files: u64,
    pub bytes: u64,
    pub fingerprint: Fingerprint,
}

/// How many files lying directly in a prefix a search lists one by one.
///
/// The search used to stop at "the files in this folder differ", and the last
/// step — which file — was a person's: on 2026-10-12 that meant comparing 156
/// names and sizes by hand to find the one 68 KB file two machines disagreed
/// about. One by one up to this many, which bounds the frame; past it, a
/// folder that big is named and the person narrows it.
pub const FILES_LISTED: usize = 1000;

/// One summary per immediate child of a range, in a single pass over it.
///
/// This is how "where do they differ" is answered in one exchange per level
/// rather than one check per subfolder. Checking subfolders one at a time
/// costs a round trip each, and the folder that motivated this has 510 of
/// them at its root — a quarter of an hour to answer a question one pass over
/// the index answers in seconds. The two sides swap these lists, the children
/// whose summaries differ are the answer for this level, and only those are
/// asked about at the next.
pub fn children_in(index: &Index, folder: FolderId, range: &Range) -> Result<Vec<ChildClaim>> {
    // `lo` is "prefix/" for a subfolder and empty for the whole folder, so
    // what follows it is the path relative to the prefix.
    let skip = range.lo.len();
    let mut dirs: std::collections::BTreeMap<String, ChildClaim> =
        std::collections::BTreeMap::new();
    let mut direct: Vec<ChildClaim> = Vec::new();
    index.for_range(folder, &range.lo, range.hi.as_deref(), |path, meta| {
        let rel = path.get(skip..).unwrap_or("");
        let live = !meta.is_deleted();
        let one = ChildClaim {
            name: String::new(),
            file: false,
            files: u64::from(live),
            bytes: if live { meta.size } else { 0 },
            fingerprint: Fingerprint::of(path, &meta.claim()),
        };
        match rel.find('/') {
            Some(i) => {
                let e = dirs
                    .entry(rel[..i].to_string())
                    .or_insert_with(|| ChildClaim {
                        name: rel[..i].to_string(),
                        file: false,
                        files: 0,
                        bytes: 0,
                        fingerprint: Fingerprint::ZERO,
                    });
                e.files += one.files;
                e.bytes += one.bytes;
                e.fingerprint.add(one.fingerprint);
            }
            None => direct.push(ChildClaim {
                name: rel.to_string(),
                file: true,
                ..one
            }),
        }
        Ok(())
    })?;
    let mut out: Vec<ChildClaim> = dirs.into_values().collect();
    if direct.len() > FILES_LISTED {
        let mut all = ChildClaim {
            name: String::new(),
            file: false,
            files: 0,
            bytes: 0,
            fingerprint: Fingerprint::ZERO,
        };
        for f in &direct {
            all.files += f.files;
            all.bytes += f.bytes;
            all.fingerprint.add(f.fingerprint);
        }
        out.push(all);
    } else {
        out.extend(direct);
    }
    // One order on both sides: the comparison walks the two lists together.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Half-open range of paths: `lo` included, `hi` excluded. `hi` of `None` runs
/// to the end of the key space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub lo: String,
    pub hi: Option<String>,
}

impl Range {
    pub fn all() -> Self {
        Self {
            lo: String::new(),
            hi: None,
        }
    }

    /// Everything under one directory, as a half-open range.
    ///
    /// `lo` is `prefix/` and `hi` is that with its last byte stepped once,
    /// which is the first key that cannot be under the prefix. Paths compare as
    /// byte strings, so this is exact rather than a filter applied afterwards:
    /// reconciliation, claims and listings all take a range, and handing them a
    /// smaller one is all that scoping a sync to a subfolder requires.
    ///
    /// An empty prefix is the whole folder, which is what makes the scoped path
    /// and the ordinary one the same code.
    pub fn under(prefix: &str) -> Self {
        let p = prefix.trim_matches('/');
        if p.is_empty() {
            return Self::all();
        }
        let lo = format!("{p}/");
        let mut hi = lo.clone().into_bytes();
        // The last byte is `/`, 0x2F. One past it is 0x30 — `0` — so the result
        // is still valid UTF-8 and sorts immediately after every path under the
        // prefix.
        *hi.last_mut().expect("lo ends with a separator") += 1;
        Self {
            lo,
            hi: Some(String::from_utf8(hi).expect("stepping / yields 0")),
        }
    }

    pub fn contains(&self, path: &str) -> bool {
        path >= self.lo.as_str() && self.hi.as_deref().is_none_or(|h| path < h)
    }
}

/// What one side claims about a range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeClaim {
    pub range: Range,
    pub count: u64,
    pub fingerprint: Fingerprint,
}

/// One entry, reduced to what reconciliation needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRef {
    pub path: String,
    pub hash: Claim,
}

/// Everything one side has to say about a range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub range: Range,
    pub items: Vec<ItemRef>,
}

/// One exchange, carrying every outstanding thing at once.
///
/// An earlier version sent a single claim or a single listing per message and
/// silently dropped the rest, on the theory that a later round would pick them
/// up. Nothing picked them up, and whole ranges went unreconciled — a bug the
/// scattered-differences test caught immediately. Sending everything makes the
/// exchange as wide as it needs to be and termination obvious: when a side has
/// nothing left to say, it says so.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    /// "Here is my summary of these ranges."
    pub claims: Vec<RangeClaim>,
    /// "Here is exactly what I hold in these ranges."
    pub listings: Vec<Listing>,
    /// "Tell me exactly what you hold in these ranges."
    pub wants: Vec<Range>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.claims.is_empty() && self.listings.is_empty() && self.wants.is_empty()
    }
}

/// Protocol traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Msg {
    Exchange(Batch),
    /// "Nothing further from me."
    Done,
}

/// Ranges at or below this size are listed outright rather than split. Small
/// enough that the listing is cheaper than another round trip, large enough
/// that the tail of a search does not cost several.
pub const LIST_THRESHOLD: u64 = 32;

/// How many pieces a disagreeing range is cut into. Higher narrows in fewer
/// round trips at the cost of a larger message; 16 puts a million files four
/// rounds from a single difference.
pub const SPLIT: usize = 16;

/// What the two sides turned out to disagree about.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// Paths the peer has that we do not, or holds different content for.
    /// The hash is theirs.
    pub theirs: BTreeMap<String, Claim>,
    /// Paths we have that the peer does not, or holds different content for.
    pub ours: BTreeSet<String>,
}

impl Divergence {
    pub fn is_empty(&self) -> bool {
        self.theirs.is_empty() && self.ours.is_empty()
    }

    pub fn len(&self) -> usize {
        self.theirs.len() + self.ours.len()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconStats {
    pub rounds: u64,
    pub messages: u64,
    pub claims_sent: u64,
    pub items_sent: u64,
    /// Ranges settled by a fingerprint match, costing nothing further.
    pub ranges_agreed: u64,
}

/// One side of a reconciliation.
///
/// A state machine rather than a loop, so it can be driven by a test directly
/// or by a transport without either knowing about the other.
pub struct Reconciler<'a> {
    index: &'a Index,
    folder: FolderId,
    divergence: Divergence,
    stats: ReconStats,
    done: bool,
}

impl<'a> Reconciler<'a> {
    pub fn new(index: &'a Index, folder: FolderId) -> Self {
        Self {
            index,
            folder,
            divergence: Divergence::default(),
            stats: ReconStats::default(),
            done: false,
        }
    }

    pub fn divergence(&self) -> &Divergence {
        &self.divergence
    }

    pub fn into_divergence(self) -> Divergence {
        self.divergence
    }

    pub fn stats(&self) -> ReconStats {
        self.stats
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The opening message: one claim covering everything.
    pub fn start(&mut self) -> Result<Msg> {
        self.start_in(Range::all())
    }

    /// Opens on one range instead of the whole folder.
    ///
    /// Everything below already works per range — claims, splits, listings — so
    /// a sync scoped to a subfolder is this and nothing else. The peer never
    /// sends an opening claim of its own, so naming the range once here scopes
    /// both sides.
    pub fn start_in(&mut self, range: Range) -> Result<Msg> {
        let claim = self.claim_for(range)?;
        self.stats.claims_sent += 1;
        self.stats.messages += 1;
        Ok(Msg::Exchange(Batch {
            claims: vec![claim],
            ..Default::default()
        }))
    }

    /// Handles one exchange and produces the reply.
    ///
    /// Symmetric: both sides run exactly this, so both end up with a complete
    /// picture rather than only the side that happened to receive a listing.
    /// A differing small range therefore costs one extra exchange — each side
    /// sends what it holds and asks for what the other does — which is a fair
    /// price for neither peer having to trust the other's summary of the
    /// difference.
    pub fn handle(&mut self, msg: Msg) -> Result<Option<Msg>> {
        self.stats.rounds += 1;
        let batch = match msg {
            Msg::Done => {
                self.done = true;
                return Ok(None);
            }
            Msg::Exchange(b) => b,
        };

        let mut out = Batch::default();

        // 1. Anything they listed teaches us both directions at once.
        for listing in &batch.listings {
            self.absorb_items(&listing.range, &listing.items)?;
        }

        // 2. Anything they asked for, they get.
        for range in &batch.wants {
            let items = self.items_in(range)?;
            self.stats.items_sent += items.len() as u64;
            out.listings.push(Listing {
                range: range.clone(),
                items,
            });
        }

        // 3. Compare their summaries against ours.
        for theirs in &batch.claims {
            let mine = self.claim_for(theirs.range.clone())?;
            if mine.fingerprint == theirs.fingerprint && mine.count == theirs.count {
                // Identical over this range, and neither side says another word
                // about it. After a first sync this is the entire key space.
                self.stats.ranges_agreed += 1;
                continue;
            }

            if mine.count <= LIST_THRESHOLD && theirs.count <= LIST_THRESHOLD {
                // Small enough that listing beats another round trip. Send ours
                // and ask for theirs, so neither side is left guessing.
                let already_listed = batch.listings.iter().any(|l| l.range == theirs.range);
                let items = self.items_in(&theirs.range)?;
                self.stats.items_sent += items.len() as u64;
                out.listings.push(Listing {
                    range: theirs.range.clone(),
                    items,
                });
                if !already_listed {
                    out.wants.push(theirs.range.clone());
                }
                continue;
            }

            // Split by *our own* item counts, so each piece carries a comparable
            // share of what we hold. The other side simply uses our boundaries.
            out.claims
                .extend(self.split_claims(&theirs.range, SPLIT, mine.count)?);
        }

        if out.is_empty() {
            self.done = true;
            self.stats.messages += 1;
            return Ok(Some(Msg::Done));
        }
        self.stats.claims_sent += out.claims.len() as u64;
        self.stats.messages += 1;
        Ok(Some(Msg::Exchange(out)))
    }

    /// Compares a listing against what we hold over the same range.
    ///
    /// Both directions come out of this: anything of theirs we lack or hold
    /// differently, and anything of ours they did not mention.
    fn absorb_items(&mut self, range: &Range, items: &[ItemRef]) -> Result<()> {
        // Only what the listing's own range covers. An honest listing never
        // strays outside it; one that does would otherwise reach past a sync
        // aimed at one subfolder and have this side fetch whatever it named.
        let theirs: BTreeMap<&str, &Claim> = items
            .iter()
            .filter(|i| range.contains(&i.path))
            .map(|i| (i.path.as_str(), &i.hash))
            .collect();

        let mut mine: BTreeMap<String, Claim> = BTreeMap::new();
        self.for_range(range, |path, hash| {
            mine.insert(path.to_string(), *hash);
            Ok(())
        })?;

        for (path, hash) in &theirs {
            match mine.get(*path) {
                Some(h) if h == *hash => {}
                _ => {
                    self.divergence.theirs.insert(path.to_string(), **hash);
                }
            }
        }
        for (path, hash) in &mine {
            match theirs.get(path.as_str()) {
                Some(h) if *h == hash => {}
                _ => {
                    self.divergence.ours.insert(path.clone());
                }
            }
        }
        Ok(())
    }

    fn claim_for(&self, range: Range) -> Result<RangeClaim> {
        let mut count = 0u64;
        let mut fp = Fingerprint::ZERO;
        self.for_range(&range, |path, hash| {
            count += 1;
            fp.add(Fingerprint::of(path, hash));
            Ok(())
        })?;
        Ok(RangeClaim {
            range,
            count,
            fingerprint: fp,
        })
    }

    fn items_in(&self, range: &Range) -> Result<Vec<ItemRef>> {
        let mut out = Vec::new();
        self.for_range(range, |path, hash| {
            out.push(ItemRef {
                path: path.to_string(),
                hash: *hash,
            });
            Ok(())
        })?;
        Ok(out)
    }

    /// Cuts a range into at most `k` pieces of roughly equal item count, and
    /// summarises each, in one pass.
    ///
    /// `count` is how many entries this side holds in the range — the claim
    /// the caller just made over it. Boundaries are taken from our own
    /// entries, so a range holding nothing on this side comes back whole and
    /// the other side does the splitting instead.
    ///
    /// The first version collected every path in the range before choosing
    /// boundaries, then summarised each piece in a pass of its own. At the top
    /// of a two-million-file folder that is two hundred megabytes of strings
    /// held at once, on every sync where anything at all had changed, and
    /// three passes where two will do. Cutting while counting keeps one
    /// piece's summary in hand at a time.
    fn split_claims(&self, range: &Range, k: usize, count: u64) -> Result<Vec<RangeClaim>> {
        if count <= k as u64 {
            // Too few to split usefully; listing is the next step anyway.
            return Ok(vec![self.claim_for(range.clone())?]);
        }
        let per = count.div_ceil(k as u64);
        let piece = |lo: String| RangeClaim {
            range: Range { lo, hi: None },
            count: 0,
            fingerprint: Fingerprint::ZERO,
        };
        let mut out = Vec::with_capacity(k);
        let mut cur = piece(range.lo.clone());
        self.for_range(range, |path, hash| {
            // The piece is full: this entry opens the next one, and is its
            // boundary — exactly where the old two-step split cut.
            if cur.count == per {
                let next = piece(path.to_string());
                let mut done = std::mem::replace(&mut cur, next);
                done.range.hi = Some(path.to_string());
                out.push(done);
            }
            cur.count += 1;
            cur.fingerprint.add(Fingerprint::of(path, hash));
            Ok(())
        })?;
        // Whatever the last piece holds, it runs to the end of the range, so
        // the pieces partition it exactly even if the count was out of date.
        cur.range.hi = range.hi.clone();
        out.push(cur);
        Ok(out)
    }

    /// A real range scan. Filtering a full folder scan instead would make every
    /// step O(files) and defeat the entire algorithm.
    fn for_range<F>(&self, range: &Range, mut f: F) -> Result<()>
    where
        F: FnMut(&str, &Claim) -> Result<()>,
    {
        self.index
            .for_range(self.folder, &range.lo, range.hi.as_deref(), |path, meta| {
                f(path, &meta.claim())
            })
    }
}

/// Runs both sides to completion, in memory.
///
/// Useful on its own for tests, and the shape the transport-driven version
/// takes: hand each message to the other side until one says `Done`.
pub fn reconcile(
    a: &Index,
    a_folder: FolderId,
    b: &Index,
    b_folder: FolderId,
) -> Result<(Divergence, ReconStats, ReconStats)> {
    const MAX_ROUNDS: u64 = 10_000;

    let mut left = Reconciler::new(a, a_folder);
    let mut right = Reconciler::new(b, b_folder);

    let mut msg = left.start()?;
    let mut to_right = true;
    let mut rounds = 0u64;

    while rounds < MAX_ROUNDS {
        rounds += 1;
        let reply = if to_right {
            right.handle(msg)?
        } else {
            left.handle(msg)?
        };
        match reply {
            Some(m) => {
                msg = m;
                to_right = !to_right;
            }
            None => break,
        }
        if left.is_done() && right.is_done() {
            break;
        }
    }

    // Both sides ran the same symmetric exchange, so the initiator's view is
    // already complete — no merging, and nothing that depends on which peer
    // happened to speak first.
    let (left_stats, right_stats) = (left.stats(), right.stats());
    Ok((left.into_divergence(), left_stats, right_stats))
}
