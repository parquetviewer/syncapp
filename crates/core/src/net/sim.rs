//! A network that misbehaves on command, deterministically.
//!
//! Every node runs in one process on a virtual clock, so a whole mesh is a
//! single-threaded, reproducible thing. Given a seed, a run is identical every
//! time — which is the only way a timing-dependent bug is ever debugged rather
//! than merely observed.
//!
//! # Why the faults are on by default in tests
//!
//! A protocol that is only ever exercised on a perfect network has not been
//! exercised. Drops, duplicates, reordering and partitions are not exotic: on a
//! LAN they are rare, and *rare* is precisely what makes the resulting bugs
//! impossible to reproduce in the field. Here they are a parameter.
//!
//! # Determinism, and how it is kept
//!
//! One PRNG, advanced only inside `send`, in a single-threaded step loop. No
//! wall clock, no thread scheduling, no hash-map iteration order in any decision
//! path. A failing seed replays exactly.

use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use super::{Error, Message, PeerId, Result, Transport};

/// How badly the network behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Faults {
    /// Percentage of messages that never arrive.
    pub drop_percent: u8,
    /// Percentage delivered twice. A protocol that cannot take this is wrong:
    /// retries make duplicates ordinary.
    pub duplicate_percent: u8,
    /// Upper bound on delivery delay, in ticks. Any value above 0 also produces
    /// reordering, since two messages can overtake each other.
    pub max_delay: u64,
}

impl Faults {
    /// Everything arrives once, in order, immediately.
    pub fn perfect() -> Self {
        Self::default()
    }

    /// A plausible bad day on a LAN: occasional loss, occasional duplication,
    /// and enough jitter to reorder.
    pub fn lossy() -> Self {
        Self {
            drop_percent: 10,
            duplicate_percent: 5,
            max_delay: 20,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetStats {
    pub sent: u64,
    pub delivered: u64,
    pub dropped: u64,
    pub duplicated: u64,
    pub partitioned: u64,
    pub bytes: u64,
}

/// A message on the wire, ordered by when it lands.
#[derive(PartialEq, Eq)]
struct InFlight {
    at: u64,
    /// Ties are broken by send order, so equal delivery times are still a total
    /// order and the simulation stays deterministic.
    seq: u64,
    from: PeerId,
    to: PeerId,
    msg: Message,
}

impl Ord for InFlight {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reversed: BinaryHeap is a max-heap and the earliest delivery is wanted.
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct State {
    inboxes: HashMap<PeerId, VecDeque<(PeerId, Message)>>,
    in_flight: BinaryHeap<InFlight>,
    /// Disjoint groups that cannot talk to each other. Empty means one network.
    partitions: Vec<HashSet<PeerId>>,
    now: u64,
    seq: u64,
    rng: u64,
    faults: Faults,
    stats: NetStats,
    closed: bool,
}

impl State {
    fn roll(&mut self) -> u64 {
        // xorshift64*, advanced only here, so the sequence depends on nothing
        // but the seed and the number of sends.
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn percent_hits(&mut self, pct: u8) -> bool {
        if pct == 0 {
            return false;
        }
        (self.roll() % 100) < pct as u64
    }

    fn reachable(&self, a: &PeerId, b: &PeerId) -> bool {
        if self.partitions.is_empty() {
            return true;
        }
        let side = |p: &PeerId| self.partitions.iter().position(|g| g.contains(p));
        match (side(a), side(b)) {
            // A peer in no group is reachable from anywhere: partitions name
            // only the nodes being cut off.
            (None, _) | (_, None) => true,
            (Some(x), Some(y)) => x == y,
        }
    }
}

/// The network. Nodes are handed out with [`SimNet::node`].
#[derive(Clone)]
pub struct SimNet {
    state: Arc<Mutex<State>>,
}

impl SimNet {
    pub fn new(seed: u64) -> Self {
        Self::with_faults(seed, Faults::perfect())
    }

    pub fn with_faults(seed: u64, faults: Faults) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                inboxes: HashMap::new(),
                in_flight: BinaryHeap::new(),
                partitions: Vec::new(),
                now: 0,
                seq: 0,
                rng: seed | 1,
                faults,
                stats: NetStats::default(),
                closed: false,
            })),
        }
    }

    /// Registers a node and returns its transport.
    pub fn node(&self, id: PeerId) -> SimHandle {
        self.state.lock().unwrap().inboxes.entry(id).or_default();
        SimHandle {
            id,
            net: Arc::clone(&self.state),
        }
    }

    /// Cuts the mesh into groups that cannot reach each other.
    ///
    /// Messages already in flight across the split are dropped, the same as a
    /// cable being pulled — they do not queue up waiting to be healed.
    pub fn partition(&self, groups: &[&[PeerId]]) {
        let mut s = self.state.lock().unwrap();
        s.partitions = groups
            .iter()
            .map(|g| g.iter().copied().collect::<HashSet<_>>())
            .collect();

        let held = std::mem::take(&mut s.in_flight);
        let mut kept = BinaryHeap::new();
        for m in held {
            if s.reachable(&m.from, &m.to) {
                kept.push(m);
            } else {
                s.stats.partitioned += 1;
            }
        }
        s.in_flight = kept;
    }

    pub fn heal(&self) {
        self.state.lock().unwrap().partitions.clear();
    }

    /// Delivers the next message due. `false` when nothing is in flight.
    pub fn step(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        step_locked(&mut s)
    }

    /// Runs until nothing is in flight, and reports how many messages landed.
    ///
    /// Bounded: a protocol that answers every message with another would
    /// otherwise spin here forever, and a hang is a much worse test failure than
    /// an assertion.
    pub fn settle(&self) -> u64 {
        const LIMIT: u64 = 1_000_000;
        let mut n = 0;
        while n < LIMIT && self.step() {
            n += 1;
        }
        n
    }

    pub fn now(&self) -> u64 {
        self.state.lock().unwrap().now
    }

    pub fn stats(&self) -> NetStats {
        self.state.lock().unwrap().stats
    }

    pub fn in_flight(&self) -> usize {
        self.state.lock().unwrap().in_flight.len()
    }

    pub fn set_faults(&self, faults: Faults) {
        self.state.lock().unwrap().faults = faults;
    }

    /// Closes the network: every `recv` returns `None` from now on.
    pub fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }
}

fn step_locked(s: &mut State) -> bool {
    let m = match s.in_flight.pop() {
        Some(m) => m,
        None => return false,
    };
    s.now = s.now.max(m.at);

    // Checked again at delivery, not only at send: a partition that appeared
    // while this was in flight still cuts it.
    if !s.reachable(&m.from, &m.to) {
        s.stats.partitioned += 1;
        return true;
    }

    if let Some(inbox) = s.inboxes.get_mut(&m.to) {
        inbox.push_back((m.from, m.msg));
        s.stats.delivered += 1;
    }
    true
}

pub struct SimHandle {
    id: PeerId,
    net: Arc<Mutex<State>>,
}

impl SimHandle {
    /// Messages waiting for this node right now.
    pub fn inbox_len(&self) -> usize {
        self.net
            .lock()
            .unwrap()
            .inboxes
            .get(&self.id)
            .map(|q| q.len())
            .unwrap_or(0)
    }
}

impl Transport for SimHandle {
    fn local_id(&self) -> PeerId {
        self.id
    }

    fn peers(&self) -> Vec<PeerId> {
        let s = self.net.lock().unwrap();
        let mut v: Vec<PeerId> = s
            .inboxes
            .keys()
            .copied()
            .filter(|p| *p != self.id && s.reachable(&self.id, p))
            .collect();
        // Sorted: hash-map order must never reach a decision path.
        v.sort();
        v
    }

    fn send(&self, to: &PeerId, msg: Message) -> Result<()> {
        let mut s = self.net.lock().unwrap();
        if s.closed {
            return Err(Error::Closed);
        }
        if !s.inboxes.contains_key(to) {
            return Err(Error::UnknownPeer);
        }

        s.stats.sent += 1;
        s.stats.bytes += msg.len() as u64;

        if !s.reachable(&self.id, to) {
            s.stats.partitioned += 1;
            return Ok(()); // best effort: a partition looks like loss
        }
        let (drop_pct, dup_pct, max_delay) = {
            let f = s.faults;
            (f.drop_percent, f.duplicate_percent, f.max_delay)
        };

        if s.percent_hits(drop_pct) {
            s.stats.dropped += 1;
            return Ok(());
        }

        let copies = if s.percent_hits(dup_pct) {
            s.stats.duplicated += 1;
            2
        } else {
            1
        };

        for _ in 0..copies {
            let delay = if max_delay == 0 {
                0
            } else {
                s.roll() % (max_delay + 1)
            };
            let at = s.now + 1 + delay;
            let seq = s.seq;
            s.seq += 1;
            s.in_flight.push(InFlight {
                at,
                seq,
                from: self.id,
                to: *to,
                msg: msg.clone(),
            });
        }
        Ok(())
    }

    /// Delivers from this node's inbox, stepping the network as needed.
    ///
    /// `None` means nothing can arrive any more — the network is closed, or
    /// idle with nothing in flight. In a single-threaded simulation that is the
    /// honest meaning of "blocked forever".
    fn recv(&self) -> Result<Option<(PeerId, Message)>> {
        loop {
            let mut s = self.net.lock().unwrap();
            if let Some(m) = s.inboxes.get_mut(&self.id).and_then(|q| q.pop_front()) {
                return Ok(Some(m));
            }
            if s.closed {
                return Ok(None);
            }
            if !step_locked(&mut s) {
                return Ok(None);
            }
        }
    }

    fn try_recv(&self) -> Result<Option<(PeerId, Message)>> {
        let mut s = self.net.lock().unwrap();
        Ok(s.inboxes.get_mut(&self.id).and_then(|q| q.pop_front()))
    }
}
