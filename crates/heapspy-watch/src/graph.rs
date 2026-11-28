//! The watcher's object graph: one full walk, then patches.
//!
//! Nodes live in a slab (`nodes`) addressed by `u32` slot; freed slots are
//! reused. Edges point at slots. Each node counts its in-graph referrers,
//! so an untracked object nothing points at any more can be dropped: a
//! dump only emits untracked objects it reaches. Tracked objects stay until
//! a re-read finds their memory freed, as a dump lists every object on the
//! GC lists whether or not anything reaches it.
//!
//! `footprint` maps a page to the slots whose last parse read it: when the
//! page changes, those objects are read again.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use heapspy_reader::cpython::{ParsedObject, Session};
use heapspy_reader::{MemorySource, MemorySourceExt};
use heapspy_snapshot::{ObjectFlags, RootKind, TypeId};

use crate::pool::{Done, Item, Pool};
use crate::source::{Tracer, PAGE};

pub const NONE: u32 = u32::MAX;

/// Multiplicative hash for address keys; SipHash dominates otherwise.
#[derive(Default)]
pub struct AddrHasher(u64);

impl Hasher for AddrHasher {
    fn finish(&self) -> u64 {
        let h = self.0;
        (h ^ (h >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (h >> 29)
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.0 = (self.0 ^ x as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(23) ^ v).wrapping_mul(0xff51_afd7_ed55_8ccd);
    }
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v as u64);
    }
}

pub type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<AddrHasher>>;
pub type FastSet<K> = HashSet<K, BuildHasherDefault<AddrHasher>>;

#[derive(Clone, Debug)]
pub struct Node {
    pub addr: u64,
    pub type_addr: u64,
    pub size: u64,
    pub type_id: TypeId,
    pub edges: Box<[u32]>,
    pub indeg: u32,
    pub tracked: bool,
    /// Its type is GC-aware (a container), tracked or not.
    pub gc: bool,
    pub live: bool,
    /// An unwatched immutable leaf (0: not one): 1 for an int, 2 for a
    /// float, 3 for a small compact-ASCII `str`, 4 for a small `bytes`;
    /// for 3 and 4 `fp_sig` holds the [`leaf_tok`]. See [`Graph::is_leaf`].
    pub leafy: u8,
    /// Last round this node was queued for a re-read.
    pub stamp: u32,
    /// Hash of the reads its last parse made: the page index is only
    /// rebuilt when they change.
    pub fp_sig: u32,
    /// Hash of its edge targets at the last parse when all were resolved
    /// (0 otherwise): an unchanged object skips edge patching untouched.
    pub edge_sig: u32,
    /// Address of the word each edge was read from, in edge order, when
    /// every edge is a plain field of memory in its footprint (see
    /// [`edge_words`]). With these, a re-read whose other bytes ("shape")
    /// did not change just reads these words again: no walker parse.
    pub ewords: Option<Box<[u64]>>,
}

/// One object's entry in a page's footprint: which bytes of the page its
/// last parse read, and what they hashed to (masked) when last examined.
#[derive(Clone, Copy, Debug)]
pub struct Fp {
    pub slot: u32,
    /// 0: not examined yet.
    slice: u32,
    /// Hash of the same bytes with the object's edge words zeroed: when it
    /// stays the same, only edge words changed (0: not known).
    shape: u32,
    /// Byte ranges of the page the parse depends on (the second is empty
    /// when one covers it all).
    lo: u16,
    hi: u16,
    lo2: u16,
    hi2: u16,
    /// Offset of the object in this page, or `NOT_HERE` when it only reads
    /// the page (an item array, a dict table, a straddling object).
    off: u16,
    gc: bool,
    /// Which words of the first range are edge words of the object (bit
    /// i: word `lo / 8 + i`), so the filter can tell "only pointers
    /// changed" without fetching the node: valid when `ev` is 1. `ev` 2:
    /// the object has no edge words (always the walker); 0: ask the node
    /// (edge words outside the first 64 words of the range).
    emask: u64,
    ev: u8,
}

const NOT_HERE: u16 = u16::MAX;

/// Where one patch spent its time, in milliseconds.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct PhaseMs {
    /// Reading and masking changed pages, slice hashes.
    pub filter: f64,
    /// Header checks of candidates (still live, GC state).
    pub live: f64,
    /// Incremental big-list reads.
    pub lists: f64,
    /// Walker parses of existing objects.
    pub parse: f64,
    /// Footprint and new-target bookkeeping after parses.
    pub footprint: f64,
    pub roots: f64,
    /// Finding, checking and parsing new objects.
    pub new_objects: f64,
    /// Edge patching and in-degrees.
    pub edges: f64,
    pub sweep: f64,
    /// Baselines of never-written pages (see `Graph::seed`).
    pub seed: f64,
}

fn ms(t: std::time::Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// What one patch changed.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct PatchStats {
    pub candidates: u64,
    /// Re-reads that only had to read edge words again (shape unchanged).
    pub fast: u64,
    pub reparsed: u64,
    pub changed: u64,
    pub added: u64,
    pub freed: u64,
    pub dropped_unreachable: u64,
    pub added_bytes: u64,
    pub freed_bytes: u64,
    pub edges_added: u64,
    pub edges_removed: u64,
    pub not_objects: u64,
    /// Dirty pages whose masked content did not change (only reference
    /// counts or GC links were written): nothing in them was re-read.
    pub refcount_only_pages: u64,
    /// Reads that looked torn and were kept for the next round.
    pub torn: u64,
    /// Objects on changed pages whose own slice did not change (not re-read).
    pub unchanged_on_changed_pages: u64,
    /// Large lists updated slot by slot, and the slots they re-read.
    pub lists_incremental: u64,
    pub list_slots_read: u64,
    /// Why candidates were chosen: an object in the page whose slice
    /// changed, one seen in this page for the first time, or an object that
    /// reads the page from elsewhere (an array, a table, a straddler).
    pub cand_slice: u64,
    /// Immutable leaves (int, float) checked by header instead of parsed.
    pub leaf_checks: u64,
    pub cand_first: u64,
    pub cand_reader: u64,
    /// Distinct pages behind the `cand_reader` candidates, and the largest
    /// number of readers of one page.
    pub reader_pages: u64,
    pub max_readers: u64,
    /// Objects parsed on worker threads this round.
    pub parallel_parses: u64,
    pub phase_ms: PhaseMs,
}

/// Per-round activity, by slot, for the video frames.
#[derive(Default)]
pub struct Activity {
    pub reparsed: Vec<u32>,
    pub changed: Vec<u32>,
    /// (new slot, slot of the object whose edge led to it, or NONE for a root)
    pub added: Vec<(u32, u32)>,
    /// (slot it had, size)
    pub freed: Vec<(u32, u64)>,
}

#[derive(Default)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub map: FastMap<u64, u32>,
    /// Freed slots (never reused).
    pub dead: u64,
    pub roots: Vec<(u32, RootKind, String)>,
    root_set: FastSet<u32>,
    pub footprint: FastMap<u64, Vec<Fp>>,
    pub live: u64,
    pub round: u32,
    pub type_names: FastMap<u32, String>,
    /// Slots whose in-degree dropped to 0 since the last sweep.
    pending: Vec<u32>,
    /// Slots whose last read looked torn, re-read next round.
    retry: Vec<u32>,
    /// Edge targets that did not parse, and how often: their referrer is
    /// read again next round (the target may have been half-built), twice
    /// at most.
    failed: FastMap<u64, u8>,
    /// Hash of each page as last read, with reference counts and GC links
    /// of the objects in it masked out (see [`Graph::mask_words`]).
    page_hash: FastMap<u64, u64>,
    /// Filter dirty pages through `page_hash` (on by default).
    pub mask: bool,
    /// What the watcher saw happen to objects that changed or appeared
    /// after the full walk (for the object inspector).
    pub history: FastMap<u32, History>,
    /// Large lists followed slot by slot instead of re-parsed whole.
    lists: FastMap<u32, ListState>,
    /// `(ob_item, allocated)` offsets of `PyListObject`, when known.
    pub list_offsets: Option<(u64, u64)>,
    /// Type object address -> this graph's type id (the main session's).
    type_ids: FastMap<u64, TypeId>,
    /// Type objects of int and float seen so far: (type id, leaf kind).
    leaf_types: FastMap<u64, (TypeId, u8)>,
    /// `(long_tag, long_digits)` offsets of `PyLongObject`, when known.
    pub long_offsets: Option<(u64, u64)>,
    /// Pages whose content changed this round (set by the filter).
    written: FastSet<u64>,
    /// Leaf addresses checked against memory in the current batch.
    verified: FastSet<u64>,
    /// Pages with entries that have no baseline yet (see [`Graph::seed`]),
    /// and those given one last round.
    unseeded: Option<Vec<u64>>,
    provisional: Vec<u64>,
    /// Type ids of objects whose slots hold temporaries (frames,
    /// generators, coroutines).
    temp_types: FastSet<u32>,
    /// Slots the graph changed at since [`Graph::dom_reset`], for the
    /// incremental dominator update (`incdom`): every slot whose edges
    /// changed, that gained or lost a referrer (or its place among the
    /// roots), or that was removed. `None`: too many to be worth it.
    dom_touched: Option<Vec<u32>>,
    /// `(length, state)` offsets of `PyASCIIObject`, when known.
    pub str_offsets: Option<(u64, u64)>,
    /// HEAPSPY_WATCH_DEBUG is set.
    pub debug: bool,
    /// Consecutive torn parses of an object (see the re-read loop).
    torn_tries: FastMap<u32, u8>,
    /// `--slice-filter`: on a changed page, re-read only the objects whose
    /// bytes in it changed. Measured 1.5x faster rounds on a 1 GB cold
    /// heap, but verification still finds rare misses under heavy churn,
    /// so it is off by default (every object on a changed page is re-read).
    pub slice_filter: bool,
    /// HEAPSPY_WATCH_DEBUG: types of objects re-read because their slice
    /// changed, summed over the run.
    pub slice_types: Option<FastMap<u32, u64>>,
}

/// A large list as last read: its item array and the target of each item.
#[derive(Default)]
struct ListState {
    items: u64,
    alloc: u64,
    addrs: Vec<u64>,
    /// Slot of each item's target (NONE when not in the graph).
    slots: Vec<u32>,
    /// Items whose target did not parse (perhaps half-built when read):
    /// read again every round until they do.
    unresolved: Vec<usize>,
    /// The in-degrees its items hold are counted through `slots` (not
    /// through the node's edges from an earlier walker parse).
    seeded: bool,
}

/// Lists at least this long are followed incrementally.
const BIG_LIST: usize = 2048;

/// What a big list's re-read found: where it changed.
struct ListDelta {
    slot: u32,
    len: usize,
    changes: Vec<(usize, u64)>,
    items: u64,
    alloc: u64,
    size: u64,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct History {
    /// Round the object was first seen in (0: the full walk).
    pub born: u32,
    /// Last round its edges changed, and how many rounds they did.
    pub last_changed: u32,
    pub changes: u32,
}

/// A type name a real type has: printable, not empty, not all digits.
fn sane_type_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() < 200
        && n.chars().all(|c| c.is_ascii_graphic())
        && !n.chars().all(|c| c.is_ascii_digit())
}

/// Larger than any object these workloads make: a size like this is a
/// field read while the target was changing it.
const TORN_SIZE: u64 = 1 << 30;

/// Whether a parse of a running target should not be trusted yet.
fn torn(p: &ParsedObject) -> bool {
    p.shallow_size > TORN_SIZE || p.flags.0 & ObjectFlags::PARTIAL.0 != 0
}

/// Pages an object's parse depends on: reads of its own memory (from just
/// before it, where the GC header is, to 512 bytes in) and every read of 24
/// bytes or more (item arrays, dict tables). Short reads elsewhere are
/// checks of other objects' headers (a key's type, an edge target's
/// refcount), which belong to those objects.
/// Bytes the parse of the object at `addr` depends on, page by page, from
/// the reads it made: its own memory (from just before it, where the GC
/// header and managed-dict words are, to 128 bytes in) and every read of 24
/// bytes or more (item arrays, dict tables). Short reads elsewhere are
/// checks of other objects' headers (a key's type, an edge target's
/// refcount), which belong to those objects. At most two ranges per page
/// are kept: a third is merged into the nearest.
fn footprint_ranges(addr: u64, log: &[(u64, u32)], targets: &[u64], out: &mut Vec<Range>) {
    let mut ts: Vec<u64> = targets.iter().copied().filter(|&t| t != addr).collect();
    ts.sort_unstable();
    let mut raw: Vec<(u64, u16, u16)> = Vec::with_capacity(log.len() + 1);
    for &(s, len) in log {
        // Nothing larger than an object can be (a refused, torn read).
        if len == 0 || len as u64 > 1 << 26 {
            continue;
        }
        // A short read at the start of an object this parse found as an
        // edge target checks that object (its refcount, type, length):
        // that object's own entry tracks those bytes. Everything else this
        // parse read (its fields, its dict's keys header and entries, its
        // item array), short or long, is its own dependency.
        // Its own memory always counts, even next to a target.
        let own = s >= addr.saturating_sub(48) && s < addr.saturating_add(128);
        let i = ts.partition_point(|&t| t <= s);
        if !own && len <= 16 && i > 0 && s < ts[i - 1] + 32 {
            continue;
        }
        // A longer read that starts inside the head of an edge target is
        // the walker looking into that object (a key string's text for a
        // label, a closure tuple's cells). What it finds there is that
        // object's business, and its bytes include reference counts that
        // nothing masks when the target is an unwatched leaf: one dict
        // creation bumping a shared key string's count made every dict
        // with a key on that page look changed (1.2M walker parses in one
        // round on the cold heap).
        if !own && len <= 4096 && i > 0 && s < ts[i - 1] + 64 {
            continue;
        }
        let end = s.saturating_add(len as u64);
        let mut p = s / PAGE;
        while p * PAGE < end {
            let base = p * PAGE;
            raw.push((
                p,
                (s.max(base) - base) as u16,
                (end.min(base + PAGE) - base) as u16,
            ));
            p += 1;
        }
    }
    let p = addr / PAGE;
    let front = (addr.saturating_sub(32).max(p * PAGE) - p * PAGE) as u16;
    raw.push((p, front, (addr - p * PAGE + 8).min(PAGE) as u16));
    raw.sort_unstable();
    out.clear();
    let mut k = 0;
    while k < raw.len() {
        let page = raw[k].0;
        // Merge overlapping or touching ranges of this page.
        let mut rs: Vec<(u16, u16)> = Vec::new();
        while k < raw.len() && raw[k].0 == page {
            let (_, lo, hi) = raw[k];
            match rs.last_mut() {
                Some(r) if lo <= r.1 => r.1 = r.1.max(hi),
                _ => rs.push((lo, hi)),
            }
            k += 1;
        }
        // Then close the smallest gaps until two remain.
        while rs.len() > 2 {
            let g = (0..rs.len() - 1)
                .min_by_key(|&i| rs[i + 1].0 - rs[i].1)
                .unwrap();
            rs[g].1 = rs[g + 1].1;
            rs.remove(g + 1);
        }
        let (lo2, hi2) = rs.get(1).copied().unwrap_or((0, 0));
        out.push(Range {
            page,
            lo: rs[0].0,
            hi: rs[0].1,
            lo2,
            hi2,
        });
    }
}

fn log_sig(log: &[(u64, u32)]) -> u32 {
    let w: Vec<u64> = log.iter().map(|&(a, l)| a ^ ((l as u64) << 48)).collect();
    (hash_words(&w) as u32).max(1)
}

/// A parse's footprint: its read log's signature and the byte ranges it
/// depends on, page by page (see [`footprint_ranges`]). `sig` 0: none.
#[derive(Clone, Debug, Default)]
pub struct Footprint {
    pub sig: u32,
    pub ranges: Vec<Range>,
    /// See [`Node::ewords`].
    pub ewords: Option<Box<[u64]>>,
    /// The object's `Session::leaf_token` when it is an immutable leaf
    /// small enough not to be watched (0: it is watched; no ranges then).
    pub leaf: u64,
}

/// Objects larger than this are always watched: below it, a block reused
/// at the same address holds an object of nearly the same size.
const LEAF_MAX_SIZE: u64 = 512;

/// The token of `p` at `addr` if it may go unwatched (see
/// [`Graph::is_leaf`]), else 0.
pub fn leaf_token(sess: &mut Session<'_, '_>, addr: u64, type_addr: u64, p: &ParsedObject) -> u64 {
    if !p.edges.is_empty() || p.shallow_size > LEAF_MAX_SIZE || off("LEAF") || off("STR") {
        return 0;
    }
    sess.leaf_token(addr, type_addr).unwrap_or(0)
}

/// Words read from the start of a leaf to check it: its header and what
/// fixes its size (an int's tag, a str's length and state, a bytes' length).
const LEAF_WORDS: usize = 6;

/// A token folded to the 32 bits a node keeps (never 0).
fn leaf_tok(token: u64) -> u32 {
    ((token ^ (token >> 32)) as u32).max(1)
}

/// Objects with more edges than this always take the walker: their edge
/// word lists would cost more memory than the parse saves.
const FAST_MAX_EDGES: usize = 256;

/// The word each of `targets` was read from, inside the footprint
/// `ranges`, in edge order; `None` when some target is not a word there
/// (an edge the walker derived, or memory that changed since the parse).
/// Equal targets take distinct words, lowest address first.
fn edge_words(src: &dyn MemorySource, ranges: &[Range], targets: &[u64]) -> Option<Box<[u64]>> {
    if targets.is_empty() {
        return Some(Box::new([]));
    }
    let mut words: Vec<(u64, u64)> = Vec::new();
    let mut buf = [0u8; PAGE as usize];
    for r in ranges {
        let base = r.page * PAGE;
        for (lo, hi) in [(r.lo, r.hi), (r.lo2, r.hi2)] {
            if hi <= lo {
                continue;
            }
            let (lo, hi) = word_span(lo, hi);
            let b = &mut buf[lo * 8..hi * 8];
            src.read(base + lo as u64 * 8, b).ok()?;
            for (i, c) in b.chunks_exact(8).enumerate() {
                let v = u64::from_le_bytes(c.try_into().unwrap());
                words.push((v, base + (lo + i) as u64 * 8));
            }
        }
    }
    words.sort_unstable();
    words.dedup();
    let mut used = vec![false; words.len()];
    let mut out = Vec::with_capacity(targets.len());
    for &t in targets {
        let mut i = words.partition_point(|w| w.0 < t);
        while i < words.len() && words[i].0 == t && used[i] {
            i += 1;
        }
        if i == words.len() || words[i].0 != t {
            return None;
        }
        used[i] = true;
        out.push(words[i].1);
    }
    Some(out.into_boxed_slice())
}

/// Words `[lo, hi)` of a page covering bytes `lo..hi` (as the filter
/// hashes them).
fn word_span(lo: u16, hi: u16) -> (usize, usize) {
    let lo = (lo / 8) as usize;
    let hi = (hi as usize)
        .div_ceil(8)
        .max(lo + 1)
        .min((PAGE / 8) as usize);
    (lo, hi)
}

/// The footprint of a parse of the object at `addr` that made the reads in
/// `log` and found edges to `targets`.
/// `exact`: every edge is a field (see [`ParsedObject::exact`]); only then
/// are edge words looked for.
pub fn footprint_of(
    src: &dyn MemorySource,
    addr: u64,
    log: &[(u64, u32)],
    targets: &[u64],
    exact: bool,
    leaf: u64,
) -> Footprint {
    if leaf != 0 {
        return Footprint {
            leaf,
            ..Footprint::default()
        };
    }
    let mut ranges = Vec::new();
    footprint_ranges(addr, log, targets, &mut ranges);
    let ewords = (exact && targets.len() <= FAST_MAX_EDGES && !off("FAST"))
        .then(|| edge_words(src, &ranges, targets))
        .flatten();
    Footprint {
        sig: log_sig(log),
        ranges,
        ewords,
        leaf: 0,
    }
}

/// Up to two byte ranges of one page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    page: u64,
    lo: u16,
    hi: u16,
    lo2: u16,
    hi2: u16,
}

/// Whether the object at `addr` with recorded type `type_addr` still looks
/// live: a sane refcount and the same type. A freed object has a zero
/// count (GC objects) or a free-list link in that word (others).
pub fn still_live(src: &dyn MemorySource, addr: u64, type_addr: u64) -> bool {
    let Ok(h) = src.read_vec(addr, 16) else {
        return false;
    };
    let refcnt = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let t = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let immortal = (refcnt as u32 as i32) < 0;
    if t != type_addr {
        return false;
    }
    immortal || (refcnt != 0 && refcnt >> 32 == 0)
}

/// [`still_live`] through the round's bulk-fetched pages.
fn live_at(src: &Tracer, addr: u64, type_addr: u64) -> bool {
    let Some([refcnt, t]) = src.peek::<2>(addr) else {
        return false;
    };
    let immortal = (refcnt as u32 as i32) < 0;
    t == type_addr && (immortal || (refcnt != 0 && refcnt >> 32 == 0))
}

/// Whether the object at `addr` is on a GC list now: its type is GC-aware
/// and `_gc_next` in the header in front of it is set.
fn gc_state(sess: &mut Session<'_, '_>, src: &dyn MemorySource, addr: u64) -> (bool, bool) {
    let Ok(t) = src.read_ptr(addr + 8) else {
        return (false, false);
    };
    let gc = sess.is_gc_type(t).unwrap_or(false);
    let tracked = gc && src.read_ptr(addr - 16).is_ok_and(|n| n != 0);
    (gc, tracked)
}

impl Graph {
    pub fn type_name(&self, id: TypeId) -> &str {
        self.type_names
            .get(&id.0)
            .map(|s| s.as_str())
            .unwrap_or("?")
    }

    pub fn refresh_type_names(&mut self, sess: &Session<'_, '_>) {
        for (id, n) in sess.type_names() {
            if matches!(
                n.as_str(),
                "frame" | "generator" | "coroutine" | "async_generator"
            ) {
                self.temp_types.insert(id.0);
            }
            self.type_names.entry(id.0).or_insert(n);
        }
    }

    pub fn is_root(&self, slot: u32) -> bool {
        self.root_set.contains(&slot)
    }

    fn alloc(&mut self, p: &ParsedObject, type_addr: u64, tracked: bool, gc: bool) -> u32 {
        let n = Node {
            addr: p.addr,
            type_addr,
            size: p.shallow_size,
            type_id: p.type_id,
            edges: Box::new([]),
            indeg: 0,
            tracked,
            gc,
            live: true,
            leafy: 0,
            stamp: 0,
            fp_sig: 0,
            edge_sig: 0,
            ewords: None,
        };
        // Slots are never reused: a referrer not re-read yet may still hold
        // an edge to a freed slot, and reuse would point it at a stranger
        // and corrupt that one's in-degree. Churn is small next to the heap.
        // Grown by an eighth, not doubled: the array is over a gigabyte
        // on a large heap.
        if self.nodes.len() == self.nodes.capacity() {
            self.nodes.reserve_exact(self.nodes.len() / 8 + 4096);
        }
        self.nodes.push(n);
        let slot = (self.nodes.len() - 1) as u32;
        self.map.insert(p.addr, slot);
        self.live += 1;
        self.type_ids.entry(type_addr).or_insert(p.type_id);
        if !self.leaf_types.contains_key(&type_addr) {
            let kind = match self.type_names.get(&p.type_id.0).map(|s| s.as_str()) {
                Some("int") if self.long_offsets.is_some() => Some(1),
                Some("float") => Some(2),
                _ => None,
            };
            if let Some(k) = kind {
                self.leaf_types.insert(type_addr, (p.type_id, k));
            }
        }
        if let Some(&(_, k)) = self.leaf_types.get(&type_addr).filter(|_| !off("LEAF")) {
            self.nodes[slot as usize].leafy = k;
        }
        slot
    }

    /// Record what `slot`'s parse read (its read log), page by page.
    /// Nothing to do when the parse made the same reads as last time (the
    /// usual case), checked by a hash of the log before any work.
    fn record_footprint(
        &mut self,
        slot: u32,
        log: &[(u64, u32)],
        targets: &[u64],
        ranges: &mut Vec<Range>,
    ) {
        let sig = log_sig(log);
        if self.nodes[slot as usize].fp_sig == sig {
            return;
        }
        let addr = self.nodes[slot as usize].addr;
        footprint_ranges(addr, log, targets, ranges);
        self.set_footprint(slot, ranges);
        self.nodes[slot as usize].fp_sig = sig;
    }

    /// [`Graph::record_footprint`] with the ranges already computed (on a
    /// worker).
    fn record_fp(&mut self, slot: u32, fp: &mut Footprint) {
        // Immutable leaves are not watched: see [`Graph::probe`].
        if self.is_leaf(slot) {
            return;
        }
        if fp.leaf != 0 {
            let n = &mut self.nodes[slot as usize];
            n.leafy = if fp.leaf & 0xff == 1 { 4 } else { 3 };
            n.fp_sig = leaf_tok(fp.leaf);
            return;
        }
        // The page index holds each entry's edge-word mask: it has to be
        // set again when the edge words change, even with the same reads.
        let same_words = self.nodes[slot as usize].ewords == fp.ewords;
        self.nodes[slot as usize].ewords = fp.ewords.take();
        if fp.sig == 0 || (same_words && self.nodes[slot as usize].fp_sig == fp.sig) {
            return;
        }
        self.set_footprint(slot, &fp.ranges);
        self.nodes[slot as usize].fp_sig = fp.sig;
    }

    fn set_footprint(&mut self, slot: u32, ranges: &[Range]) {
        let n = &self.nodes[slot as usize];
        let (addr, gc) = (n.addr, n.gc);
        for r in ranges {
            let p = r.page;
            let off = if addr / PAGE == p {
                (addr - p * PAGE) as u16
            } else {
                NOT_HERE
            };
            let (mut emask, mut ev) = (0u64, 2u8);
            if let Some(ew) = &self.nodes[slot as usize].ewords {
                ev = 1;
                let (w0, w1) = word_span(r.lo, r.hi);
                for &a in ew.iter().filter(|&&a| a / PAGE == p) {
                    let i = ((a - p * PAGE) / 8) as usize;
                    if i >= w0 && i < w1 && i - w0 < 64 {
                        emask |= 1 << (i - w0);
                    } else {
                        ev = 0;
                    }
                }
            }
            let v = self.footprint.entry(p).or_default();
            let new = Fp {
                slot,
                slice: 0,
                shape: 0,
                lo: r.lo,
                hi: r.hi,
                lo2: r.lo2,
                hi2: r.hi2,
                off,
                gc,
                emask,
                ev,
            };
            match v.iter_mut().find(|e| e.slot == slot) {
                Some(e) => {
                    if (e.lo, e.hi, e.lo2, e.hi2, e.off, e.gc, e.emask, e.ev)
                        != (new.lo, new.hi, new.lo2, new.hi2, off, gc, emask, ev)
                    {
                        *e = new;
                    }
                }
                None => v.push(new),
            }
        }
    }

    /// One full walk: every GC-tracked object, everything they and the roots
    /// reach.
    pub fn full_walk(sess: &mut Session<'_, '_>, src: &Tracer, pool: Option<&Pool>) -> Graph {
        let mut g = Graph::default();
        let t0 = std::time::Instant::now();
        let (tracked, _complete) = sess.gc_tracked();
        if let Some(pool) = pool {
            pool.set_tracked(&tracked);
        }
        let t_lists = ms(t0);
        let t0 = std::time::Instant::now();
        for &a in &tracked {
            let _ = sess.note_namespace(a);
        }
        let t_ns = ms(t0);
        let roots = sess.roots().unwrap_or_default();
        let (mut t_parse, mut t_apply) = (0.0, 0.0);
        let mut parsed: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut seen: FastSet<u64> = tracked.iter().copied().collect();
        // Waves: the GC lists first, then what they and the roots reach
        // that nothing parsed yet, and so on. Each wave is parsed on the
        // workers when there are any; the graph is built here.
        let mut wave: Vec<(u64, bool)> = tracked.iter().map(|&a| (a, true)).collect();
        for r in &roots {
            if seen.insert(r.0) {
                wave.push((r.0, false));
            }
        }
        while !wave.is_empty() {
            let mut next: Vec<(u64, bool)> = Vec::new();
            // In chunks: a whole wave of results (with edges and read logs)
            // held at once is gigabytes on a large heap.
            for wave in wave.chunks(CHUNK) {
                let t0 = std::time::Instant::now();
                let results: Vec<Done> = match pool {
                    Some(pool) if wave.len() >= PAR_MIN => {
                        let items: Vec<Item> = wave
                            .iter()
                            .map(|&(a, t)| Item {
                                addr: a,
                                tracked: Some(t),
                                check: false,
                                leaf_ok: true,
                            })
                            .collect();
                        pool.run(&items)
                    }
                    _ => wave
                        .iter()
                        .map(|&(a, t)| {
                            src.start_log();
                            let r = sess.parse(a, t);
                            let log = src.take_log();
                            let type_addr = src.read_ptr(a + 8).unwrap_or(0);
                            let parsed = r.ok().flatten();
                            let fp = parsed
                                .as_ref()
                                .map(|p| {
                                    let leaf = leaf_token(sess, a, type_addr, p);
                                    footprint_of(src, a, &log, &p.edges, p.exact, leaf)
                                })
                                .unwrap_or_default();
                            Done {
                                addr: a,
                                gc: sess.is_gc_type(type_addr).unwrap_or(false),
                                tracked: t,
                                type_addr,
                                parsed,
                                type_name: String::new(),
                                fp,
                            }
                        })
                        .collect(),
                };
                t_parse += ms(t0);
                let t0 = std::time::Instant::now();
                for mut d in results {
                    let Some(mut p) = d.parsed.take() else {
                        continue;
                    };
                    p.type_id = g.main_type(sess, d.type_addr, p.type_id);
                    let slot = g.alloc(&p, d.type_addr, d.tracked, d.gc);
                    if torn(&p) {
                        g.nodes[slot as usize].size = 0;
                        g.retry.push(slot);
                    } else {
                        g.record_fp(slot, &mut d.fp);
                    }
                    for &t in &p.edges {
                        if seen.insert(t) {
                            next.push((t, false));
                        }
                    }
                    parsed.push((slot, p.edges));
                }
                t_apply += ms(t0);
            }
            wave = next;
        }
        let t0 = std::time::Instant::now();
        let threads = pool.map_or(1, |p| p.workers);
        // In chunks: the plans of 13.6M objects at once were gigabytes.
        for part in parsed.chunks(CHUNK) {
            g.set_edges_many(part, threads, &mut PatchStats::default());
        }
        drop(parsed);
        g.set_roots(roots);
        g.refresh_type_names(sess);
        sess.end_round();
        eprintln!(
            "full walk phases: gc lists {t_lists:.0} ms, namespaces {t_ns:.0} ms, \
             parse {t_parse:.0} ms, graph {t_apply:.0} ms, edges {:.0} ms",
            ms(t0)
        );
        g
    }

    /// After the full walk (type names and layouts are known by then): find the leaf
    /// types and take every leaf out of the page index (see
    /// [`Graph::is_leaf`]).
    /// Give back what the full walk over-allocated (vectors grow by
    /// doubling: a quarter of the node array and half of the page index
    /// were spare capacity).
    pub fn compact(&mut self) {
        self.nodes.shrink_to_fit();
        for v in self.footprint.values_mut() {
            v.shrink_to_fit();
        }
        self.footprint.shrink_to_fit();
        self.page_hash.shrink_to_fit();
        self.type_ids.shrink_to_fit();
    }

    pub fn unwatch_leaves(&mut self) {
        if off("LEAF") {
            return;
        }
        for n in &self.nodes {
            if self.leaf_types.contains_key(&n.type_addr) {
                continue;
            }
            let kind = match self.type_names.get(&n.type_id.0).map(|s| s.as_str()) {
                Some("int") if self.long_offsets.is_some() => 1,
                Some("float") => 2,
                _ => continue,
            };
            self.leaf_types.insert(n.type_addr, (n.type_id, kind));
        }
        let (nodes, leaf) = (&mut self.nodes, &self.leaf_types);
        self.footprint.retain(|_, v| {
            v.retain(|e| !leaf.contains_key(&nodes[e.slot as usize].type_addr));
            !v.is_empty()
        });
        for n in nodes.iter_mut() {
            if let Some(&(_, k)) = leaf.get(&n.type_addr) {
                n.ewords = None;
                n.fp_sig = 0;
                n.leafy = k;
            }
        }
    }

    /// This graph's type id for the type at `type_addr`: known, or learned
    /// from the main session (a worker's ids mean nothing here). `own` is
    /// the id when it already comes from the main session.
    fn main_type(&mut self, sess: &mut Session<'_, '_>, type_addr: u64, own: TypeId) -> TypeId {
        if let Some(&id) = self.type_ids.get(&type_addr) {
            return id;
        }
        let id = sess.type_id(type_addr).unwrap_or(own);
        self.type_ids.insert(type_addr, id);
        id
    }

    /// Point `slot` at `targets`, read-only half: resolve the addresses to
    /// slots (unknown ones are dropped). Safe to run for many slots in parallel, as long as each slot
    /// is planned once and nothing is added or freed in between.
    fn plan_edges(&self, slot: u32, targets: &[u64]) -> EdgePlan {
        let n = &self.nodes[slot as usize];
        // Same targets as last time (by hash): nothing to touch.
        let sig = (hash_words(targets) as u32).max(1);
        // Same addresses are not always the same objects: one may have died
        // and a new one taken its block. Only skip if the old targets are
        // all still alive (a liveness read each, no hash lookups).
        if !off("EDGESIG")
            && n.edge_sig == sig
            && n.edges.iter().all(|&o| self.nodes[o as usize].live)
        {
            return EdgePlan::Same;
        }
        // Target by target: keep the old slot when it is still the same
        // object (checked through the slab, no hash lookup); look up only
        // the targets that moved. Unknown targets are dropped.
        let old = &n.edges;
        let mut new: Vec<u32> = Vec::with_capacity(targets.len());
        let mut same = old.len() == targets.len();
        for (i, &t) in targets.iter().enumerate() {
            let keep = old.get(i).copied().filter(|&o| {
                let m = &self.nodes[o as usize];
                m.live && m.addr == t
            });
            match keep {
                Some(o) => new.push(o),
                None => {
                    same = false;
                    if let Some(&x) = self.map.get(&t) {
                        new.push(x);
                    }
                }
            }
        }
        // Remember the targets only if all of them are in the graph: an
        // unresolved one must be looked up again next time.
        let sig = if new.len() == targets.len() { sig } else { 0 };
        if same {
            EdgePlan::Resign(sig)
        } else {
            // The multiset difference of old and new, for the in-degrees.
            let mut a = old.to_vec();
            let mut b = new.clone();
            a.sort_unstable();
            b.sort_unstable();
            let (mut removed, mut added) = (Vec::new(), Vec::new());
            let (mut i, mut j) = (0, 0);
            while i < a.len() || j < b.len() {
                if j == b.len() || (i < a.len() && a[i] < b[j]) {
                    removed.push(a[i]);
                    i += 1;
                } else if i == a.len() || b[j] < a[i] {
                    added.push(b[j]);
                    j += 1;
                } else {
                    i += 1;
                    j += 1;
                }
            }
            EdgePlan::New(
                sig,
                NewEdges {
                    edges: new,
                    removed,
                    added,
                },
            )
        }
    }

    /// The writing half of [`Graph::set_edges_many`].
    fn apply_edges(&mut self, slot: u32, plan: EdgePlan, st: &mut PatchStats) -> bool {
        let (sig, new) = match plan {
            EdgePlan::Same => return false,
            EdgePlan::Resign(sig) => {
                self.nodes[slot as usize].edge_sig = sig;
                return false;
            }
            EdgePlan::New(sig, new) => (sig, new),
        };
        self.nodes[slot as usize].edge_sig = sig;
        // In-degrees: the multiset difference worked out by the plan.
        for &x in &new.removed {
            self.dec(x);
        }
        for &x in &new.added {
            self.inc(x);
        }
        self.touch(slot);
        st.edges_removed += new.removed.len() as u64;
        st.edges_added += new.added.len() as u64;
        let changed = !(new.removed.is_empty() && new.added.is_empty());
        let new = new.edges;
        self.nodes[slot as usize].edges = new.into_boxed_slice();
        changed
    }

    /// [`Graph::set_edges_many`] for many slots (each at most once), planned in
    /// parallel. Returns which edge lists changed, in order.
    fn set_edges_many(
        &mut self,
        work: &[(u32, Vec<u64>)],
        threads: usize,
        st: &mut PatchStats,
    ) -> Vec<bool> {
        let plans = {
            let g = &*self;
            crate::par::map(threads, work, |(s, t)| {
                if g.nodes[*s as usize].live {
                    Some(g.plan_edges(*s, t))
                } else {
                    None
                }
            })
        };
        work.iter()
            .zip(plans)
            .map(|(&(s, _), p)| p.is_some_and(|p| self.apply_edges(s, p, st)))
            .collect()
    }

    fn set_roots(&mut self, roots: Vec<(u64, RootKind, String)>) {
        let old = std::mem::take(&mut self.root_set);
        self.roots.clear();
        let mut new: FastSet<u32> = FastSet::default();
        for (a, k, l) in roots {
            if let Some(&s) = self.map.get(&a) {
                // A root counts as one referrer.
                if new.insert(s) && !old.contains(&s) {
                    self.inc(s);
                }
                self.roots.push((s, k, l));
            }
        }
        for &s in &old {
            if !new.contains(&s) && (s as usize) < self.nodes.len() {
                self.dec(s);
            }
        }
        self.root_set = new;
    }

    fn remove(&mut self, slot: u32) {
        self.lists.remove(&slot);
        if !self.nodes[slot as usize].live {
            return;
        }
        // Its entry in its own page masks words (refcount, GC header) that
        // now belong to whatever takes its block: drop it now, or a change
        // there could go unseen for good.
        let page = self.nodes[slot as usize].addr / PAGE;
        if let Some(v) = self.footprint.get_mut(&page) {
            v.retain(|e| e.slot != slot);
        }
        let n = &mut self.nodes[slot as usize];
        n.live = false;
        let edges = std::mem::take(&mut n.edges);
        let addr = n.addr;
        if self.map.get(&addr) == Some(&slot) {
            self.map.remove(&addr);
        }
        for &t in edges.iter() {
            self.dec(t);
        }
        self.touch(slot);
        self.dead += 1;
        self.live -= 1;
    }

    /// Hash of `page` (its bytes in `data`) with every word the graph does
    /// not depend on masked: the reference count of each object in the
    /// page, and the GC header in front of each GC object, of which only
    /// "tracked or not" is kept. CPython writes reference counts even when
    /// it only reads an object, and a collection rewrites the GC links of
    /// every object it visits; neither changes an edge.
    /// Mask, in the words of `page`, what the graph does not depend on.
    pub fn mask_words(&self, page: u64, words: &mut [u64]) {
        if let Some(v) = self.footprint.get(&page) {
            mask_with(v, words);
        }
    }

    /// The candidates of the changed pages in `dirty`: for each page whose
    /// masked content changed, the objects in it whose own slice changed
    /// (see below), plus every
    /// object that reads the page without living in it (item arrays, dict
    /// tables, an object straddling the page). Slices start 32 bytes before
    /// the object (GC header and managed dict/weakref words) and overlap the
    /// next object's header. `given` holds pages already
    /// read and masked (the page-hash scan), already known to have changed.
    fn filter_dirty(
        &mut self,
        src: &Tracer,
        dirty: &[u64],
        given: &FastMap<u64, Vec<u64>>,
        st: &mut PatchStats,
        changed: &mut FastSet<u64>,
        threads: usize,
    ) -> Vec<(u32, bool)> {
        let dbg = std::env::var_os("HEAPSPY_WATCH_DEBUG").is_some();
        let t_all = std::time::Instant::now();
        let fetch: Vec<u64> = dirty
            .iter()
            .copied()
            .filter(|p| !given.contains_key(p))
            .collect();
        src.prefetch(&fetch, threads);
        let t_fetch = ms(t_all);
        // Each page's entries are taken out of the index, examined (in
        // parallel: a page only reads the graph), and put back.
        let mut jobs: Vec<(u64, Vec<Fp>)> = dirty
            .iter()
            .map(|&p| (p, self.footprint.remove(&p).unwrap_or_default()))
            .collect();
        let n_slots: u64 = jobs.iter().map(|j| j.1.len() as u64).sum();
        let biggest = jobs.iter().map(|j| j.1.len()).max().unwrap_or(0);
        let t0 = std::time::Instant::now();
        let ctx = PageCtx {
            src,
            given,
            page_hash: &self.page_hash,
            nodes: &self.nodes,
            slice_filter: self.slice_filter,
            types: self.slice_types.is_some(),
        };
        let outs = crate::par::map_mut(threads, &mut jobs, |(p, entries)| ctx.page(*p, entries));
        let t_pages = ms(t0);
        let mut out = Vec::new();
        let mut n_located = 0u64;
        for ((p, entries), o) in jobs.into_iter().zip(outs) {
            if !entries.is_empty() {
                self.footprint.insert(p, entries);
            }
            match o.hash {
                Some(h) => {
                    self.page_hash.insert(p, h);
                }
                None if o.read_failed => {
                    self.page_hash.remove(&p);
                }
                None => {}
            }
            if !o.changed {
                st.refcount_only_pages += 1;
                continue;
            }
            changed.insert(p);
            st.unchanged_on_changed_pages += o.unchanged;
            st.cand_first += o.first;
            st.cand_slice += o.slice;
            st.cand_reader += o.readers;
            if o.readers > 0 {
                st.reader_pages += 1;
                st.max_readers = st.max_readers.max(o.readers);
            }
            n_located += o.located;
            if let Some(h) = self.slice_types.as_mut() {
                for t in &o.slice_types {
                    *h.entry(*t).or_insert(0) += 1;
                }
            }
            out.extend(o.cands);
        }
        if dbg {
            eprintln!(
                "filter: {} pages, {n_slots} footprint slots (largest {biggest}), {n_located} located; \
                 prefetch {t_fetch:.1} ms, pages {t_pages:.1} ms on {threads} threads, all {:.1} ms",
                dirty.len(),
                ms(t_all)
            );
        }
        out
    }

    /// Whether `slot` is an immutable leaf: an int or float, or a small
    /// exact `str` (compact ASCII) or `bytes` (`Node::leafy`). Leaves have no
    /// entry in the page index: they have no edges, never change, and are
    /// only in the graph while something points at them, so the re-read
    /// of whatever pointed at one is what notices it going (its in-degree
    /// drops to zero). What that cannot see is the leaf's block reused by
    /// another object, which [`Graph::probe`] checks whenever a pointer
    /// newly lands on a known leaf.
    fn is_leaf(&self, slot: u32) -> bool {
        self.nodes[slot as usize].leafy != 0
    }

    /// What the graph knows about edge target `t` (read-only): unknown, a
    /// known object, or a known leaf checked against memory.
    fn probe(&self, src: &Tracer, t: u64, unmoved: bool) -> Probe {
        match self.map.get(&t) {
            Some(&x) => self.probe_slot(src, x, t, unmoved),
            None => Probe::New,
        }
    }

    /// [`Graph::probe`] once the address is known to be slot `x`.
    fn probe_slot(&self, src: &Tracer, x: u32, t: u64, unmoved: bool) -> Probe {
        let n = &self.nodes[x as usize];
        if n.leafy == 0 {
            return Probe::Known(x);
        }
        if unmoved {
            // Behind a pointer that did not move (looked at for frames
            // only, every round), a leaf on a page this round's scan did
            // not find written is the leaf it was; else this round's copy
            // of its page says.
            if !self.written.contains(&(t / PAGE)) {
                return Probe::Known(x);
            }
            return self.probe_leaf(x, &|off| src.read_u64(t + off).ok());
        }
        // A pointer that moved: read the leaf now. This round's copy of
        // its page may be older than the pointer (pages are copied one
        // after another while the target runs), and nothing looks at an
        // unwatched leaf again while the pointer stays.
        let w = src.fresh::<LEAF_WORDS>(&[t]).pop().flatten();
        self.probe_fresh(x, w)
    }

    /// [`Graph::probe_leaf`] on words just read from the leaf's start.
    fn probe_fresh(&self, x: u32, w: Option<[u64; LEAF_WORDS]>) -> Probe {
        let Some(w) = w else {
            return Probe::Stale(x);
        };
        self.probe_leaf(x, &|off| {
            // Whole words only (every offset used is one); else unknown.
            (off % 8 == 0)
                .then(|| w.get(off as usize / 8).copied())
                .flatten()
        })
    }

    /// Is the leaf at slot `x` still what memory holds? `rd(off)` is the
    /// word at that offset from its start. Same type, and the same size
    /// (int) or length and kind (str, bytes).
    fn probe_leaf(&self, x: u32, rd: &dyn Fn(u64) -> Option<u64>) -> Probe {
        let n = &self.nodes[x as usize];
        let (Some(refcnt), Some(t)) = (rd(0), rd(8)) else {
            return Probe::Stale(x);
        };
        let immortal = (refcnt as u32 as i32) < 0;
        if t != n.type_addr || !(immortal || (refcnt != 0 && refcnt >> 32 == 0)) {
            return Probe::Stale(x);
        }
        let token = match (n.leafy, self.str_offsets, self.long_offsets) {
            (1, _, Some((tag, digits))) => {
                return match rd(tag) {
                    Some(t) if digits + 4 * (t >> 3).clamp(1, 1 << 28) != n.size => {
                        Probe::Size(x, digits + 4 * (t >> 3).clamp(1, 1 << 28))
                    }
                    _ => Probe::Known(x),
                }
            }
            (3, Some((len, state)), _) => rd(len).and_then(|l| {
                // The state is a 32-bit field.
                let st = rd(state & !7)? >> ((state % 8) * 8);
                Some(heapspy_reader::cpython::leaf_token_str(l, st as u32))
            }),
            (4, _, _) => rd(16).map(heapspy_reader::cpython::leaf_token_bytes),
            _ => return Probe::Known(x),
        };
        match token {
            Some(tk) if leaf_tok(tk) == n.fp_sig => Probe::Known(x),
            _ => Probe::Stale(x),
        }
    }

    /// Apply a [`Probe`]; true if `t` has to be discovered as a new object.
    fn settle(&mut self, p: Probe) -> bool {
        match p {
            Probe::Known(_) => false,
            Probe::New => true,
            Probe::Stale(x) => {
                self.remove(x);
                true
            }
            Probe::Size(x, sz) => {
                self.nodes[x as usize].size = sz;
                false
            }
        }
    }

    /// Whether edge target `t` is not in the graph (as the object it is now).
    fn unknown(&mut self, src: &Tracer, t: u64) -> bool {
        // A leaf already read since the pointers of this batch were (a
        // shared key string has thousands of referrers) is not read
        // again. The set is cleared before each batch: a check made
        // before a pointer was read proves nothing about it.
        if self.verified.contains(&t) {
            return false;
        }
        let p = self.probe(src, t, false);
        if let Probe::Known(x) | Probe::Size(x, _) = p {
            if self.nodes[x as usize].leafy != 0 {
                self.verified.insert(t);
            }
        }
        self.settle(p)
    }

    /// Before the filter: drop the baselines taken last round for pages
    /// that turn out to have been written since (see [`Graph::seed`]).
    fn unseed(&mut self, dirty: &FastSet<u64>) {
        for p in std::mem::take(&mut self.provisional) {
            if dirty.contains(&p) {
                self.page_hash.remove(&p);
                if let Some(v) = self.footprint.get_mut(&p) {
                    for e in v.iter_mut() {
                        e.slice = 0;
                        e.shape = 0;
                    }
                }
            }
        }
    }

    /// Take baselines (masked page hash, slice hashes) of some pages that
    /// have never been written since the full walk and were not written
    /// this round: their bytes are what the walk parsed. Without one, the
    /// first write to a page makes every object on it look changed, and
    /// the target's first full garbage collection, which rewrites the GC
    /// links of every object, sent the whole cold heap through the walker
    /// (1.2M parses, 5 s, on the 300 MiB heap). With one, a page whose
    /// only writes are reference counts and GC links is skipped.
    /// A baseline is provisional for a round: the page may have been
    /// written between this round's scan and the read here, which the next
    /// scan reports; [`Graph::unseed`] drops it then.
    fn seed(&mut self, src: &Tracer, dirty: &FastSet<u64>, threads: usize) {
        const PER_ROUND: usize = 16384;
        if self.unseeded.is_none() {
            let mut v: Vec<u64> = self.footprint.keys().copied().collect();
            v.sort_unstable_by(|a, b| b.cmp(a));
            self.unseeded = Some(v);
        }
        let mut jobs: Vec<(u64, Vec<Fp>)> = Vec::new();
        let mut later: Vec<u64> = Vec::new();
        while jobs.len() < PER_ROUND {
            let Some(p) = self.unseeded.as_mut().and_then(|v| v.pop()) else {
                break;
            };
            if self.page_hash.contains_key(&p) {
                continue;
            }
            if dirty.contains(&p) {
                // Written this round without a hash (a read that failed):
                // try again another round.
                later.push(p);
                continue;
            }
            if let Some(e) = self.footprint.remove(&p) {
                jobs.push((p, e));
            }
        }
        if let Some(v) = self.unseeded.as_mut() {
            v.extend(later);
        }
        if jobs.is_empty() {
            return;
        }
        let none = FastMap::default();
        let ctx = PageCtx {
            src,
            given: &none,
            page_hash: &self.page_hash,
            nodes: &self.nodes,
            slice_filter: self.slice_filter,
            types: false,
        };
        let outs = crate::par::map_mut(threads, &mut jobs, |(p, entries)| ctx.page(*p, entries));
        for ((p, entries), o) in jobs.into_iter().zip(outs) {
            if !entries.is_empty() {
                self.footprint.insert(p, entries);
            }
            if let Some(h) = o.hash {
                self.page_hash.insert(p, h);
                self.provisional.push(p);
            }
        }
    }

    /// [`Graph::check`] for a batch of candidates, with the memory each
    /// step is about to touch requested ahead of time: the checks of one
    /// object wait on a chain of cache misses (its node, its edge words,
    /// its targets' nodes, the address map), and done one object at a
    /// time nothing overlaps them. Group prefetching, as in hash joins.
    fn check_batch(&self, src: &Tracer, batch: &[u32], slow: &FastSet<u32>) -> Vec<Check> {
        for &s in batch {
            prefetch(&self.nodes[s as usize]);
        }
        for &s in batch {
            let n = &self.nodes[s as usize];
            prefetch(n.edges.as_ptr());
            if let Some(ew) = &n.ewords {
                prefetch(ew.as_ptr());
            }
        }
        for &s in batch {
            for &e in self.nodes[s as usize].edges.iter().take(16) {
                prefetch(&self.nodes[e as usize]);
            }
        }
        let mut out: Vec<Check> = batch
            .iter()
            .map(|&s| self.check(src, s, !slow.contains(&s)))
            .collect();
        // The lookups of every pointer that moved, stage by stage: the
        // address map (a tight loop the CPU overlaps), then the nodes
        // found, then what memory says about them.
        let mut slots: Vec<u32> = Vec::new();
        for c in &out {
            if let Check::Pending(_, _, pend) = c {
                slots.extend(
                    pend.iter()
                        .map(|p| self.map.get(&p.1).copied().unwrap_or(NONE)),
                );
            }
        }
        for &x in &slots {
            if x != NONE {
                prefetch(&self.nodes[x as usize]);
            }
        }
        // Leaves behind moved pointers are read fresh, in one batch.
        let mut k = 0;
        let mut want: Vec<u64> = Vec::new();
        for c in &out {
            if let Check::Pending(_, _, pend) = c {
                for &(_, a, unmoved) in pend {
                    let x = slots[k];
                    k += 1;
                    if !unmoved && x != NONE && self.nodes[x as usize].leafy != 0 {
                        want.push(a);
                    }
                }
            }
        }
        let mut fresh = src.fresh::<LEAF_WORDS>(&want).into_iter();
        let mut k = 0;
        for c in out.iter_mut() {
            let Check::Pending(tracked, all, pend) = c else {
                continue;
            };
            let mut moved: Vec<(u16, u64, u32)> = Vec::with_capacity(pend.len());
            let mut probes: Vec<(u64, Probe)> = Vec::new();
            for &(i, a, unmoved_leaf) in pend.iter() {
                let x = slots[k];
                k += 1;
                let p = if x == NONE {
                    Probe::New
                } else if !unmoved_leaf && self.nodes[x as usize].leafy != 0 {
                    self.probe_fresh(x, fresh.next().flatten())
                } else {
                    self.probe_slot(src, x, a, unmoved_leaf)
                };
                if !unmoved_leaf || matches!(p, Probe::Stale(_)) {
                    // The slot found, for the edge patch (NONE: to be
                    // looked up once new objects are in).
                    let hint = match p {
                        Probe::Known(x) | Probe::Size(x, _) => x,
                        _ => NONE,
                    };
                    moved.push((i, a, hint));
                }
                if !matches!(p, Probe::Known(_)) {
                    probes.push((a, p));
                }
            }
            let t = match all.take() {
                Some(t) => Moved::All(t),
                None => Moved::Some(moved),
            };
            *c = Check::Fast(*tracked, t, probes);
        }
        out
    }

    /// The header checks of a candidate before it is re-read: freed, an
    /// immutable leaf, a list, or an object for the walker (with its GC
    /// state now). Only reads.
    fn check(&self, src: &Tracer, s: u32, fast: bool) -> Check {
        let n = &self.nodes[s as usize];
        if !live_at(src, n.addr, n.type_addr) {
            return Check::Freed;
        }
        // Immutable leaves (int, float): a live header of the same type
        // is all the graph needs; a counter replaced in place by a new
        // int at the same address is still "an int here, no edges".
        // (Unwatched leaves only get here when forced or retried.)
        if matches!(n.leafy, 1 | 2) {
            return Check::Leaf(self.leaf_size(src, n.addr, n.leafy));
        }
        if n.leafy == 0 && n.edges.is_empty() {
            if let Some(kind) = self.leaf_kind(s).filter(|_| !off("LEAF")) {
                return Check::Leaf(self.leaf_size(src, n.addr, kind));
            }
        }
        // The node knows its type is GC-aware (still_live checked the
        // type is unchanged): only "tracked now?" needs reading.
        let tracked = n.gc && src.peek::<1>(n.addr - 16).is_some_and(|x| x[0] != 0);
        // Only edge words changed: read them, no walker. A null word means
        // the walker would drop that edge, so it parses instead.
        if let Some(ew) = n
            .ewords
            .as_ref()
            .filter(|_| fast && !self.lists.contains_key(&s))
        {
            if let Some(t) = src.read_words(ew).filter(|t| !t.contains(&0)) {
                // Which pointers moved: the old target is gone or is not
                // at that address. Only those are probed and patched (all
                // of them when the old edges do not line up with the
                // words, an edge having been dropped as unresolved).
                let aligned = n.edges.len() == t.len() && t.len() <= u16::MAX as usize;
                // A pointer that did not move can still have a new
                // object behind it: a leaf is not watched, and a slot that
                // holds temporaries sees one freed and another built at
                // the same address. That is routine for a frame's stack
                // and locals (and a generator's, which embeds a frame),
                // so there the unmoved pointers to leaves on written
                // pages are probed too, and count as moved when the leaf
                // is gone. Elsewhere it takes a remove-then-add of the same
                // slot with the block reused in between, and probing every
                // leaf pointer of every changed object was a quarter of a
                // hot round: not done (see the caveats in the doc).
                let temps = self.temp_types.contains(&n.type_id.0);
                // (position, new value, the pointer did not move). The
                // lookups are left to `check_batch`, which does them for
                // many objects at once.
                let mut pend: Vec<(u16, u64, bool)> = Vec::new();
                for (i, &a) in t.iter().enumerate() {
                    let unmoved_leaf = aligned && {
                        let o = &self.nodes[n.edges[i] as usize];
                        o.live && o.addr == a && {
                            if o.leafy == 0 || !temps {
                                continue;
                            }
                            true
                        }
                    };
                    pend.push((i as u16, a, unmoved_leaf));
                }
                let all = (!aligned).then_some(t);
                return Check::Pending(tracked, all, pend);
            }
        }
        if self.type_name(n.type_id) == "list" {
            Check::List(tracked)
        } else {
            Check::Parse(tracked)
        }
    }

    /// 1 for int, 2 for float (when the int layout is known), else None.
    fn leaf_kind(&self, s: u32) -> Option<u8> {
        match self.type_name(self.nodes[s as usize].type_id) {
            "int" if self.long_offsets.is_some() => Some(1),
            "float" => Some(2),
            _ => None,
        }
    }

    /// Size of the int or float at `addr` as the walker computes it.
    fn leaf_size(&self, src: &Tracer, addr: u64, kind: u8) -> Option<u64> {
        match kind {
            1 => {
                let (tag, digits) = self.long_offsets?;
                let t = src.read_u64(addr + tag).ok()?;
                Some(digits + 4 * (t >> 3).clamp(1, 1 << 28))
            }
            _ => None,
        }
    }

    /// Re-read a big list slot by slot: the item array's changed pages and
    /// its new tail only. `None` when the list does not qualify or looks
    /// torn; the walker parses it then.
    fn list_delta(&mut self, src: &Tracer, s: u32) -> Option<ListDelta> {
        let (oi, oa) = self.list_offsets?;
        let n = &self.nodes[s as usize];
        if !self.lists.contains_key(&s) && n.edges.len() < BIG_LIST {
            return None;
        }
        let addr = n.addr;
        let len = src.read_u64(addr + 16).ok()?;
        let items = src.read_u64(addr + oi).ok()?;
        let alloc = src.read_u64(addr + oa).ok()?;
        if len > alloc || alloc > 1 << 28 || (len > 0 && items == 0) {
            return None;
        }
        // A length far beyond what the list had is a torn read, not
        // growth: diffing it would build vectors of garbage (one run grew
        // the watcher to 13 GB). The walker path, with its own guards,
        // looks at it instead, and the next round reads it again.
        let known = self
            .lists
            .get(&s)
            .map(|l| l.addrs.len())
            .unwrap_or(n.edges.len()) as u64;
        if len > known * 2 + (1 << 16) {
            return None;
        }
        let len = len as usize;
        let st = self.lists.entry(s).or_default();
        let mut changes = Vec::new();
        let read = |from: usize, to: usize, changes: &mut Vec<(usize, u64)>| -> Option<u64> {
            if from >= to {
                return Some(0);
            }
            let mut b = vec![0u8; (to - from) * 8];
            src.read(items + from as u64 * 8, &mut b).ok()?;
            for (k, c) in b.chunks_exact(8).enumerate() {
                let v = u64::from_le_bytes(c.try_into().unwrap());
                if st.addrs.get(from + k) != Some(&v) {
                    changes.push((from + k, v));
                }
            }
            Some((to - from) as u64)
        };
        // The whole item array, in one read, compared slot by slot with the
        // last one. Reading only the pages believed changed missed items
        // written between the page scan and this read; a full read of a
        // 50k-item list is 0.4 MB and a compare, still far cheaper than the
        // walker parsing every item.
        read(0, len, &mut changes)?;
        for &i in &st.unresolved {
            if i < len && !changes.iter().any(|c| c.0 == i) {
                let v = src.read_u64(items + i as u64 * 8).ok()?;
                changes.push((i, v));
            }
        }
        // As the walker sizes an exact list: basicsize, GC header, item array.
        let size = 40 + 16 + alloc * 8;
        Some(ListDelta {
            slot: s,
            len,
            changes,
            items,
            alloc,
            size,
        })
    }

    /// Apply a [`ListDelta`] once new objects have slots.
    fn apply_list(&mut self, d: ListDelta, st: &mut PatchStats) -> bool {
        let mut ls = self.lists.remove(&d.slot).unwrap_or_default();
        let mut changed = false;
        let mut seeding: Option<Box<[u32]>> = None;
        if !ls.seeded {
            // First time this list is followed slot by slot: every item
            // is about to be counted as a new edge, so take back the
            // counts of the edges the walker's parse gave it.
            ls.seeded = true;
            let old = std::mem::take(&mut self.nodes[d.slot as usize].edges);
            for &o in old.iter() {
                self.dec(o);
            }
            seeding = Some(old);
        }
        // Items past the new end are gone.
        while ls.slots.len() > d.len {
            let old = ls.slots.pop().unwrap();
            ls.addrs.pop();
            if old != NONE {
                self.dec(old);
                st.edges_removed += 1;
            }
            changed = true;
        }
        ls.slots.resize(d.len.max(ls.slots.len()), NONE);
        ls.addrs.resize(d.len.max(ls.addrs.len()), 0);
        for (i, a) in d.changes {
            let new = self.map.get(&a).copied().unwrap_or(NONE);
            let old = ls.slots[i];
            ls.addrs[i] = a;
            if old != new {
                if old != NONE {
                    self.dec(old);
                    st.edges_removed += 1;
                }
                if new != NONE {
                    self.inc(new);
                    st.edges_added += 1;
                }
                ls.slots[i] = new;
                changed = true;
            }
        }
        ls.unresolved = ls
            .slots
            .iter()
            .zip(&ls.addrs)
            .enumerate()
            .filter(|(_, (&s, &a))| s == NONE && a != 0)
            .map(|(i, _)| i)
            .collect();
        // Unresolved items (targets half-built when read) are read again
        // next round, whether or not the list's pages change again.
        if !ls.unresolved.is_empty() {
            self.retry.push(d.slot);
        }
        ls.items = d.items;
        ls.alloc = d.alloc;
        let n = &mut self.nodes[d.slot as usize];
        n.size = d.size;
        if changed || seeding.is_some() {
            self.touch(d.slot);
            let n = &mut self.nodes[d.slot as usize];
            n.edges = ls.slots.iter().copied().filter(|&x| x != NONE).collect();
            if let Some(old) = seeding {
                // Seeding re-counts every item: only a real difference
                // from the walker's edges is a change.
                changed = n.edges != old;
            }
            // Edges changed outside set_edges: its signature is stale.
            n.edge_sig = 0;
            n.ewords = None;
        }
        // The array may have grown into new pages.
        let addr = self.nodes[d.slot as usize].addr;
        let mut log = vec![(addr, 40u32)];
        if d.len > 0 {
            log.push((d.items, (d.len as u64 * 8).min(u32::MAX as u64) as u32));
        }
        let mut ranges = Vec::new();
        self.record_footprint(d.slot, &log, &[], &mut ranges);
        self.lists.insert(d.slot, ls);
        changed
    }

    fn dec(&mut self, s: u32) {
        let n = &mut self.nodes[s as usize];
        n.indeg = n.indeg.saturating_sub(1);
        if n.indeg == 0 {
            self.pending.push(s);
        }
        self.touch(s);
    }

    fn inc(&mut self, s: u32) {
        self.nodes[s as usize].indeg += 1;
        self.touch(s);
    }

    /// Note that the dominator tree may have changed at `s`.
    fn touch(&mut self, s: u32) {
        if let Some(t) = self.dom_touched.as_mut() {
            t.push(s);
            // Past a quarter of the graph a full solve is no slower.
            if t.len() as u64 > self.live / 4 + 4096 {
                self.dom_touched = None;
            }
        }
    }

    /// Start collecting touched slots afresh (a dominator tree of the
    /// graph as it is now is being computed).
    pub fn dom_reset(&mut self) {
        self.dom_touched = Some(Vec::new());
    }

    /// The slots touched since [`Graph::dom_reset`], or `None` if there
    /// were too many (or collection never started).
    pub fn dom_touched(&self) -> Option<&[u32]> {
        self.dom_touched.as_deref()
    }

    /// One incremental round. `dirty_pages` are page numbers whose content
    /// may have changed; `given` holds some of them already read and masked
    /// (and known changed); `forced` are slots to re-read regardless.
    #[allow(clippy::too_many_arguments)]
    pub fn patch(
        &mut self,
        sess: &mut Session<'_, '_>,
        src: &Tracer,
        dirty_pages: &[u64],
        given: &FastMap<u64, Vec<u64>>,
        forced: &[u32],
        act: &mut Activity,
        pool: Option<&Pool>,
    ) -> PatchStats {
        self.round += 1;
        let round = self.round;
        let threads = pool.map_or(1, |p| p.workers);
        let mut st = PatchStats::default();
        let mut changed_pages: FastSet<u64> = FastSet::default();
        self.verified.clear();
        // Baselines of never-written pages (while any are left to take).
        let seeding = !off("SEED")
            && self.mask
            && (!self.provisional.is_empty()
                || self.unseeded.as_ref().is_none_or(|v| !v.is_empty()));
        let dirty_set: FastSet<u64> = if seeding {
            dirty_pages.iter().copied().collect()
        } else {
            FastSet::default()
        };
        if seeding {
            self.unseed(&dirty_set);
        }
        // 1. Candidates: the objects whose part of a changed page changed
        // (or, unmasked, every object whose footprint has a dirty page).
        let mut cands: Vec<u32> = Vec::new();
        let push = |g: &mut Graph, s: u32, c: &mut Vec<u32>| {
            let n = &mut g.nodes[s as usize];
            if n.live && n.stamp != round {
                n.stamp = round;
                c.push(s);
            }
        };
        let mut tm = PhaseMs::default();
        let t = std::time::Instant::now();
        // Candidates that need the walker; the others only had edge words
        // change (see `Node::ewords`).
        let mut slow: FastSet<u32> = FastSet::default();
        if self.mask {
            let c = self.filter_dirty(
                src,
                dirty_pages,
                given,
                &mut st,
                &mut changed_pages,
                threads,
            );
            for (s, sl) in c {
                if sl {
                    slow.insert(s);
                }
                push(self, s, &mut cands);
            }
        } else {
            changed_pages.extend(dirty_pages.iter().copied());
            for p in dirty_pages {
                if let Some(v) = self.footprint.get(p) {
                    let v: Vec<u32> = v.iter().map(|e| e.slot).collect();
                    for s in v {
                        slow.insert(s);
                        push(self, s, &mut cands);
                    }
                }
            }
        }
        for &s in forced {
            slow.insert(s);
            push(self, s, &mut cands);
        }
        let retry = std::mem::take(&mut self.retry);
        for s in retry {
            slow.insert(s);
            push(self, s, &mut cands);
        }
        st.candidates = cands.len() as u64;
        self.written = changed_pages;
        if seeding {
            let t = std::time::Instant::now();
            self.seed(src, &dirty_set, threads);
            tm.seed += ms(t);
        }

        // 2. Re-read them. Freed ones go; the rest are parsed again: header
        // checks and the list path here, walker parses below (on the
        // workers when there are enough), then the graph is patched here.
        let mut reparsed: Vec<(u32, Vec<u64>)> = Vec::new();
        // Fast re-reads: only the edges that moved, by position.
        let mut moved: Vec<(u32, MovedEdges)> = Vec::new();
        let mut list_deltas: Vec<ListDelta> = Vec::new();
        let mut queue: Vec<(u64, u32)> = Vec::new();
        let mut seen: FastSet<u64> = FastSet::default();
        tm.filter += ms(t);
        let t = std::time::Instant::now();
        let mut jobs: Vec<(u32, bool)> = Vec::new();
        // Header checks only read: done in parallel, applied here in order.
        let checks = {
            let g = &*self;
            let slow = &slow;
            crate::par::map_batches(threads, &cands, 64, |b| g.check_batch(src, b, slow))
        };
        for (s, c) in cands.into_iter().zip(checks) {
            let tracked = match c {
                Check::Freed => {
                    let size = self.nodes[s as usize].size;
                    st.freed += 1;
                    st.freed_bytes += size;
                    act.freed.push((s, size));
                    self.remove(s);
                    continue;
                }
                Check::Leaf(sz) => {
                    if let Some(sz) = sz {
                        self.nodes[s as usize].size = sz;
                    }
                    st.leaf_checks += 1;
                    continue;
                }
                Check::Parse(tracked) => tracked,
                Check::Pending(..) => unreachable!("resolved by check_batch"),
                Check::Fast(tracked, targets, probes) => {
                    st.fast += 1;
                    st.reparsed += 1;
                    act.reparsed.push(s);
                    let n = &mut self.nodes[s as usize];
                    if n.tracked != tracked {
                        n.tracked = tracked;
                        if !tracked && n.indeg == 0 {
                            self.pending.push(s);
                        }
                    }
                    for (t, p) in probes {
                        if self.settle(p) && seen.insert(t) {
                            queue.push((t, s));
                        }
                    }
                    match targets {
                        Moved::All(t) => reparsed.push((s, t)),
                        Moved::Some(m) if m.is_empty() => {}
                        Moved::Some(m) => moved.push((s, m)),
                    }
                    continue;
                }
                Check::List(tracked) => {
                    if let Some(d) = self.list_delta(src, s) {
                        st.lists_incremental += 1;
                        st.list_slots_read += d.changes.len() as u64;
                        st.reparsed += 1;
                        act.reparsed.push(s);
                        self.nodes[s as usize].tracked = tracked;
                        self.verified.clear();
                        for &(_, t) in &d.changes {
                            if t != 0 && self.unknown(src, t) && seen.insert(t) {
                                queue.push((t, s));
                            }
                        }
                        list_deltas.push(d);
                        continue;
                    }
                    self.lists.remove(&s);
                    tracked
                }
            };
            jobs.push((s, tracked));
        }
        tm.live += ms(t);
        for jobs in jobs.chunks(CHUNK) {
            let t = std::time::Instant::now();
            let results: Vec<(Option<ParsedObject>, Footprint)> = match pool {
                Some(pool) if jobs.len() >= PAR_MIN => {
                    let items: Vec<Item> = jobs
                        .iter()
                        .map(|&(s, tr)| Item {
                            addr: self.nodes[s as usize].addr,
                            tracked: Some(tr),
                            check: false,
                            leaf_ok: false,
                        })
                        .collect();
                    st.parallel_parses += items.len() as u64;
                    pool.run(&items)
                        .into_iter()
                        .zip(jobs)
                        .map(|(d, &(s, _))| {
                            let n = &self.nodes[s as usize];
                            // Same object only if the type is still the same
                            // (the block may have been reused since the check).
                            let p = d
                                .parsed
                                .filter(|_| d.type_addr == n.type_addr)
                                .map(|mut p| {
                                    p.type_id = n.type_id;
                                    p
                                });
                            (p, d.fp)
                        })
                        .collect()
                }
                _ => jobs
                    .iter()
                    .map(|&(s, tracked)| {
                        src.start_log();
                        let addr = self.nodes[s as usize].addr;
                        let r = sess.parse(addr, tracked);
                        let log = src.take_log();
                        let p = r.ok().flatten();
                        let fp = p
                            .as_ref()
                            .map(|p| footprint_of(src, addr, &log, &p.edges, p.exact, 0))
                            .unwrap_or_default();
                        (p, fp)
                    })
                    .collect(),
            };
            tm.parse += ms(t);
            let t = std::time::Instant::now();
            // What was checked against memory before these parses says
            // nothing about pointers they read.
            self.verified.clear();
            for (&(s, tracked), (r, mut fp)) in jobs.iter().zip(results) {
                let (addr, was_tracked, size) = {
                    let n = &self.nodes[s as usize];
                    (n.addr, n.tracked, n.size)
                };
                if self.debug && r.is_none() {
                    eprintln!(
                        "drop existing {addr:#x} {} tracked={tracked}: parse gave nothing",
                        self.type_name(self.nodes[s as usize].type_id)
                    );
                }
                let Some(p) = r else {
                    st.freed += 1;
                    st.freed_bytes += size;
                    act.freed.push((s, size));
                    self.remove(s);
                    continue;
                };
                // A partial parse is retried twice, then taken as a dump would
                // take it (with what could be read); a size no object can have
                // is never taken.
                let partial_only = p.shallow_size <= TORN_SIZE;
                let tries = self.torn_tries.entry(s).or_insert(0);
                *tries += 1;
                let accept = partial_only && *tries > 2;
                if !torn(&p) || accept {
                    self.torn_tries.remove(&s);
                }
                if torn(&p) && !accept {
                    // Keep what we had; look again next round.
                    st.torn += 1;
                    self.retry.push(s);
                    continue;
                }
                st.reparsed += 1;
                act.reparsed.push(s);
                {
                    let n = &mut self.nodes[s as usize];
                    n.size = p.shallow_size;
                    n.tracked = tracked;
                    n.type_id = p.type_id;
                }
                if was_tracked && !tracked && self.nodes[s as usize].indeg == 0 {
                    self.pending.push(s);
                }
                self.record_fp(s, &mut fp);
                for &t in &p.edges {
                    if self.unknown(src, t) && seen.insert(t) {
                        queue.push((t, s));
                    }
                }
                reparsed.push((s, p.edges));
            }
            tm.footprint += ms(t);
        }

        // 3. Roots: frames and thread state change all the time.
        let t = std::time::Instant::now();
        let roots = sess.roots().unwrap_or_default();
        self.verified.clear();
        for r in &roots {
            if self.unknown(src, r.0) && seen.insert(r.0) {
                queue.push((r.0, NONE));
            }
        }

        tm.roots += ms(t);
        let t = std::time::Instant::now();
        // 4. New objects: anything a re-read object or a root points at that
        // the graph does not have, and what those point at in turn, in
        // waves (parsed on the workers when a wave is big enough).
        let mut added: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            let wave: Vec<(u64, u32)> = queue[i..].to_vec();
            i = queue.len();
            let mut todo: Vec<(u64, u32)> = Vec::new();
            for (a, from) in wave {
                if !self.leaf_new(src, a, from, round, &mut st, act, &mut added) {
                    todo.push((a, from));
                }
            }
            for todo in todo.chunks(CHUNK) {
                let parsed: Vec<Done> = match pool {
                    Some(pool) if todo.len() >= PAR_MIN => {
                        let items: Vec<Item> = todo
                            .iter()
                            .map(|&(a, _)| Item {
                                addr: a,
                                tracked: None,
                                check: true,
                                leaf_ok: true,
                            })
                            .collect();
                        st.parallel_parses += items.len() as u64;
                        let mut out = pool.run(&items);
                        for d in out.iter_mut() {
                            if let Some(p) = d.parsed.as_mut() {
                                p.type_id = self.main_type(sess, d.type_addr, p.type_id);
                            }
                            if !sane_type_name(&d.type_name) {
                                d.parsed = None;
                            }
                        }
                        out
                    }
                    _ => todo
                        .iter()
                        .map(|&(a, _)| self.parse_new(sess, src, a))
                        .collect(),
                };
                self.verified.clear();
                for (&(a, from), d) in todo.iter().zip(parsed) {
                    self.apply_new(
                        src, a, from, d, round, &mut st, act, &mut queue, &mut seen, &mut added,
                    );
                }
            }
        }

        tm.new_objects += ms(t);
        let t = std::time::Instant::now();
        // 5. Patch edges, then roots, then drop what nothing reaches.
        self.set_edges_many(&added, threads, &mut st);
        drop(added);
        for d in list_deltas {
            let s = d.slot;
            if self.nodes[s as usize].live && self.apply_list(d, &mut st) {
                st.changed += 1;
                act.changed.push(s);
                let h = self.history.entry(s).or_default();
                h.last_changed = round;
                h.changes += 1;
            }
        }
        // Moved edges: patch in place when every new target is in the
        // graph, else rebuild the whole list below. The slot found by the
        // check is used when it still is that object; nodes this loop is
        // about to write are requested a few objects ahead.
        const AHEAD: usize = 8;
        for (k, (s, m)) in moved.iter().enumerate() {
            if let Some((s2, m2)) = moved.get(k + AHEAD) {
                prefetch(&self.nodes[*s2 as usize]);
                for &(_, _, x) in m2 {
                    if x != NONE {
                        prefetch(&self.nodes[x as usize]);
                    }
                }
            }
            if let Some((s2, _)) = moved.get(k + AHEAD / 2) {
                prefetch(self.nodes[*s2 as usize].edges.as_ptr());
            }
            let s = *s;
            if !self.nodes[s as usize].live {
                continue;
            }
            let new: Vec<u32> = m
                .iter()
                .map(|&(_, a, x)| {
                    if x != NONE && {
                        let n = &self.nodes[x as usize];
                        n.live && n.addr == a
                    } {
                        x
                    } else {
                        self.map.get(&a).copied().unwrap_or(NONE)
                    }
                })
                .collect();
            if new.contains(&NONE) {
                // Some target is not in the graph: the edge list loses it,
                // through the general path.
                let n = &self.nodes[s as usize];
                let mut t: Vec<u64> = n
                    .edges
                    .iter()
                    .map(|&o| self.nodes[o as usize].addr)
                    .collect();
                for &(i, a, _) in m {
                    t[i as usize] = a;
                }
                reparsed.push((s, t));
                continue;
            }
            let mut edges = std::mem::take(&mut self.nodes[s as usize].edges);
            let mut any = false;
            for (&(i, _, _), &x) in m.iter().zip(&new) {
                let old = std::mem::replace(&mut edges[i as usize], x);
                if old != x {
                    any = true;
                    self.dec(old);
                    self.inc(x);
                    st.edges_removed += 1;
                    st.edges_added += 1;
                }
            }
            let n = &mut self.nodes[s as usize];
            n.edges = edges;
            // Patched outside the plan: its signature is stale.
            n.edge_sig = 0;
            if any {
                self.touch(s);
                st.changed += 1;
                act.changed.push(s);
                let h = self.history.entry(s).or_default();
                h.last_changed = round;
                h.changes += 1;
            }
        }
        drop(moved);
        let changed = self.set_edges_many(&reparsed, threads, &mut st);
        for (&(s, _), c) in reparsed.iter().zip(changed) {
            if c {
                st.changed += 1;
                act.changed.push(s);
                let h = self.history.entry(s).or_default();
                h.last_changed = round;
                h.changes += 1;
            }
        }
        for &(s, _) in &act.added {
            self.history.entry(s).or_default().born = round;
        }
        self.set_roots(roots);
        tm.edges += ms(t);
        let t = std::time::Instant::now();
        st.dropped_unreachable = self.sweep();
        self.refresh_type_names(sess);
        sess.end_round();
        tm.sweep += ms(t);
        st.phase_ms = tm;
        st
    }

    /// A new int or float (a counter bumped, a score replaced) needs no
    /// walker: a live header of a known leaf type is enough. True if `a`
    /// was handled here.
    #[allow(clippy::too_many_arguments)]
    fn leaf_new(
        &mut self,
        src: &Tracer,
        a: u64,
        from: u32,
        round: u32,
        st: &mut PatchStats,
        act: &mut Activity,
        added: &mut Vec<(u32, Vec<u64>)>,
    ) -> bool {
        if off("LEAF") {
            return false;
        }
        let Ok(t) = src.read_ptr(a + 8) else {
            return false;
        };
        let Some(&(tid, kind)) = self.leaf_types.get(&t) else {
            return false;
        };
        if !still_live(src, a, t) {
            return false;
        }
        let size = self.leaf_size(src, a, kind).unwrap_or(24);
        let p = ParsedObject {
            addr: a,
            type_id: tid,
            shallow_size: size,
            flags: ObjectFlags::NONE,
            refcount: None,
            edges: Vec::new(),
            exact: true,
        };
        let slot = self.alloc(&p, t, false, false);
        self.nodes[slot as usize].stamp = round;
        st.added += 1;
        st.added_bytes += size;
        act.added.push((slot, from));
        added.push((slot, Vec::new()));
        true
    }

    /// Parse a new object on this thread: what a worker does, with this
    /// session (its type ids are this graph's).
    fn parse_new(&mut self, sess: &mut Session<'_, '_>, src: &Tracer, a: u64) -> Done {
        let _ = sess.note_namespace(a);
        let (gc, tracked) = gc_state(sess, src, a);
        src.start_log();
        let r = sess.parse_checked(a, tracked, true);
        let log = src.take_log();
        let type_addr = src.read_ptr(a + 8).unwrap_or(0);
        // An edge read while its container changed can point anywhere: the
        // object must look live, with a type that looks like one.
        let parsed = r.ok().flatten().filter(|p| {
            still_live(src, a, type_addr) && {
                if !self.type_names.contains_key(&p.type_id.0) {
                    self.refresh_type_names(sess);
                }
                sane_type_name(self.type_name(p.type_id))
            }
        });
        let fp = parsed
            .as_ref()
            .map(|p| {
                let leaf = leaf_token(sess, a, type_addr, p);
                footprint_of(src, a, &log, &p.edges, p.exact, leaf)
            })
            .unwrap_or_default();
        Done {
            addr: a,
            gc,
            tracked,
            type_addr,
            parsed,
            type_name: String::new(),
            fp,
        }
    }

    /// Add a parsed new object to the graph (or note why not).
    #[allow(clippy::too_many_arguments)]
    fn apply_new(
        &mut self,
        src: &Tracer,
        a: u64,
        from: u32,
        mut d: Done,
        round: u32,
        st: &mut PatchStats,
        act: &mut Activity,
        queue: &mut Vec<(u64, u32)>,
        seen: &mut FastSet<u64>,
        added: &mut Vec<(u32, Vec<u64>)>,
    ) {
        debug_assert_eq!(d.addr, a, "results out of order");
        let Some(p) = d.parsed else {
            st.not_objects += 1;
            if self.debug && from != NONE {
                let ft = self
                    .type_name(self.nodes[from as usize].type_id)
                    .to_string();
                eprintln!("reject new {a:#x} tracked={} from {ft}", d.tracked);
            }
            if self.failed.len() > 1 << 20 {
                self.failed.clear();
            }
            let n = self.failed.entry(a).or_insert(0);
            *n += 1;
            if *n <= 2 && from != NONE {
                self.retry.push(from);
            }
            return;
        };
        if torn(&p) {
            // Not added; the referrer is read again next round and finds it
            // then.
            st.torn += 1;
            if from != NONE {
                self.retry.push(from);
            }
            return;
        }
        let slot = self.alloc(&p, d.type_addr, d.tracked, d.gc);
        self.nodes[slot as usize].stamp = round;
        st.added += 1;
        st.added_bytes += p.shallow_size;
        act.added.push((slot, from));
        self.record_fp(slot, &mut d.fp);
        for &t in &p.edges {
            if self.unknown(src, t) && seen.insert(t) {
                queue.push((t, slot));
            }
        }
        added.push((slot, p.edges));
    }

    /// Drop untracked, unrooted objects nothing points at any more, and
    /// what only they held.
    fn sweep(&mut self) -> u64 {
        let mut dropped = 0;
        while let Some(s) = self.pending.pop() {
            let n = &self.nodes[s as usize];
            if n.live && n.indeg == 0 && !n.tracked && !self.root_set.contains(&s) {
                dropped += 1;
                self.remove(s);
            }
        }
        dropped
    }

    /// The same over every node, not only those whose in-degree just
    /// dropped (an object can enter the graph unreferenced).
    pub fn sweep_all(&mut self) -> u64 {
        for i in 0..self.nodes.len() {
            if self.nodes[i].live && self.nodes[i].indeg == 0 {
                self.pending.push(i as u32);
            }
        }
        self.sweep()
    }

    /// Slots of every live container (for the pool-diff detector).
    pub fn containers(&self) -> Vec<u32> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.live && n.gc)
            .map(|(i, _)| i as u32)
            .collect()
    }

    /// Slots of live objects whose memory starts in one of `pools`
    /// (16 KiB-aligned addresses).
    pub fn in_pools(&self, pools: &FastSet<u64>) -> Vec<u32> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.live && pools.contains(&(n.addr.saturating_sub(16) & !0x3fff)))
            .map(|(i, _)| i as u32)
            .collect()
    }

    pub fn edge_count(&self) -> u64 {
        self.nodes
            .iter()
            .filter(|n| n.live)
            .map(|n| n.edges.len() as u64)
            .sum()
    }

    /// Approximate memory the graph itself holds, in bytes.
    /// Where the graph's memory is, in MiB (heap blocks are counted with
    /// 16 bytes of allocator overhead each).
    pub fn memory(&self) -> serde_json::Value {
        let mb = |b: usize| (b as f64 / 1048576.0 * 10.0).round() / 10.0;
        let blk = |n: usize| if n == 0 { 0 } else { n + 16 };
        let nodes = self.nodes.capacity() * std::mem::size_of::<Node>();
        let edges: usize = self.nodes.iter().map(|n| blk(n.edges.len() * 4)).sum();
        let ewords: usize = self
            .nodes
            .iter()
            .map(|n| n.ewords.as_ref().map_or(0, |e| blk(e.len() * 8).max(16)))
            .sum();
        let map = self.map.capacity() * 13;
        let fp_entries: usize = self
            .footprint
            .values()
            .map(|v| blk(v.capacity() * std::mem::size_of::<Fp>()))
            .sum();
        let fp_table = self.footprint.capacity() * 33;
        let page_hash = self.page_hash.capacity() * 17;
        let lists: usize = self
            .lists
            .values()
            .map(|l| l.addrs.capacity() * 8 + l.slots.capacity() * 4)
            .sum();
        let history = self.history.capacity() * 17;
        serde_json::json!({
            "node_bytes": std::mem::size_of::<Node>(), "fp_bytes": std::mem::size_of::<Fp>(),
            "nodes": self.nodes.len(), "live": self.live,
            "fp_entries": self.footprint.values().map(|v| v.len()).sum::<usize>(),
            "fp_pages": self.footprint.len(),
            "with_ewords": self.nodes.iter().filter(|n| n.ewords.is_some()).count(),
            "mib": {"nodes": mb(nodes), "edges": mb(edges), "ewords": mb(ewords), "addr_map": mb(map),
                    "fp_entries": mb(fp_entries), "fp_table": mb(fp_table), "page_hash": mb(page_hash),
                    "lists": mb(lists), "history": mb(history),
                    "total": mb(nodes + edges + ewords + map + fp_entries + fp_table + page_hash + lists + history)},
        })
    }

    pub fn heap_bytes(&self) -> u64 {
        let nodes = self.nodes.capacity() * std::mem::size_of::<Node>();
        let edges: usize = self.nodes.iter().map(|n| n.edges.len() * 4).sum();
        let map = self.map.capacity() * 16;
        let fp: usize = self
            .footprint
            .values()
            .map(|v| v.capacity() * std::mem::size_of::<Fp>() + 32)
            .sum();
        (nodes + edges + map + fp) as u64
    }
}

/// Mask, in a page's words, the reference count of every object located
/// in it and the GC links in front of every GC object (keeping only
/// "tracked or not"), from the page's footprint entries.
/// What [`Graph::plan_edges`] decided.
enum EdgePlan {
    /// Same targets as last time: nothing to do.
    Same,
    /// Same slots, maybe a new signature.
    Resign(u32),
    /// New signature and edge slots.
    New(u32, NewEdges),
}

/// New edge slots of an object, and how they differ from the old ones as
/// multisets (whose in-degrees to lower and raise).
struct NewEdges {
    edges: Vec<u32>,
    removed: Vec<u32>,
    added: Vec<u32>,
}

/// What a candidate's header check found (see [`Graph::check`]).
enum Check {
    Freed,
    /// An int or float; its size when it can be computed.
    Leaf(Option<u64>),
    List(bool),
    Parse(bool),
    /// Only edge words changed: (tracked, the edge targets read again,
    /// what is not simply known among those that moved).
    Fast(bool, Moved, Vec<(u64, Probe)>),
    /// [`Check::Fast`] before its lookups: (tracked, every target when
    /// positions cannot be trusted, (position, value, did not move)).
    Pending(bool, Option<Vec<u64>>, Vec<(u16, u64, bool)>),
}

/// Ask for the cache line at `p` ahead of use (no effect on the result).
#[inline(always)]
fn prefetch<T>(p: *const T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a prefetch is a hint; it does not access memory and cannot
    // fault, whatever the address.
    unsafe {
        core::arch::x86_64::_mm_prefetch(p as *const i8, core::arch::x86_64::_MM_HINT_T0);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = p;
}

/// (position in edge order, new value, slot found for it or NONE).
type MovedEdges = Vec<(u16, u64, u32)>;

/// What a fast re-read found of an object's edge words.
enum Moved {
    /// Positions (in edge order) whose pointer changed, the new value,
    /// and the slot it was found at (NONE: not in the graph then).
    Some(MovedEdges),
    /// Every target, when positions cannot be trusted.
    All(Vec<u64>),
}

/// See [`Graph::probe`].
enum Probe {
    /// In the graph (its slot).
    Known(u32),
    New,
    /// A known leaf whose block now holds something else (its slot).
    Stale(u32),
    /// A known leaf with another size now.
    Size(u32, u64),
}

/// What [`Graph::filter_dirty`] reads while pages are examined in
/// parallel.
struct PageCtx<'a> {
    src: &'a Tracer,
    given: &'a FastMap<u64, Vec<u64>>,
    page_hash: &'a FastMap<u64, u64>,
    nodes: &'a [Node],
    slice_filter: bool,
    types: bool,
}

/// One page's verdict.
#[derive(Default)]
struct PageOut {
    /// The masked content changed (or could not be read).
    changed: bool,
    read_failed: bool,
    /// New masked hash to store.
    hash: Option<u64>,
    /// Slot, and whether it needs the walker (false: only its edge words
    /// changed on this page).
    cands: Vec<(u32, bool)>,
    unchanged: u64,
    first: u64,
    slice: u64,
    readers: u64,
    located: u64,
    slice_types: Vec<u32>,
}

impl PageCtx<'_> {
    /// Did page `p` change, and which of its `entries` must be re-read?
    /// Updates each entry's slice hash; drops entries of dead objects.
    fn page(&self, p: u64, entries: &mut Vec<Fp>) -> PageOut {
        let mut o = PageOut::default();
        let mut words = [0u64; (PAGE / 8) as usize];
        if let Some(w) = self.given.get(&p) {
            words.copy_from_slice(w);
        } else {
            let mut buf = [0u8; PAGE as usize];
            if MemorySource::read(self.src, p * PAGE, &mut buf).is_err() {
                o.changed = true;
                o.read_failed = true;
                o.cands = entries.iter().map(|e| (e.slot, true)).collect();
                return o;
            }
            for (w, c) in words.iter_mut().zip(buf.chunks_exact(8)) {
                *w = u64::from_le_bytes(c.try_into().unwrap());
            }
            mask_with(entries, &mut words);
            let h = hash_words(&words);
            o.hash = Some(h);
            if self.page_hash.get(&p) == Some(&h) {
                return o;
            }
        }
        o.changed = true;
        // Each entry: did the bytes its object read in this page change?
        // No node is touched unless they did.
        let mut dead = false;
        let mut ew_idx: Vec<usize> = Vec::new();
        let mut tmp = [0u64; (PAGE / 8) as usize];
        for e in entries.iter_mut() {
            let part = |lo: u16, hi: u16| {
                let (lo, hi) = word_span(lo, hi);
                hash_words(&words[lo..hi])
            };
            let mut h = part(e.lo, e.hi);
            if e.hi2 > e.lo2 {
                h = h.rotate_left(13) ^ part(e.lo2, e.hi2);
            }
            let h = (h as u32).max(1);
            let old = std::mem::replace(&mut e.slice, h);
            if old == h && self.slice_filter {
                o.unchanged += 1;
                continue;
            }
            // The same bytes with the object's edge words zeroed: if that
            // did not change, only edge words did. An object located here
            // carries its edge-word mask in the entry (and is dropped from
            // the page when it dies), so its node is not fetched: that
            // was two cache misses per changed object.
            let slow = if e.off != NOT_HERE && e.ev != 0 {
                if e.ev == 2 {
                    true
                } else {
                    let (lo, hi) = word_span(e.lo, e.hi);
                    tmp[lo..hi].copy_from_slice(&words[lo..hi]);
                    let mut m = e.emask;
                    while m != 0 {
                        tmp[lo + m.trailing_zeros() as usize] = 0;
                        m &= m - 1;
                    }
                    let mut sh = hash_words(&tmp[lo..hi]);
                    if e.hi2 > e.lo2 {
                        let (lo, hi) = word_span(e.lo2, e.hi2);
                        sh = sh.rotate_left(13) ^ hash_words(&words[lo..hi]);
                    }
                    let sh = (sh as u32).max(1);
                    let old_sh = std::mem::replace(&mut e.shape, sh);
                    old == 0 || old_sh != sh
                }
            } else {
                let n = &self.nodes[e.slot as usize];
                if !n.live {
                    dead = true;
                    e.slot = NONE;
                    continue;
                }
                match &n.ewords {
                    None => true,
                    Some(ew) => {
                        let base = p * PAGE;
                        ew_idx.clear();
                        ew_idx.extend(
                            ew.iter()
                                .filter(|&&a| a / PAGE == p)
                                .map(|&a| ((a - base) / 8) as usize),
                        );
                        let mut shape = |lo: u16, hi: u16| {
                            let (lo, hi) = word_span(lo, hi);
                            tmp[lo..hi].copy_from_slice(&words[lo..hi]);
                            for &i in &ew_idx {
                                if (lo..hi).contains(&i) {
                                    tmp[i] = 0;
                                }
                            }
                            hash_words(&tmp[lo..hi])
                        };
                        let mut sh = shape(e.lo, e.hi);
                        if e.hi2 > e.lo2 {
                            sh = sh.rotate_left(13) ^ shape(e.lo2, e.hi2);
                        }
                        let sh = (sh as u32).max(1);
                        let old_sh = std::mem::replace(&mut e.shape, sh);
                        old == 0 || old_sh != sh
                    }
                }
            };
            if e.off == NOT_HERE {
                o.readers += 1;
            } else if old == 0 {
                o.first += 1;
            } else {
                o.slice += 1;
                if self.types {
                    o.slice_types.push(self.nodes[e.slot as usize].type_id.0);
                }
            }
            o.located += (e.off != NOT_HERE) as u64;
            o.cands.push((e.slot, slow));
        }
        if dead {
            entries.retain(|e| e.slot != NONE);
        }
        o
    }
}

fn mask_with(entries: &[Fp], words: &mut [u64]) {
    for e in entries {
        if e.off == NOT_HERE {
            continue;
        }
        let i = (e.off / 8) as usize;
        if let Some(w) = words.get_mut(i) {
            *w = 0;
        }
        if e.gc && i >= 2 {
            words[i - 2] = (words[i - 2] != 0) as u64;
            words[i - 1] = 0;
        }
    }
}

/// Debug switch: HEAPSPY_WATCH_OFF contains `name` (comma-separated).
fn off(name: &str) -> bool {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| std::env::var("HEAPSPY_WATCH_OFF").unwrap_or_default())
        .split(',')
        .any(|x| x == name)
}

/// Below this many objects a batch is parsed on the graph's own thread:
/// handing it to workers costs more than it saves.
const PAR_MIN: usize = 512;

/// Objects parsed per batch before the results are applied.
const CHUNK: usize = 1 << 16;

/// Hash of a run of words: four independent lanes, so the multiplies do
/// not wait on each other (one serial chain was most of a page scan).
pub fn hash_words(w: &[u64]) -> u64 {
    let mut h = [
        0x9e37_79b9_7f4a_7c15u64,
        0xc2b2_ae3d_27d4_eb4f,
        0x1656_67b1_9e37_79f9,
        0x27d4_eb2f_1656_67c5,
    ];
    let mut c = w.chunks_exact(4);
    for q in &mut c {
        for (l, &x) in h.iter_mut().zip(q) {
            *l = (*l ^ x).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
        }
    }
    for (l, &x) in h.iter_mut().zip(c.remainder()) {
        *l = (*l ^ x).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
    }
    (h[0] ^ h[1].rotate_left(17) ^ h[2].rotate_left(31) ^ h[3].rotate_left(47))
        .wrapping_add(w.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heapspy_reader::source::mem::MemImage;
    use heapspy_reader::TargetInfo;

    #[test]
    fn edge_words_match_fields_in_order() {
        let (a, b) = (0x7000_0010u64, 0x7000_0020u64);
        let mut page = vec![0u8; PAGE as usize];
        // An object at +0x40: refcount, type, then fields a, b, a, 7.
        for (i, w) in [1u64, 0x5000, a, b, a, 7].iter().enumerate() {
            page[0x40 + i * 8..0x48 + i * 8].copy_from_slice(&w.to_le_bytes());
        }
        let mut m = MemImage::new(TargetInfo::LINUX_X86_64);
        m.map(0x10000, page);
        let r = [Range {
            page: 0x10,
            lo: 0x40,
            hi: 0x70,
            lo2: 0,
            hi2: 0,
        }];
        let w = edge_words(&m, &r, &[a, b, a]).unwrap();
        assert_eq!(&*w, &[0x10050, 0x10058, 0x10060]);
        // A target that is no word there (derived by the walker): none.
        assert!(edge_words(&m, &r, &[a, 0x9999_0000]).is_none());
        // A third `a` has no word left.
        assert!(edge_words(&m, &r, &[a, a, a]).is_none());
        assert_eq!(edge_words(&m, &r, &[]).unwrap().len(), 0);
    }
}
