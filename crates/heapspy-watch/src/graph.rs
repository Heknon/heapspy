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
    /// Last round this node was queued for a re-read.
    pub stamp: u32,
    /// Hash of the reads its last parse made: the page index is only
    /// rebuilt when they change.
    pub fp_sig: u32,
    /// Hash of its edge targets at the last parse when all were resolved
    /// (0 otherwise): an unchanged object skips edge patching untouched.
    pub edge_sig: u32,
}

/// One object's entry in a page's footprint: which bytes of the page its
/// last parse read, and what they hashed to (masked) when last examined.
#[derive(Clone, Copy, Debug)]
pub struct Fp {
    pub slot: u32,
    /// 0: not examined yet.
    slice: u32,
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
}

fn ms(t: std::time::Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// What one patch changed.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct PatchStats {
    pub candidates: u64,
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
    /// Type objects of int and float seen so far: (type id, leaf kind).
    leaf_types: FastMap<u64, (TypeId, u8)>,
    /// `(long_tag, long_digits)` offsets of `PyLongObject`, when known.
    pub long_offsets: Option<(u64, u64)>,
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
            stamp: 0,
            fp_sig: 0,
            edge_sig: 0,
        };
        // Slots are never reused: a referrer not re-read yet may still hold
        // an edge to a freed slot, and reuse would point it at a stranger
        // and corrupt that one's in-degree. Churn is small next to the heap.
        self.nodes.push(n);
        let slot = (self.nodes.len() - 1) as u32;
        self.map.insert(p.addr, slot);
        self.live += 1;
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
            let v = self.footprint.entry(p).or_default();
            let new = Fp {
                slot,
                slice: 0,
                lo: r.lo,
                hi: r.hi,
                lo2: r.lo2,
                hi2: r.hi2,
                off,
                gc,
            };
            match v.iter_mut().find(|e| e.slot == slot) {
                Some(e) => {
                    if (e.lo, e.hi, e.lo2, e.hi2, e.off, e.gc)
                        != (new.lo, new.hi, new.lo2, new.hi2, off, gc)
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
    pub fn full_walk(sess: &mut Session<'_, '_>, src: &Tracer) -> Graph {
        let mut g = Graph::default();
        let (tracked, _complete) = sess.gc_tracked();
        for &a in &tracked {
            let _ = sess.note_namespace(a);
        }
        let roots = sess.roots().unwrap_or_default();
        let mut queue: Vec<(u64, bool)> = tracked.iter().map(|&a| (a, true)).collect();
        queue.extend(roots.iter().map(|r| (r.0, false)));
        let mut parsed: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut seen: FastSet<u64> = tracked.iter().copied().collect();
        let mut pages: Vec<Range> = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            let (a, is_tracked) = queue[i];
            i += 1;
            if !is_tracked && !seen.insert(a) {
                continue;
            }
            src.start_log();
            let r = sess.parse(a, is_tracked);
            let log = src.take_log();
            let Ok(Some(p)) = r else { continue };
            let type_addr = src.read_ptr(a + 8).unwrap_or(0);
            let gc = sess.is_gc_type(type_addr).unwrap_or(false);
            let slot = g.alloc(&p, type_addr, is_tracked, gc);
            if torn(&p) {
                g.nodes[slot as usize].size = 0;
                g.retry.push(slot);
            } else {
                g.record_footprint(slot, &log, &p.edges, &mut pages);
            }
            for &t in &p.edges {
                if !seen.contains(&t) {
                    queue.push((t, false));
                }
            }
            parsed.push((slot, p.edges));
        }
        for (slot, edges) in parsed {
            g.set_edges(slot, &edges, &mut PatchStats::default());
        }
        g.set_roots(roots);
        g.refresh_type_names(sess);
        sess.end_round();
        g
    }

    /// Point `slot` at `targets` (addresses; unknown ones are dropped),
    /// keeping in-degrees right. Returns whether the edge list changed.
    fn set_edges(&mut self, slot: u32, targets: &[u64], st: &mut PatchStats) -> bool {
        // Same targets as last time (by hash): nothing to touch.
        let w: Vec<u64> = targets.to_vec();
        let sig = (hash_words(&w) as u32).max(1);
        // Same addresses are not always the same objects: one may have died
        // and a new one taken its block. Only skip if the old targets are
        // all still alive (a liveness read each, no hash lookups).
        if !off("EDGESIG")
            && self.nodes[slot as usize].edge_sig == sig
            && self.nodes[slot as usize]
                .edges
                .iter()
                .all(|&o| self.nodes[o as usize].live)
        {
            return false;
        }
        // Target by target: keep the old slot when it is still the same
        // object (checked through the slab, no hash lookup); look up only
        // the targets that moved. Unknown targets are dropped.
        let old = std::mem::take(&mut self.nodes[slot as usize].edges);
        let mut new: Vec<u32> = Vec::with_capacity(targets.len());
        let mut same = old.len() == targets.len();
        for (i, &t) in targets.iter().enumerate() {
            let keep = old.get(i).copied().filter(|&o| {
                let n = &self.nodes[o as usize];
                n.live && n.addr == t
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
        self.nodes[slot as usize].edge_sig = if new.len() == targets.len() { sig } else { 0 };
        if same {
            self.nodes[slot as usize].edges = old;
            return false;
        }
        // In-degrees: a multiset difference of old and new.
        let mut a = old.to_vec();
        let mut b = new.clone();
        a.sort_unstable();
        b.sort_unstable();
        let changed = a != b;
        let (mut i, mut j) = (0, 0);
        while i < a.len() || j < b.len() {
            if j == b.len() || (i < a.len() && a[i] < b[j]) {
                let n = &mut self.nodes[a[i] as usize];
                n.indeg = n.indeg.saturating_sub(1);
                if n.indeg == 0 {
                    self.pending.push(a[i]);
                }
                st.edges_removed += 1;
                i += 1;
            } else if i == a.len() || b[j] < a[i] {
                self.nodes[b[j] as usize].indeg += 1;
                st.edges_added += 1;
                j += 1;
            } else {
                i += 1;
                j += 1;
            }
        }
        self.nodes[slot as usize].edges = new.into_boxed_slice();
        changed
    }

    fn set_roots(&mut self, roots: Vec<(u64, RootKind, String)>) {
        for &s in &self.root_set {
            if let Some(n) = self.nodes.get_mut(s as usize) {
                n.indeg = n.indeg.saturating_sub(1);
                if n.indeg == 0 {
                    self.pending.push(s);
                }
            }
        }
        self.root_set.clear();
        self.roots.clear();
        for (a, k, l) in roots {
            if let Some(&s) = self.map.get(&a) {
                if self.root_set.insert(s) {
                    self.nodes[s as usize].indeg += 1;
                }
                self.roots.push((s, k, l));
            }
        }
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
            let m = &mut self.nodes[t as usize];
            m.indeg = m.indeg.saturating_sub(1);
            if m.indeg == 0 {
                self.pending.push(t);
            }
        }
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
    ) -> Vec<u32> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; PAGE as usize];
        let mut words = vec![0u64; (PAGE / 8) as usize];
        let dbg = std::env::var_os("HEAPSPY_WATCH_DEBUG").is_some();
        let (mut n_pages, mut n_slots, mut n_located, mut biggest) = (0u64, 0u64, 0u64, 0usize);
        let (mut t_fp, mut t_read, mut t_slice) = (0f64, 0f64, 0f64);
        let t_all = std::time::Instant::now();
        let fetch: Vec<u64> = dirty
            .iter()
            .copied()
            .filter(|p| !given.contains_key(p))
            .collect();
        src.prefetch(&fetch);
        for &p in dirty {
            let base = p * PAGE;
            n_pages += 1;
            let t0 = std::time::Instant::now();
            // Taken out of the map while the page is processed, put back after.
            let mut entries: Vec<Fp> = self.footprint.remove(&p).unwrap_or_default();
            n_slots += entries.len() as u64;
            biggest = biggest.max(entries.len());
            t_fp += ms(t0);
            let t0 = std::time::Instant::now();
            if let Some(w) = given.get(&p) {
                words.copy_from_slice(w);
            } else {
                if heapspy_reader::MemorySource::read(src, base, &mut buf).is_err() {
                    self.page_hash.remove(&p);
                    changed.insert(p);
                    out.extend(entries.iter().map(|e| e.slot));
                    if !entries.is_empty() {
                        self.footprint.insert(p, entries);
                    }
                    continue;
                }
                for (w, c) in words.iter_mut().zip(buf.chunks_exact(8)) {
                    *w = u64::from_le_bytes(c.try_into().unwrap());
                }
                mask_with(&entries, &mut words);
                let h = hash_words(&words);
                if self.page_hash.insert(p, h) == Some(h) {
                    st.refcount_only_pages += 1;
                    if !entries.is_empty() {
                        self.footprint.insert(p, entries);
                    }
                    continue;
                }
            }
            changed.insert(p);
            t_read += ms(t0);
            let t0 = std::time::Instant::now();
            // Each entry: did the bytes its object read in this page change?
            // No node is touched unless they did.
            let mut readers = 0;
            let mut dead = false;
            for e in entries.iter_mut() {
                let part = |lo: u16, hi: u16| {
                    let lo = (lo / 8) as usize;
                    let hi = (hi as usize).div_ceil(8).max(lo + 1).min(words.len());
                    hash_words(&words[lo..hi])
                };
                let mut h = part(e.lo, e.hi);
                if e.hi2 > e.lo2 {
                    h = h.rotate_left(13) ^ part(e.lo2, e.hi2);
                }
                let h = (h as u32).max(1);
                let old = std::mem::replace(&mut e.slice, h);
                if old == h && self.slice_filter {
                    st.unchanged_on_changed_pages += 1;
                    continue;
                }
                if !self.nodes[e.slot as usize].live {
                    dead = true;
                    e.slot = NONE;
                    continue;
                }
                if e.off == NOT_HERE {
                    readers += 1;
                } else if old == 0 {
                    st.cand_first += 1;
                } else {
                    st.cand_slice += 1;
                    if let Some(h) = self.slice_types.as_mut() {
                        *h.entry(self.nodes[e.slot as usize].type_id.0).or_insert(0) += 1;
                    }
                }
                n_located += (e.off != NOT_HERE) as u64;
                out.push(e.slot);
            }
            if dead {
                entries.retain(|e| e.slot != NONE);
            }
            st.cand_reader += readers;
            if readers > 0 {
                st.reader_pages += 1;
                st.max_readers = st.max_readers.max(readers);
            }
            if !entries.is_empty() {
                self.footprint.insert(p, entries);
            }
            t_slice += ms(t0);
        }
        if dbg {
            eprintln!(
                "filter: {n_pages} pages, {n_slots} footprint slots (largest {biggest}), {n_located} located; \
                 footprint {t_fp:.1} ms, read+mask {t_read:.1} ms, slices {t_slice:.1} ms, all {:.1} ms",
                ms(t_all)
            );
        }
        out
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
                    self.nodes[new as usize].indeg += 1;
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
        if changed {
            n.edges = ls.slots.iter().copied().filter(|&x| x != NONE).collect();
            // Edges changed outside set_edges: its signature is stale.
            n.edge_sig = 0;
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
    }

    /// One incremental round. `dirty_pages` are page numbers whose content
    /// may have changed; `given` holds some of them already read and masked
    /// (and known changed); `forced` are slots to re-read regardless.
    pub fn patch(
        &mut self,
        sess: &mut Session<'_, '_>,
        src: &Tracer,
        dirty_pages: &[u64],
        given: &FastMap<u64, Vec<u64>>,
        forced: &[u32],
        act: &mut Activity,
    ) -> PatchStats {
        self.round += 1;
        let round = self.round;
        let mut st = PatchStats::default();
        let mut changed_pages: FastSet<u64> = FastSet::default();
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
        if self.mask {
            let c = self.filter_dirty(src, dirty_pages, given, &mut st, &mut changed_pages);
            for s in c {
                push(self, s, &mut cands);
            }
        } else {
            changed_pages.extend(dirty_pages.iter().copied());
            for p in dirty_pages {
                if let Some(v) = self.footprint.get(p) {
                    let v: Vec<u32> = v.iter().map(|e| e.slot).collect();
                    for s in v {
                        push(self, s, &mut cands);
                    }
                }
            }
        }
        for &s in forced {
            push(self, s, &mut cands);
        }
        let retry = std::mem::take(&mut self.retry);
        for s in retry {
            push(self, s, &mut cands);
        }
        st.candidates = cands.len() as u64;

        // 2. Re-read them. Freed ones go; the rest are parsed again.
        let mut reparsed: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut list_deltas: Vec<ListDelta> = Vec::new();
        let mut pages: Vec<Range> = Vec::new();
        let mut queue: Vec<(u64, u32)> = Vec::new();
        let mut seen: FastSet<u64> = FastSet::default();
        tm.filter += ms(t);
        for s in cands {
            let t = std::time::Instant::now();
            let (addr, type_addr, was_tracked, size) = {
                let n = &self.nodes[s as usize];
                (n.addr, n.type_addr, n.tracked, n.size)
            };
            if !still_live(src, addr, type_addr) {
                st.freed += 1;
                st.freed_bytes += size;
                act.freed.push((s, size));
                self.remove(s);
                continue;
            }
            // Immutable leaves (int, float): a live header of the same type
            // is all the graph needs; a counter replaced in place by a new
            // int at the same address is still "an int here, no edges".
            if let Some(kind) = self.leaf_kind(s).filter(|_| !off("LEAF")) {
                if let Some(sz) = self.leaf_size(src, addr, kind) {
                    self.nodes[s as usize].size = sz;
                }
                st.leaf_checks += 1;
                tm.live += ms(t);
                continue;
            }
            // The node knows its type is GC-aware (still_live checked the
            // type is unchanged): only "tracked now?" needs reading.
            let gc = self.nodes[s as usize].gc;
            let tracked = gc && src.read_ptr(addr - 16).is_ok_and(|n| n != 0);
            tm.live += ms(t);
            let t = std::time::Instant::now();
            if self.type_name(self.nodes[s as usize].type_id) == "list" {
                if let Some(d) = self.list_delta(src, s) {
                    st.lists_incremental += 1;
                    st.list_slots_read += d.changes.len() as u64;
                    st.reparsed += 1;
                    act.reparsed.push(s);
                    self.nodes[s as usize].tracked = tracked;
                    for &(_, t) in &d.changes {
                        if t != 0 && !self.map.contains_key(&t) && seen.insert(t) {
                            queue.push((t, s));
                        }
                    }
                    list_deltas.push(d);
                    tm.lists += ms(t);
                    continue;
                }
                self.lists.remove(&s);
            }
            src.start_log();
            let r = sess.parse(addr, tracked);
            let log = src.take_log();
            tm.parse += ms(t);
            let t = std::time::Instant::now();
            if self.debug && !matches!(r, Ok(Some(_))) {
                eprintln!(
                    "drop existing {addr:#x} {} tracked={tracked}: parse gave nothing",
                    self.type_name(self.nodes[s as usize].type_id)
                );
            }
            let Ok(Some(p)) = r else {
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
                if self.debug && st.torn < 5 {
                    eprintln!(
                        "torn existing {addr:#x} {} size {} flags {:#x} edges {}",
                        self.type_name(p.type_id),
                        p.shallow_size,
                        p.flags.0,
                        p.edges.len()
                    );
                }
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
                n.gc = gc || n.gc;
                n.type_id = p.type_id;
            }
            if was_tracked && !tracked && self.nodes[s as usize].indeg == 0 {
                self.pending.push(s);
            }
            self.record_footprint(s, &log, &p.edges, &mut pages);
            for &t in &p.edges {
                if !self.map.contains_key(&t) && seen.insert(t) {
                    queue.push((t, s));
                }
            }
            reparsed.push((s, p.edges));
            tm.footprint += ms(t);
        }

        // 3. Roots: frames and thread state change all the time.
        let t = std::time::Instant::now();
        let roots = sess.roots().unwrap_or_default();
        for r in &roots {
            if !self.map.contains_key(&r.0) && seen.insert(r.0) {
                queue.push((r.0, NONE));
            }
        }

        tm.roots += ms(t);
        let t = std::time::Instant::now();
        // 4. New objects: anything a re-read object or a root points at that
        // the graph does not have, and what those point at in turn.
        let mut added: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            let (a, from) = queue[i];
            i += 1;
            // New ints and floats (a counter bumped, a score replaced) need
            // no walker: a live header of a known leaf type is enough.
            if let Ok(t) = src.read_ptr(a + 8).map(|t| if off("LEAF") { 0 } else { t }) {
                if let Some(&(tid, kind)) = self.leaf_types.get(&t) {
                    if still_live(src, a, t) {
                        let size = self.leaf_size(src, a, kind).unwrap_or(24);
                        let p = ParsedObject {
                            addr: a,
                            type_id: tid,
                            shallow_size: size,
                            flags: ObjectFlags::NONE,
                            refcount: None,
                            edges: Vec::new(),
                        };
                        let slot = self.alloc(&p, t, false, false);
                        self.nodes[slot as usize].stamp = round;
                        st.added += 1;
                        st.added_bytes += size;
                        act.added.push((slot, from));
                        self.record_footprint(slot, &[(a, 32)], &[], &mut pages);
                        added.push((slot, Vec::new()));
                        continue;
                    }
                }
            }
            let _ = sess.note_namespace(a);
            let (gc, tracked) = gc_state(sess, src, a);
            src.start_log();
            let r = sess.parse_checked(a, tracked, true);
            let log = src.take_log();
            // An edge read while its container changed can point anywhere:
            // the object must look live, with a type that looks like one.
            let parsed = r.ok().flatten();
            let why = if parsed.is_none() { "no parse" } else { "" };
            let r = parsed.filter(|p| {
                let ta = src.read_ptr(a + 8).unwrap_or(0);
                still_live(src, a, ta) && {
                    if !self.type_names.contains_key(&p.type_id.0) {
                        self.refresh_type_names(sess);
                    }
                    sane_type_name(self.type_name(p.type_id))
                }
            });
            let Some(p) = r else {
                st.not_objects += 1;
                if self.debug && from != NONE {
                    let ft = self
                        .type_name(self.nodes[from as usize].type_id)
                        .to_string();
                    eprintln!(
                        "reject new {a:#x} ({}) tracked={tracked} from {ft}",
                        if why.is_empty() {
                            "not live / bad type"
                        } else {
                            why
                        }
                    );
                }
                if self.failed.len() > 1 << 20 {
                    self.failed.clear();
                }
                let n = self.failed.entry(a).or_insert(0);
                *n += 1;
                if *n <= 2 && from != NONE {
                    self.retry.push(from);
                }
                continue;
            };
            if torn(&p) {
                if std::env::var_os("HEAPSPY_WATCH_DEBUG").is_some() {
                    eprintln!(
                        "torn new {:#x} size {} flags {:#x} from {}",
                        a,
                        p.shallow_size,
                        p.flags.0,
                        if from == NONE {
                            0
                        } else {
                            self.nodes[from as usize].addr
                        }
                    );
                }
                // Not added; the referrer is read again next round and
                // finds it then.
                st.torn += 1;
                if from != NONE {
                    self.retry.push(from);
                }
                continue;
            }
            let type_addr = src.read_ptr(a + 8).unwrap_or(0);
            let slot = self.alloc(&p, type_addr, tracked, gc);
            self.nodes[slot as usize].stamp = round;
            st.added += 1;
            st.added_bytes += p.shallow_size;
            act.added.push((slot, from));
            self.record_footprint(slot, &log, &p.edges, &mut pages);
            for &t in &p.edges {
                if !self.map.contains_key(&t) && seen.insert(t) {
                    queue.push((t, slot));
                }
            }
            added.push((slot, p.edges));
        }

        tm.new_objects += ms(t);
        let t = std::time::Instant::now();
        // 5. Patch edges, then roots, then drop what nothing reaches.
        for (s, edges) in added {
            self.set_edges(s, &edges, &mut st);
        }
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
        for (s, edges) in reparsed {
            if self.nodes[s as usize].live && self.set_edges(s, &edges, &mut st) {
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
