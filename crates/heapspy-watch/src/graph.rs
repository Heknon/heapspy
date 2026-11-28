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
    pub footprint: FastMap<u64, Vec<u32>>,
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
    /// Hash of each object's own slice of its page, masked, as last seen:
    /// a changed page re-reads only the objects whose slice changed.
    region_hash: FastMap<u32, u64>,
    /// Large lists followed slot by slot instead of re-parsed whole.
    lists: FastMap<u32, ListState>,
    /// `(ob_item, allocated)` offsets of `PyListObject`, when known.
    pub list_offsets: Option<(u64, u64)>,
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
fn footprint_pages(addr: u64, log: &[(u64, u32)], out: &mut Vec<u64>) {
    out.clear();
    for &(s, len) in log {
        let own = s >= addr.saturating_sub(48) && s < addr.saturating_add(512);
        if !own && len < 24 {
            continue;
        }
        let last = s.saturating_add(len as u64 - 1);
        let mut p = s / PAGE;
        while p <= last / PAGE {
            out.push(p);
            p += 1;
        }
    }
    out.sort_unstable();
    out.dedup();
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
        };
        // Slots are never reused: a referrer not re-read yet may still hold
        // an edge to a freed slot, and reuse would point it at a stranger
        // and corrupt that one's in-degree. Churn is small next to the heap.
        self.nodes.push(n);
        let slot = (self.nodes.len() - 1) as u32;
        self.map.insert(p.addr, slot);
        self.live += 1;
        slot
    }

    fn add_footprint(&mut self, slot: u32, pages: &[u64]) {
        for &p in pages {
            let v = self.footprint.entry(p).or_default();
            if v.last() != Some(&slot) && !v.contains(&slot) {
                v.push(slot);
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
        let mut pages = Vec::new();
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
            }
            footprint_pages(a, &log, &mut pages);
            g.add_footprint(slot, &pages);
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
        let new: Vec<u32> = targets
            .iter()
            .filter_map(|t| self.map.get(t).copied())
            .collect();
        let old = std::mem::take(&mut self.nodes[slot as usize].edges);
        if *old == *new {
            self.nodes[slot as usize].edges = old;
            return false;
        }
        let mut a = old.to_vec();
        let mut b = new.clone();
        a.sort_unstable();
        b.sort_unstable();
        // Multiset difference, for in-degrees and counts.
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
        true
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
        self.region_hash.remove(&slot);
        let n = &mut self.nodes[slot as usize];
        if !n.live {
            return;
        }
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
        let base = page * PAGE;
        let Some(v) = self.footprint.get(&page) else {
            return;
        };
        for &s in v {
            let n = &self.nodes[s as usize];
            if !n.live {
                continue;
            }
            let mut put = |a: u64, f: &dyn Fn(u64) -> u64| {
                if a >= base && a < base + PAGE {
                    let i = ((a - base) / 8) as usize;
                    words[i] = f(words[i]);
                }
            };
            put(n.addr, &|_| 0);
            if n.gc {
                put(n.addr.wrapping_sub(16), &|w| (w != 0) as u64);
                put(n.addr.wrapping_sub(8), &|_| 0);
            }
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
        for &p in dirty {
            let base = p * PAGE;
            let slots: Vec<u32> = self.footprint.get(&p).cloned().unwrap_or_default();
            if let Some(w) = given.get(&p) {
                words.copy_from_slice(w);
            } else {
                if heapspy_reader::MemorySource::read(src, base, &mut buf).is_err() {
                    self.page_hash.remove(&p);
                    changed.insert(p);
                    out.extend(slots);
                    continue;
                }
                for (w, c) in words.iter_mut().zip(buf.chunks_exact(8)) {
                    *w = u64::from_le_bytes(c.try_into().unwrap());
                }
                self.mask_words(p, &mut words);
                let h = hash_words(&words);
                if self.page_hash.insert(p, h) == Some(h) {
                    st.refcount_only_pages += 1;
                    continue;
                }
            }
            changed.insert(p);
            let mut located: Vec<(u64, u32)> = Vec::new();
            for s in slots {
                let n = &self.nodes[s as usize];
                if !n.live {
                    continue;
                }
                if n.addr / PAGE == p {
                    located.push((n.addr, s));
                } else {
                    out.push(s);
                }
            }
            located.sort_unstable();
            located.dedup();
            for (k, &(a, s)) in located.iter().enumerate() {
                let start = a.saturating_sub(32).max(base);
                // To the next object's address, not its header: slices
                // overlap a little rather than cut off an object's tail.
                let end = located
                    .get(k + 1)
                    .map(|&(b, _)| b.max(start))
                    .unwrap_or(base + PAGE);
                let w = &words[((start - base) / 8) as usize..((end - base) / 8) as usize];
                let h = hash_words(w);
                if self.region_hash.insert(s, h) == Some(h) {
                    st.unchanged_on_changed_pages += 1;
                } else {
                    out.push(s);
                }
            }
        }
        out
    }

    /// Re-read a big list slot by slot: the item array's changed pages and
    /// its new tail only. `None` when the list does not qualify or looks
    /// torn; the walker parses it then.
    fn list_delta(&mut self, src: &Tracer, s: u32, changed: &FastSet<u64>) -> Option<ListDelta> {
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
        let fresh = st.items != items || st.addrs.is_empty();
        if fresh {
            // New or moved array: read it all, still without the walker.
            read(0, len, &mut changes)?;
        } else {
            let shared = len.min(st.addrs.len());
            let first = items / PAGE;
            let last = (items + (shared as u64 * 8).max(1) - 1) / PAGE;
            for pg in first..=last {
                if !changed.contains(&pg) {
                    continue;
                }
                let lo = ((pg * PAGE).max(items) - items) / 8;
                let hi = (((pg + 1) * PAGE - items) / 8).min(shared as u64);
                read(lo as usize, hi as usize, &mut changes)?;
            }
            read(shared, len, &mut changes)?;
        }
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
        ls.items = d.items;
        ls.alloc = d.alloc;
        let n = &mut self.nodes[d.slot as usize];
        n.size = d.size;
        if changed {
            n.edges = ls.slots.iter().copied().filter(|&x| x != NONE).collect();
        }
        // The array may have grown into new pages.
        let pages: Vec<u64> = if d.len > 0 {
            (d.items / PAGE..=(d.items + d.len as u64 * 8 - 1) / PAGE).collect()
        } else {
            Vec::new()
        };
        self.add_footprint(d.slot, &pages);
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
        if self.mask {
            let c = self.filter_dirty(src, dirty_pages, given, &mut st, &mut changed_pages);
            for s in c {
                push(self, s, &mut cands);
            }
        } else {
            changed_pages.extend(dirty_pages.iter().copied());
            for p in dirty_pages {
                if let Some(v) = self.footprint.get(p) {
                    let v = v.clone();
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
        let mut pages = Vec::new();
        let mut queue: Vec<(u64, u32)> = Vec::new();
        let mut seen: FastSet<u64> = FastSet::default();
        for s in cands {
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
            let (gc, tracked) = if self.nodes[s as usize].gc {
                gc_state(sess, src, addr)
            } else {
                (false, false)
            };
            if self.type_name(self.nodes[s as usize].type_id) == "list" {
                if let Some(d) = self.list_delta(src, s, &changed_pages) {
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
                    continue;
                }
                self.lists.remove(&s);
            }
            src.start_log();
            let r = sess.parse(addr, tracked);
            let log = src.take_log();
            let Ok(Some(p)) = r else {
                st.freed += 1;
                st.freed_bytes += size;
                act.freed.push((s, size));
                self.remove(s);
                continue;
            };
            if torn(&p) {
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
            footprint_pages(addr, &log, &mut pages);
            self.add_footprint(s, &pages);
            for &t in &p.edges {
                if !self.map.contains_key(&t) && seen.insert(t) {
                    queue.push((t, s));
                }
            }
            reparsed.push((s, p.edges));
        }

        // 3. Roots: frames and thread state change all the time.
        let roots = sess.roots().unwrap_or_default();
        for r in &roots {
            if !self.map.contains_key(&r.0) && seen.insert(r.0) {
                queue.push((r.0, NONE));
            }
        }

        // 4. New objects: anything a re-read object or a root points at that
        // the graph does not have, and what those point at in turn.
        let mut added: Vec<(u32, Vec<u64>)> = Vec::new();
        let mut i = 0;
        while i < queue.len() {
            let (a, from) = queue[i];
            i += 1;
            let _ = sess.note_namespace(a);
            let (gc, tracked) = gc_state(sess, src, a);
            src.start_log();
            let r = sess.parse_checked(a, tracked, true);
            let log = src.take_log();
            // An edge read while its container changed can point anywhere:
            // the object must look live, with a type that looks like one.
            let r = r.ok().flatten().filter(|p| {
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
            footprint_pages(a, &log, &mut pages);
            self.add_footprint(slot, &pages);
            for &t in &p.edges {
                if !self.map.contains_key(&t) && seen.insert(t) {
                    queue.push((t, slot));
                }
            }
            added.push((slot, p.edges));
        }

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
        st.dropped_unreachable = self.sweep();
        self.refresh_type_names(sess);
        sess.end_round();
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
        let fp: usize = self.footprint.values().map(|v| v.capacity() * 4 + 32).sum();
        (nodes + edges + map + fp) as u64
    }
}

/// Hash of a run of words (FNV-style, rotated).
pub fn hash_words(w: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &x in w {
        h = (h ^ x).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(31);
    }
    h
}
