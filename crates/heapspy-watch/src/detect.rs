//! Which memory changed since the last round.
//!
//! - `softdirty`: the kernel's soft-dirty bit (`/proc/<pid>/clear_refs`,
//!   bit 55 of `/proc/<pid>/pagemap`). Needs `CONFIG_MEM_SOFT_DIRTY`; the
//!   check at start refuses to run without it.
//! - `pagehash`: read every present heap page each round and compare a hash
//!   of it with the last round's. Exact about content (a page written back
//!   to the same bytes, such as a refcount taken and dropped, is not seen),
//!   at the price of reading the whole heap every round.
//! - `uffdwp`: userfaultfd asynchronous write-protect (Linux 6.7+). Code in
//!   the target registers its heap once (`examples/realtime-watch/
//!   uffd_agent.py`); each round the watcher reads which pages were written
//!   and write-protects them again, atomically, with the `PAGEMAP_SCAN` ioctl
//!   on `/proc/<pid>/pagemap`. The Linux counterpart of Windows'
//!   `GetWriteWatch`, and available where soft-dirty is not.
//! - `pooldiff`: diff pymalloc pool headers (blocks in use, free-list head,
//!   next unused offset) to find pools with allocation activity, and re-read
//!   every container in the graph each round.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;

use anyhow::{bail, Context, Result};
use heapspy_reader::cpython::counters::CounterReader;

use crate::graph::{FastMap, FastSet};
use crate::source::{Tracer, PAGE};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Detect {
    Softdirty,
    Uffdwp,
    Pagehash,
    Pooldiff,
}

/// Writable, anonymous, non-executable mappings: where the heap is.
pub fn heap_ranges(pid: u32) -> Result<Vec<(u64, u64)>> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mut out = Vec::new();
    for line in maps.lines() {
        let mut f = line.split_whitespace();
        let (Some(range), Some(perms)) = (f.next(), f.next()) else {
            continue;
        };
        let path = f.nth(3).unwrap_or("");
        let p = perms.as_bytes();
        if p.len() < 3 || p[0] != b'r' || p[1] != b'w' || p[2] == b'x' {
            continue;
        }
        if !(path.is_empty() || path == "[heap]") {
            continue;
        }
        let Some((a, b)) = range.split_once('-') else {
            continue;
        };
        out.push((u64::from_str_radix(a, 16)?, u64::from_str_radix(b, 16)?));
    }
    Ok(out)
}

/// `pagemap` entries for `start..end`.
fn pagemap(f: &File, start: u64, end: u64, buf: &mut Vec<u64>) -> Result<()> {
    let n = ((end - start) / PAGE) as usize;
    let mut bytes = vec![0u8; n * 8];
    f.read_exact_at(&mut bytes, start / PAGE * 8)
        .context("reading pagemap")?;
    buf.clear();
    buf.extend(
        bytes
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap())),
    );
    Ok(())
}

const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const SOFT_DIRTY: u64 = 1 << 55;

/// 4-lane multiply-add hash over a page; memory bound on any modern core.
fn page_hash(p: &[u8]) -> u64 {
    let mut h = [
        0x9e37_79b9_7f4a_7c15u64,
        0xc2b2_ae3d_27d4_eb4f,
        0x1656_67b1_9e37_79f9,
        0x27d4_eb2f_1656_67c5,
    ];
    for c in p.chunks_exact(32) {
        for (l, w) in h.iter_mut().zip(c.chunks_exact(8)) {
            let v = u64::from_le_bytes(w.try_into().unwrap());
            *l = (*l ^ v).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
        }
    }
    h[0] ^ h[1].rotate_left(17) ^ h[2].rotate_left(31) ^ h[3].rotate_left(47)
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct DetectStats {
    /// Present pages in the heap mappings.
    pub heap_pages: u64,
    /// Pages found changed (soft-dirty or content).
    pub dirty_pages: u64,
    /// Pagehash: pages whose bytes changed only in reference counts or GC
    /// links (masked), not reported.
    pub refcount_only_pages: u64,
    pub pools: u64,
    pub pools_changed: u64,
    /// Pages in mappings the target has not registered (uffdwp), taken as
    /// changed.
    pub untracked_pages: u64,
    pub ms: f64,
}

const PAGEMAP_SCAN: u64 = 0xC060_6610;
const PM_SCAN_WP_MATCHING: u64 = 1 << 0;
const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;
const PAGE_IS_WRITTEN: u64 = 1 << 1;

/// Pages written in `start..end` since the last call, write-protecting them
/// again. Fails if part of the range is not registered for async WP.
fn written_pages(f: &File, start: u64, end: u64, out: &mut Vec<u64>) -> Result<()> {
    use std::os::fd::AsRawFd;
    const MAX: usize = 4096;
    let mut vec = vec![0u64; 3 * MAX];
    let mut from = start;
    while from < end {
        let mut arg: [u64; 12] = [
            96,
            PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC,
            from,
            end,
            0,
            vec.as_mut_ptr() as u64,
            MAX as u64,
            0,
            0,
            PAGE_IS_WRITTEN,
            0,
            PAGE_IS_WRITTEN,
        ];
        // SAFETY: `arg` is a `struct pm_scan_arg` and `vec` holds `MAX`
        // `struct page_region`s, both alive for the call.
        let n = unsafe { libc::ioctl(f.as_raw_fd(), PAGEMAP_SCAN as _, arg.as_mut_ptr()) };
        if n < 0 {
            bail!("PAGEMAP_SCAN: {}", std::io::Error::last_os_error());
        }
        for r in vec[..3 * n as usize].chunks_exact(3) {
            let mut p = r[0];
            while p < r[1] {
                out.push(p / PAGE);
                p += PAGE;
            }
        }
        let walk_end = arg[4];
        if (n as usize) < MAX || walk_end <= from {
            break;
        }
        from = walk_end;
    }
    Ok(())
}

pub struct Detector {
    pub kind: Detect,
    pid: u32,
    pagemap: File,
    /// Pagehash: what each present page hashed to.
    pages: FastMap<u64, PageState>,
    pools: FastMap<u64, (u32, u64, u32)>,
    counters: Option<CounterReader>,
    buf: Vec<u64>,
    /// Heap mappings seen last round.
    ranges: Vec<(u64, u64)>,
    rounds: u64,
    present: u64,
}

/// What pagehash knows about one page.
#[derive(Default)]
struct PageState {
    /// Raw hash (before the graph existed, or with no mask).
    raw: u64,
    /// Hash with reference counts and GC links masked, once computed.
    masked: Option<u64>,
    /// Round the page was last seen present in.
    stamp: u32,
    /// First seen this round: changed by definition.
    fresh: bool,
}

/// Something that masks, in a page's words, what the graph ignores.
pub type Mask<'a> = Option<&'a dyn Fn(u64, &mut [u64])>;

/// How often `uffdwp` counts present pages (only for the dirty share).
const PRESENT_EVERY: u64 = 32;

/// Pages of `old` ranges that no range of `new` covers: memory unmapped
/// since (pymalloc returns empty arenas to the OS).
fn removed_pages(old: &[(u64, u64)], new: &[(u64, u64)], out: &mut Vec<u64>) {
    // Both lists are sorted and non-overlapping (they come from `maps`):
    // walk them together and emit only the uncovered stretches.
    let mut j = 0;
    for &(s, e) in old {
        let mut p = s;
        while j < new.len() && new[j].1 <= p {
            j += 1;
        }
        let mut k = j;
        while p < e {
            match new.get(k) {
                Some(&(a, b)) if a < e => {
                    while p < a.min(e) {
                        out.push(p / PAGE);
                        p += PAGE;
                    }
                    p = p.max(b);
                    k += 1;
                }
                _ => {
                    while p < e {
                        out.push(p / PAGE);
                        p += PAGE;
                    }
                }
            }
        }
    }
}

pub struct Changes {
    pub dirty_pages: Vec<u64>,
    /// Pools (16 KiB-aligned addresses) whose header changed.
    pub pools: FastSet<u64>,
    /// Changed pages already read and masked (pagehash with a mask).
    pub given: FastMap<u64, Vec<u64>>,
    pub stats: DetectStats,
}

impl Detector {
    pub fn new(kind: Detect, pid: u32, counters: Option<CounterReader>) -> Result<Detector> {
        let pagemap = File::open(format!("/proc/{pid}/pagemap")).context("open pagemap")?;
        Ok(Detector {
            kind,
            pid,
            pagemap,
            pages: FastMap::default(),
            pools: FastMap::default(),
            counters,
            buf: Vec::new(),
            ranges: Vec::new(),
            rounds: 0,
            present: 0,
        })
    }

    fn clear_refs(&self) -> Result<()> {
        File::options()
            .write(true)
            .open(format!("/proc/{}/clear_refs", self.pid))?
            .write_all(b"4")
            .context("writing clear_refs")?;
        Ok(())
    }

    /// Present heap pages and, among them, soft-dirty ones.
    fn scan_pagemap(&mut self) -> Result<(u64, Vec<u64>)> {
        let mut present = 0;
        let mut dirty = Vec::new();
        for (s, e) in heap_ranges(self.pid)? {
            pagemap(&self.pagemap, s, e, &mut self.buf)?;
            for (i, &ent) in self.buf.iter().enumerate() {
                if ent & (PRESENT | SWAPPED) != 0 {
                    present += 1;
                    if ent & SOFT_DIRTY != 0 {
                        dirty.push(s / PAGE + i as u64);
                    }
                }
            }
        }
        Ok((present, dirty))
    }

    /// Prepare before the full walk, so changes during it are seen by the
    /// first round.
    pub fn start(&mut self, src: &Tracer, rt_src: &dyn heapspy_reader::MemorySource) -> Result<()> {
        match self.kind {
            Detect::Softdirty => {
                let (present, dirty) = self.scan_pagemap()?;
                // Pages never cleared are all soft-dirty; none means the
                // kernel does not track the bit.
                if present > 0 && dirty.is_empty() {
                    bail!(
                        "soft-dirty tracking is not available: none of {present} present heap \
                         pages has bit 55 set (kernel built without CONFIG_MEM_SOFT_DIRTY?)"
                    );
                }
                self.clear_refs()?;
            }
            Detect::Pagehash | Detect::Uffdwp => {
                self.changes(src, rt_src, None)?;
            }
            Detect::Pooldiff => {
                self.changes(src, rt_src, None)?;
            }
        }
        Ok(())
    }

    /// What changed since the last call. With `mask`, pagehash compares
    /// pages with reference counts and GC links masked, and hands the
    /// masked words of changed pages over in [`Changes::given`], so they are
    /// not read and hashed a second time.
    pub fn changes(
        &mut self,
        src: &Tracer,
        rt_src: &dyn heapspy_reader::MemorySource,
        mask: Mask<'_>,
    ) -> Result<Changes> {
        let t = std::time::Instant::now();
        self.rounds += 1;
        let mut given: FastMap<u64, Vec<u64>> = FastMap::default();
        let mut st = DetectStats::default();
        let mut dirty_pages = Vec::new();
        let mut pools = FastSet::default();
        let ranges = heap_ranges(self.pid)?;
        if !self.ranges.is_empty() && self.kind != Detect::Pagehash {
            removed_pages(&self.ranges, &ranges, &mut dirty_pages);
        }
        let old_ranges = std::mem::replace(&mut self.ranges, ranges.clone());
        match self.kind {
            Detect::Uffdwp => {
                // Present pages only feed the dirty-share statistic; reading
                // the whole pagemap for them every round is O(heap).
                if self.present == 0 || self.rounds % PRESENT_EVERY == 0 {
                    self.present = self.scan_pagemap()?.0;
                }
                st.heap_pages = self.present;
                // Memory mapped since last round may have been written before
                // the target registered it: all of it counts as changed.
                if !old_ranges.is_empty() {
                    removed_pages(&ranges, &old_ranges, &mut dirty_pages);
                }
                for &(s, e) in &ranges {
                    let before = dirty_pages.len();
                    if written_pages(&self.pagemap, s, e, &mut dirty_pages).is_err() {
                        // Not registered (yet): everything may have changed.
                        dirty_pages.truncate(before);
                        let mut p = s;
                        while p < e {
                            dirty_pages.push(p / PAGE);
                            p += PAGE;
                        }
                        st.untracked_pages += (e - s) / PAGE;
                    }
                }
                dirty_pages.sort_unstable();
                dirty_pages.dedup();
            }
            Detect::Softdirty => {
                let (present, dirty) = self.scan_pagemap()?;
                self.clear_refs()?;
                st.heap_pages = present;
                dirty_pages.extend(dirty);
            }
            Detect::Pagehash => {
                let stamp = self.rounds as u32;
                let mut chunk = vec![0u8; (256 * PAGE) as usize];
                let mut words = vec![0u64; (PAGE / 8) as usize];
                for (s, e) in heap_ranges(self.pid)? {
                    pagemap(&self.pagemap, s, e, &mut self.buf)?;
                    let ents = std::mem::take(&mut self.buf);
                    // Runs of present pages, read up to 1 MiB at a time.
                    let mut i = 0;
                    while i < ents.len() {
                        if ents[i] & PRESENT == 0 {
                            i += 1;
                            continue;
                        }
                        let mut j = i;
                        while j < ents.len() && j - i < 256 && ents[j] & PRESENT != 0 {
                            j += 1;
                        }
                        let base = s + i as u64 * PAGE;
                        let buf = &mut chunk[..(j - i) * PAGE as usize];
                        if src.direct(base, buf).is_ok() {
                            for (k, pg) in buf.chunks_exact(PAGE as usize).enumerate() {
                                let page = base / PAGE + k as u64;
                                st.heap_pages += 1;
                                let e = self.pages.entry(page).or_insert(PageState {
                                    fresh: true,
                                    ..PageState::default()
                                });
                                e.stamp = stamp;
                                // Not put in the read cache: the parse that
                                // follows should see the page as it is then,
                                // not as it was during the scan.
                                // Raw hash first: almost every page is
                                // unchanged and costs nothing more. Only a
                                // page whose bytes changed is masked, to tell
                                // a refcount-only write from a real change.
                                let raw = page_hash(pg);
                                let raw_changed = e.fresh || e.raw != raw;
                                e.raw = raw;
                                match mask {
                                    Some(m) if raw_changed => {
                                        for (w, c) in words.iter_mut().zip(pg.chunks_exact(8)) {
                                            *w = u64::from_le_bytes(c.try_into().unwrap());
                                        }
                                        m(page, &mut words);
                                        let h = crate::graph::hash_words(&words);
                                        match e.masked.replace(h) {
                                            Some(o) if o == h => st.refcount_only_pages += 1,
                                            _ => {
                                                dirty_pages.push(page);
                                                given.insert(page, words.clone());
                                            }
                                        }
                                    }
                                    Some(_) => {}
                                    None => {
                                        if raw_changed {
                                            dirty_pages.push(page);
                                        }
                                    }
                                }
                                e.fresh = false;
                            }
                        }
                        i = j;
                    }
                    self.buf = ents;
                }
                // Pages gone since last round (unmapped, or dropped by
                // the allocator) changed too: what was in them is gone.
                self.pages.retain(|&p, e| {
                    let keep = e.stamp == stamp;
                    if !keep {
                        dirty_pages.push(p);
                    }
                    keep
                });
            }
            Detect::Pooldiff => {
                let (present, _) = self.scan_pagemap()?;
                st.heap_pages = present;
                let c = self
                    .counters
                    .as_ref()
                    .context("pooldiff needs pymalloc's state")?;
                let headers = c.pools(rt_src).context("reading pool headers")?;
                let mut next = FastMap::default();
                for h in headers {
                    let v = (h.count, h.freeblock, h.nextoffset);
                    if self.pools.get(&h.addr) != Some(&v) {
                        pools.insert(h.addr);
                    }
                    next.insert(h.addr, v);
                }
                st.pools = next.len() as u64;
                st.pools_changed = pools.len() as u64;
                self.pools = next;
            }
        }
        st.dirty_pages = dirty_pages.len() as u64;
        st.ms = t.elapsed().as_secs_f64() * 1e3;
        Ok(Changes {
            dirty_pages,
            pools,
            given,
            stats: st,
        })
    }
}
