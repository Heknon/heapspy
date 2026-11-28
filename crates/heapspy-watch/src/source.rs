//! A [`MemorySource`] in front of a running process that the watcher can
//! account for: it counts the bytes and calls that reach the target, times
//! them, caches 4 KiB pages until told the target may have changed, and can
//! log which ranges a parse read (an object's read footprint).

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use heapspy_reader::source::linux_live::LiveProcess;
use heapspy_reader::{
    MappedRange, MemorySource, MemorySummary, Module, Result, TargetInfo, ThreadInfo,
};

pub const PAGE: u64 = 4096;
/// Largest single read sent to the target.
pub const MAX_READ: usize = 256 << 20;
/// Pages kept before a cache is cleared (128 MiB per thread).
const MAX_PAGES: usize = 32768;
/// Pages kept from one bulk fetch for all threads (4 GiB): every written
/// page of a round. Above the earlier 512 MiB cap, a hot 1 GiB heap (207k
/// written pages) left a third of them to per-thread caches that read
/// them one system call at a time and thrashed.
const SHARED_MAX_PAGES: usize = 1 << 20;

// The page cache and the read log are per thread (no lock round trips on
// every field read: they were 15% of the watcher's samples); pages fetched
// in bulk are shared read-only through `Tracer::shared`. A second Tracer
// in the same thread would share them; there is only one.
/// The generation it was filled in, and the pages (`None`: unreadable).
type PageCache = (u64, crate::graph::FastMap<u64, Option<Box<[u8]>>>);

/// Pages fetched in bulk this round, shared read-only by every thread.
type Shared = Arc<crate::graph::FastMap<u64, Box<[u8]>>>;

thread_local! {
    static CACHE: RefCell<PageCache> = RefCell::new((u64::MAX, Default::default()));
    /// This thread's handle on the shared pages and the version it is.
    static SHARED: RefCell<(u64, Shared)> = RefCell::new((u64::MAX, Default::default()));
    static LOG: RefCell<Option<Vec<(u64, u32)>>> = const { RefCell::new(None) };
}

pub struct Tracer {
    inner: LiveProcess,
    /// Bumped by [`Tracer::invalidate`]; the thread-local page cache is
    /// dropped when it sees a new value.
    generation: AtomicU64,
    /// Bytes read from the target, system calls, and nanoseconds spent in them.
    pub bytes: AtomicU64,
    pub calls: AtomicU64,
    pub nanos: AtomicU64,
    /// Reads refused for being larger than [`MAX_READ`].
    pub refused: AtomicU64,
    /// Pages of the last bulk fetch, for every thread (workers included),
    /// and its version (0: none this generation).
    shared: Mutex<Shared>,
    shared_ver: AtomicU64,
}

impl Tracer {
    pub fn open(pid: u32) -> Result<Tracer> {
        Ok(Tracer {
            inner: LiveProcess::open_unstopped(pid)?,
            generation: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            shared: Mutex::new(Default::default()),
            shared_ver: AtomicU64::new(0),
        })
    }

    /// Forget every cached page: the target has run since they were read.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        // The shared pages are from before: unpublish them.
        *self.shared.lock().unwrap() = Default::default();
        self.shared_ver.fetch_add(1, Ordering::Release);
    }

    pub fn start_log(&self) {
        LOG.with(|l| *l.borrow_mut() = Some(Vec::new()));
    }

    pub fn take_log(&self) -> Vec<(u64, u32)> {
        LOG.with(|l| {
            l.borrow_mut()
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default()
        })
    }

    /// Read whole pages into the cache in a few system calls (the live
    /// source batches up to 1024 ranges per `process_vm_readv`), so the
    /// reads that follow are served from memory.
    pub fn prefetch(&self, pages: &[u64], threads: usize) {
        let want: Vec<u64> = pages
            .iter()
            .take(SHARED_MAX_PAGES)
            .map(|p| p * PAGE)
            .collect();
        // Batches of 4096 pages, spread over the threads: each batch is one
        // process_vm_readv per 1024 pages, and the copies run in parallel
        // in the kernel.
        let batches: Vec<&[u64]> = want.chunks(4096).collect();
        let fetched = crate::par::map_n(threads, &batches, |chunk| {
            let mut buf = vec![0u8; chunk.len() * PAGE as usize];
            let t = Instant::now();
            let ok = self.inner.read_many(chunk, PAGE as usize, &mut buf);
            self.nanos
                .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
            self.calls
                .fetch_add(chunk.len().div_ceil(1024) as u64, Ordering::Relaxed);
            self.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
            chunk
                .iter()
                .zip(buf.chunks_exact(PAGE as usize))
                .zip(ok)
                .filter(|(_, ok)| *ok)
                .map(|((&a, data), _)| (a, Box::<[u8]>::from(data)))
                .collect::<Vec<_>>()
        });
        let mut map: crate::graph::FastMap<u64, Box<[u8]>> = Default::default();
        map.reserve(want.len());
        map.extend(fetched.into_iter().flatten());
        // Published for every thread until the next invalidate.
        *self.shared.lock().unwrap() = Arc::new(map);
        self.shared_ver.fetch_add(1, Ordering::Release);
    }

    /// Copy from the shared bulk-fetched pages, if `addr..addr+len` is in
    /// one of them.
    fn read_shared(&self, addr: u64, buf: &mut [u8]) -> bool {
        let ver = self.shared_ver.load(Ordering::Acquire);
        SHARED.with(|sh| {
            let mut sh = sh.borrow_mut();
            if sh.0 != ver {
                *sh = (ver, self.shared.lock().unwrap().clone());
            }
            if sh.1.is_empty() {
                return false;
            }
            let page = addr & !(PAGE - 1);
            let off = (addr - page) as usize;
            if off + buf.len() > PAGE as usize {
                return false;
            }
            match sh.1.get(&page) {
                Some(d) => {
                    buf.copy_from_slice(&d[off..off + buf.len()]);
                    true
                }
                None => false,
            }
        })
    }

    /// Run `f` on this round's bulk-fetched pages. `f` must not read
    /// through this source (the handle is borrowed while it runs).
    fn with_shared<R>(&self, f: impl FnOnce(&crate::graph::FastMap<u64, Box<[u8]>>) -> R) -> R {
        let ver = self.shared_ver.load(Ordering::Acquire);
        SHARED.with(|sh| {
            {
                let mut sh = sh.borrow_mut();
                if sh.0 != ver {
                    *sh = (ver, self.shared.lock().unwrap().clone());
                }
            }
            f(&sh.borrow().1)
        })
    }

    /// `N` consecutive words at `addr`: straight from a bulk-fetched page
    /// when they are in one (one lookup, no copy through the read path),
    /// else an ordinary read.
    pub fn peek<const N: usize>(&self, addr: u64) -> Option<[u64; N]> {
        let page = addr & !(PAGE - 1);
        let off = (addr - page) as usize;
        let hit = self.with_shared(|m| {
            let d = m.get(&page)?;
            let b = d.get(off..off + 8 * N)?;
            let mut out = [0u64; N];
            for (o, c) in out.iter_mut().zip(b.chunks_exact(8)) {
                *o = u64::from_le_bytes(c.try_into().unwrap());
            }
            Some(out)
        });
        if hit.is_some() {
            return hit;
        }
        let mut b = [0u8; 64];
        let b = &mut b[..8 * N];
        MemorySource::read(self, addr, b).ok()?;
        let mut out = [0u64; N];
        for (o, c) in out.iter_mut().zip(b.chunks_exact(8)) {
            *o = u64::from_le_bytes(c.try_into().unwrap());
        }
        Some(out)
    }

    /// `N` words at each of `addrs`, read from the target now (not from
    /// this round's copies), a system call per 1024; `None` where the
    /// memory is not readable.
    pub fn fresh<const N: usize>(&self, addrs: &[u64]) -> Vec<Option<[u64; N]>> {
        if addrs.is_empty() {
            return Vec::new();
        }
        let len = 8 * N;
        let mut buf = vec![0u8; addrs.len() * len];
        let t = Instant::now();
        let ok = self.inner.read_many(addrs, len, &mut buf);
        self.nanos
            .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.calls
            .fetch_add(addrs.len().div_ceil(1024) as u64, Ordering::Relaxed);
        self.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
        buf.chunks_exact(len)
            .zip(ok)
            .map(|(b, ok)| {
                ok.then(|| {
                    let mut w = [0u64; N];
                    for (o, c) in w.iter_mut().zip(b.chunks_exact(8)) {
                        *o = u64::from_le_bytes(c.try_into().unwrap());
                    }
                    w
                })
            })
            .collect()
    }

    /// The words at `addrs` (8-aligned), `None` if one cannot be read.
    /// One lookup per run of addresses in the same bulk-fetched page;
    /// anything else goes through the ordinary cached read.
    pub fn read_words(&self, addrs: &[u64]) -> Option<Vec<u64>> {
        let mut out = Vec::with_capacity(addrs.len());
        let mut missed = false;
        self.with_shared(|map| {
            let mut last: Option<(u64, &[u8])> = None;
            for &a in addrs {
                let page = a & !(PAGE - 1);
                let off = (a - page) as usize;
                if last.is_none_or(|l| l.0 != page) {
                    last = map.get(&page).map(|d| (page, &d[..]));
                }
                match last {
                    Some((p, d)) if p == page && off + 8 <= d.len() => {
                        out.push(u64::from_le_bytes(d[off..off + 8].try_into().unwrap()));
                    }
                    _ => {
                        missed = true;
                        out.push(0);
                    }
                }
            }
        });
        if missed {
            // Rare: a page outside the bulk fetch. Read them all the
            // ordinary way.
            for (o, &a) in out.iter_mut().zip(addrs) {
                *o = heapspy_reader::MemorySourceExt::read_u64(self, a).ok()?;
            }
        }
        Some(out)
    }

    /// A read that goes to the target, counted and timed. Reads larger
    /// than [`MAX_READ`] are refused without a call: on a running target
    /// they come from torn fields (a list's `allocated` read mid-update).
    pub fn direct(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() > MAX_READ {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return Err(heapspy_reader::Error::Unmapped {
                addr,
                len: buf.len(),
            });
        }
        let t = Instant::now();
        let r = self.inner.read(addr, buf);
        self.nanos
            .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
        r
    }

    fn read_cached(&self, addr: u64, buf: &mut [u8]) -> bool {
        let Some(end) = addr.checked_add(buf.len() as u64) else {
            return false;
        };
        if self.read_shared(addr, buf) {
            return true;
        }
        let gen = self.generation.load(Ordering::Relaxed);
        CACHE.with(|c| {
            let mut c = c.borrow_mut();
            if c.0 != gen {
                c.0 = gen;
                c.1.clear();
            }
            let mut cur = addr;
            while cur < end {
                let page = cur & !(PAGE - 1);
                if !c.1.contains_key(&page) {
                    if c.1.len() >= MAX_PAGES {
                        c.1.clear();
                    }
                    let mut b = vec![0u8; PAGE as usize].into_boxed_slice();
                    let v = self.direct(page, &mut b).is_ok().then_some(b);
                    c.1.insert(page, v);
                }
                let Some(Some(data)) = c.1.get(&page) else {
                    return false;
                };
                let off = (cur - page) as usize;
                let n = ((PAGE - (cur - page)).min(end - cur)) as usize;
                let dst = (cur - addr) as usize;
                buf[dst..dst + n].copy_from_slice(&data[off..off + n]);
                cur += n as u64;
            }
            true
        })
    }
}

impl MemorySource for Tracer {
    fn target(&self) -> TargetInfo {
        self.inner.target()
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if buf.len() > MAX_READ {
            return self.direct(addr, buf);
        }
        LOG.with(|l| {
            if let Some(l) = l.borrow_mut().as_mut() {
                l.push((addr, buf.len() as u32));
            }
        });
        if buf.len() as u64 <= 2 * PAGE && self.read_cached(addr, buf) {
            return Ok(());
        }
        self.direct(addr, buf)
    }

    fn mapped_ranges(&self) -> Result<Vec<MappedRange>> {
        self.inner.mapped_ranges()
    }

    fn modules(&self) -> Result<Vec<Module>> {
        self.inner.modules()
    }

    fn threads(&self) -> Result<Vec<ThreadInfo>> {
        self.inner.threads()
    }

    fn memory_summary(&self) -> Option<MemorySummary> {
        None
    }

    fn find_symbol(&self, module: &Module, name: &str) -> Result<Option<u64>> {
        self.inner.find_symbol(module, name)
    }
}
