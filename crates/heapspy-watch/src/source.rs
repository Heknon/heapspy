//! A [`MemorySource`] in front of a running process that the watcher can
//! account for: it counts the bytes and calls that reach the target, times
//! them, caches 4 KiB pages until told the target may have changed, and can
//! log which ranges a parse read (an object's read footprint).

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use heapspy_reader::source::linux_live::LiveProcess;
use heapspy_reader::{
    MappedRange, MemorySource, MemorySummary, Module, Result, TargetInfo, ThreadInfo,
};

pub const PAGE: u64 = 4096;
/// Largest single read sent to the target.
pub const MAX_READ: usize = 256 << 20;
/// Pages kept before the cache is cleared (256 MiB).
const MAX_PAGES: usize = 65536;

// The watch loop reads from one thread; keeping the page cache and the
// read log thread-local takes two lock round trips off every field read
// (they were 15% of the watcher's samples). A second Tracer in the same
// thread would share them; there is only one.
/// The generation it was filled in, and the pages (`None`: unreadable).
type PageCache = (u64, crate::graph::FastMap<u64, Option<Box<[u8]>>>);

thread_local! {
    static CACHE: RefCell<PageCache> = RefCell::new((u64::MAX, Default::default()));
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
        })
    }

    /// Forget every cached page: the target has run since they were read.
    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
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
    pub fn prefetch(&self, pages: &[u64]) {
        let gen = self.generation.load(Ordering::Relaxed);
        let want: Vec<u64> = CACHE.with(|c| {
            let c = c.borrow();
            pages
                .iter()
                .map(|p| p * PAGE)
                .filter(|a| c.0 != gen || !c.1.contains_key(a))
                .collect()
        });
        for chunk in want.chunks(4096) {
            let mut buf = vec![0u8; chunk.len() * PAGE as usize];
            let t = Instant::now();
            let ok = self.inner.read_many(chunk, PAGE as usize, &mut buf);
            self.nanos
                .fetch_add(t.elapsed().as_nanos() as u64, Ordering::Relaxed);
            self.calls
                .fetch_add(chunk.len().div_ceil(1024) as u64, Ordering::Relaxed);
            self.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
            CACHE.with(|c| {
                let mut c = c.borrow_mut();
                if c.0 != gen {
                    c.0 = gen;
                    c.1.clear();
                }
                for ((&a, data), ok) in chunk.iter().zip(buf.chunks_exact(PAGE as usize)).zip(ok) {
                    if c.1.len() >= MAX_PAGES {
                        break;
                    }
                    if ok {
                        c.1.insert(a, Some(data.to_vec().into_boxed_slice()));
                    }
                }
            });
        }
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
