//! A [`MemorySource`] in front of a running process that the watcher can
//! account for: it counts the bytes and calls that reach the target, times
//! them, caches 4 KiB pages until told the target may have changed, and can
//! log which ranges a parse read (an object's read footprint).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use heapspy_reader::source::linux_live::LiveProcess;
use heapspy_reader::{
    MappedRange, MemorySource, MemorySummary, Module, Result, TargetInfo, ThreadInfo,
};

pub const PAGE: u64 = 4096;
/// Largest single read sent to the target.
pub const MAX_READ: usize = 256 << 20;
/// Pages kept before the cache is cleared (64 MiB).
const MAX_PAGES: usize = 16384;

pub struct Tracer {
    inner: LiveProcess,
    pages: Mutex<HashMap<u64, Option<Box<[u8]>>>>,
    log: Mutex<Option<Vec<(u64, u32)>>>,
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
            pages: Mutex::new(HashMap::new()),
            log: Mutex::new(None),
            bytes: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        })
    }

    /// Forget every cached page: the target has run since they were read.
    pub fn invalidate(&self) {
        self.pages.lock().unwrap().clear();
    }

    pub fn start_log(&self) {
        *self.log.lock().unwrap() = Some(Vec::new());
    }

    pub fn take_log(&self) -> Vec<(u64, u32)> {
        self.log
            .lock()
            .unwrap()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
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
        let mut cur = addr;
        while cur < end {
            let page = cur & !(PAGE - 1);
            let mut pages = self.pages.lock().unwrap();
            if !pages.contains_key(&page) {
                if pages.len() >= MAX_PAGES {
                    pages.clear();
                }
                drop(pages);
                let mut b = vec![0u8; PAGE as usize].into_boxed_slice();
                let v = self.direct(page, &mut b).is_ok().then_some(b);
                pages = self.pages.lock().unwrap();
                pages.insert(page, v);
            }
            let Some(Some(data)) = pages.get(&page) else {
                return false;
            };
            let off = (cur - page) as usize;
            let n = ((PAGE - (cur - page)).min(end - cur)) as usize;
            let dst = (cur - addr) as usize;
            buf[dst..dst + n].copy_from_slice(&data[off..off + n]);
            cur += n as u64;
        }
        true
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
        if let Some(l) = self.log.lock().unwrap().as_mut() {
            l.push((addr, buf.len() as u32));
        }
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
