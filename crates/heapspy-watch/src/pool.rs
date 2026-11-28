//! Parallel parsing: worker threads, each with its own walker session over
//! the shared memory source, parse objects and hand back what they found;
//! the graph itself is only changed by the thread that owns it.
//!
//! Each session has its own type table, so the [`TypeId`]s in a worker's
//! [`ParsedObject`] mean nothing to the main session: results carry the
//! type object's address, and the caller maps it to its own id.

use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};

use heapspy_reader::cpython::{self, ParsedObject, RuntimeLocation, Session};
use heapspy_reader::{DumpOptions, MemorySourceExt};

use crate::graph::{footprint_of, leaf_token, still_live, Footprint};
use crate::source::Tracer;

/// One object to parse.
#[derive(Clone, Copy, Debug)]
pub struct Item {
    pub addr: u64,
    /// Known GC state (an object already in the graph, or one from the GC
    /// lists); `None`: work it out from the type and the GC header.
    pub tracked: Option<bool>,
    /// Apply the checks a dump applies to an address found through an edge,
    /// and require a live header and a sane type name.
    pub check: bool,
    /// The object may go unwatched if it is an immutable leaf (not for one
    /// the graph already watches).
    pub leaf_ok: bool,
}

/// What a worker found.
#[derive(Debug)]
pub struct Done {
    pub addr: u64,
    pub gc: bool,
    pub tracked: bool,
    pub type_addr: u64,
    /// `None`: not an object (or no longer one).
    pub parsed: Option<ParsedObject>,
    /// Type name as the worker's session knows it, for the caller's checks
    /// (only for checked items).
    pub type_name: String,
    /// What the parse depends on, computed from its reads on the worker.
    pub fp: Footprint,
}

enum Job {
    Parse(usize, Vec<Item>),
    /// The GC-tracked set, so a worker's checks match the main session's.
    Tracked(Arc<Vec<u64>>),
}

pub struct Pool {
    tx: Vec<Sender<Job>>,
    rx: Mutex<Receiver<(usize, Vec<Done>)>>,
    pub workers: usize,
}

impl Pool {
    /// Start `n` workers in `scope`.
    pub fn new<'scope, 'env>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        n: usize,
        src: &'env Tracer,
        rt: &'env RuntimeLocation,
        opts: &'env DumpOptions,
    ) -> Pool {
        let (done_tx, done_rx) = channel::<(usize, Vec<Done>)>();
        let mut tx = Vec::new();
        for _ in 0..n {
            let (jtx, jrx) = channel::<Job>();
            tx.push(jtx);
            let done_tx = done_tx.clone();
            scope.spawn(move || {
                let _ = cpython::session(src, rt, opts, |sess| {
                    let mut names = std::collections::HashMap::new();
                    while let Ok(job) = jrx.recv() {
                        let (idx, items) = match job {
                            Job::Tracked(t) => {
                                sess.set_tracked((*t).clone());
                                continue;
                            }
                            Job::Parse(i, items) => (i, items),
                        };
                        let out = items
                            .iter()
                            .map(|it| work(sess, src, it, &mut names))
                            .collect();
                        sess.end_round();
                        src.release();
                        if done_tx.send((idx, out)).is_err() {
                            break;
                        }
                    }
                    Ok(())
                });
            });
        }
        Pool {
            tx,
            rx: Mutex::new(done_rx),
            workers: n,
        }
    }

    /// Give every worker the GC-tracked set (sorted).
    pub fn set_tracked(&self, tracked: &[u64]) {
        let t = Arc::new(tracked.to_vec());
        for tx in &self.tx {
            tx.send(Job::Tracked(t.clone())).expect("worker gone");
        }
    }

    /// Parse `items` across the workers; results in the same order.
    pub fn run(&self, items: &[Item]) -> Vec<Done> {
        if items.is_empty() {
            return Vec::new();
        }
        // Many more chunks than workers, handed out round robin: one slow
        // chunk (a huge dict) does not leave the others idle for long.
        let chunks = (self.workers * 8).min(items.len());
        let per = items.len().div_ceil(chunks);
        let mut sent = 0;
        for (i, c) in items.chunks(per).enumerate() {
            self.tx[i % self.workers]
                .send(Job::Parse(i, c.to_vec()))
                .expect("worker gone");
            sent += 1;
        }
        let rx = self.rx.lock().unwrap();
        let mut parts: Vec<Option<Vec<Done>>> = (0..sent).map(|_| None).collect();
        for _ in 0..sent {
            let (i, out) = rx.recv().expect("worker gone");
            parts[i] = Some(out);
        }
        parts.into_iter().flatten().flatten().collect()
    }
}

fn work(
    sess: &mut Session<'_, '_>,
    src: &Tracer,
    it: &Item,
    names: &mut std::collections::HashMap<u32, String>,
) -> Done {
    let a = it.addr;
    let type_addr = src.read_ptr(a + 8).unwrap_or(0);
    let gc = sess.is_gc_type(type_addr).unwrap_or(false);
    let tracked = match it.tracked {
        Some(t) => t,
        None => gc && src.read_ptr(a - 16).is_ok_and(|n| n != 0),
    };
    if it.check {
        let _ = sess.note_namespace(a);
    }
    src.start_log();
    let r = if it.check {
        sess.parse_checked(a, tracked, true)
    } else {
        sess.parse(a, tracked)
    };
    let log = src.take_log();
    let mut parsed = r.ok().flatten();
    let mut type_name = String::new();
    let mut fp = Footprint::default();
    if let Some(p) = &parsed {
        if it.check {
            if !names.contains_key(&p.type_id.0) {
                names.extend(sess.type_names().into_iter().map(|(id, n)| (id.0, n)));
            }
            type_name = names.get(&p.type_id.0).cloned().unwrap_or_default();
        }
        let leaf = if it.leaf_ok {
            leaf_token(sess, a, type_addr, p)
        } else {
            0
        };
        fp = footprint_of(src, a, &log, &p.edges, p.exact, leaf);
        if it.check && !still_live(src, a, type_addr) {
            parsed = None;
        }
    }
    Done {
        addr: a,
        gc,
        tracked,
        type_addr,
        parsed,
        type_name,
        fp,
    }
}
