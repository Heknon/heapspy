//! The watch loop, measurements and the correctness check.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use heapspy_reader::cpython::{self, counters::CounterReader, Session};
use heapspy_reader::DumpOptions;
use serde::Serialize;
use serde_json::json;

use crate::detect::{Detect, Detector};
use crate::dom::{self, DomResult, Layout};
use crate::graph::{Activity, FastMap, FastSet, Graph, PatchStats};
use crate::source::Tracer;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Toggle {
    Auto,
    On,
    Off,
}

#[derive(Parser, Debug)]
#[command(
    name = "heapspy-watch",
    about = "Keep a live CPython object graph up to date"
)]
struct Args {
    /// Process to watch.
    #[arg(long)]
    pid: u32,
    /// Seconds between the starts of two rounds.
    #[arg(long, default_value_t = 1.0)]
    interval: f64,
    /// Seconds to watch after the full walk (0: until killed).
    #[arg(long, default_value_t = 30.0)]
    duration: f64,
    /// How changes are found.
    #[arg(long, value_enum, default_value_t = Detect::Pagehash)]
    detect: Detect,
    /// Recompute dominators every N rounds (0: only after the full walk and
    /// at the end).
    #[arg(long, default_value_t = 0)]
    dominators_every: u32,
    /// Update the dominator tree from the last one when little changed
    /// (see `incdom`) in place of a full solve. Exact, but only faster
    /// on heaps with deep ownership: on a flat one (a million records
    /// under one dict) the reduced graph is still a third of the heap.
    #[arg(long)]
    incremental_dominators: bool,
    /// One JSON line per round.
    #[arg(long)]
    log: Option<PathBuf>,
    /// One JSON line per round with the dominator-tree view (for the video).
    #[arg(long)]
    frames: Option<PathBuf>,
    /// Smallest share of the heap a node must retain to be drawn.
    #[arg(long, default_value_t = 0.0005)]
    frame_min_share: f64,
    #[arg(long, default_value_t = 160)]
    frame_max_nodes: usize,
    /// At the end: stop the target, catch up, compare with a fresh full walk.
    #[arg(long)]
    verify: bool,
    /// Do not filter dirty pages by their content with reference counts
    /// and GC links masked (re-read every object on a written page).
    #[arg(long)]
    no_mask: bool,
    /// Serve the interactive live view on this address (e.g.
    /// 127.0.0.1:8377) between rounds.
    #[arg(long)]
    serve: Option<String>,
    /// Show the values of str, int and float objects in the live view
    /// (off by default: they can hold user data).
    #[arg(long)]
    show_contents: bool,
    /// Re-read only the objects whose own bytes on a changed page changed.
    /// `auto`: on with kernel write tracking (uffdwp, softdirty), where a
    /// page is judged on the same bytes the parse then reads; off with
    /// pagehash, which judges pages on bytes from its earlier scan and was
    /// not exact in one verification run of three.
    #[arg(long, value_enum, default_value_t = Toggle::Auto)]
    slice_filter: Toggle,
    /// Threads that parse objects next to this one (default: cores - 2,
    /// at most 8; 0 parses everything on this thread).
    #[arg(long)]
    workers: Option<usize>,
    /// Summary JSON written at the end.
    #[arg(long)]
    summary: Option<PathBuf>,
}

fn rusage() -> (f64, u64) {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: getrusage fills the struct it is given.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    let t = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 * 1e-6;
    (t(r.ru_utime) + t(r.ru_stime), r.ru_maxrss as u64 * 1024)
}

/// Return freed memory to the system: after the full walk the allocator
/// holds over a gigabyte of it (parse results, read logs), and it does not
/// give it back on its own.
fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only releases free memory.
    unsafe {
        libmimalloc_sys::mi_collect(true);
    }
}

/// Resident memory now, in MiB.
fn memory_now() -> serde_json::Value {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let rss = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0)
        * 4096.0
        / 1048576.0;
    json!({"rss": rss.round()})
}

/// `minflt` and `utime+stime` (clock ticks) of the target, all threads.
fn target_stat(pid: u32) -> (u64, u64) {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let rest = s.rsplit_once(')').map(|x| x.1).unwrap_or("");
    let f: Vec<&str> = rest.split_whitespace().collect();
    let n = |i: usize| f.get(i).and_then(|v| v.parse().ok()).unwrap_or(0u64);
    // After "pid (comm)": state is field 0, minflt 7, utime 11, stime 12.
    (n(7), n(11) + n(12))
}

fn stop(pid: u32, sig: i32) -> Result<()> {
    // SAFETY: plain kill(2).
    if unsafe { libc::kill(pid as i32, sig) } != 0 {
        anyhow::bail!("kill({pid}, {sig}) failed");
    }
    if sig == libc::SIGSTOP {
        for _ in 0..1000 {
            let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let state = s.rsplit_once(") ").map(|x| x.1.chars().next());
            if state == Some(Some('T')) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        anyhow::bail!("pid {pid} did not stop");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
struct Phases {
    detect_ms: f64,
    /// Copying the graph for the dominator solve (on the round's thread).
    #[serde(skip_serializing_if = "Option::is_none")]
    dominators_ms: Option<f64>,
    /// The solve itself, on its own thread, reported in the round it ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    dominators_solve_ms: Option<f64>,
    /// Time inside reads of target memory during the patch.
    reads_ms: f64,
    /// Patch wall time less reads: parsing, graph updates.
    parse_patch_ms: f64,
    round_ms: f64,
}

#[derive(Serialize)]
struct Round {
    round: u32,
    t: f64,
    /// Wall clock at the end of the round (Unix seconds).
    unix: f64,
    detect: crate::detect::DetectStats,
    patch: PatchStats,
    ms: Phases,
    bytes_read: u64,
    read_calls: u64,
    /// Reads refused as too large (torn fields).
    refused_reads: u64,
    objects: u64,
    watcher_cpu_s: f64,
    watcher_maxrss_mb: f64,
    graph_mb: f64,
    target_minflt: u64,
    target_cpu_ticks: u64,
    late_ms: f64,
    /// The dominator tree was updated this round, not solved in full.
    #[serde(skip_serializing_if = "Option::is_none")]
    dominators_update: Option<crate::incdom::Stats>,
}

pub fn main() -> Result<()> {
    let a = Args::parse();
    let src = Tracer::open(a.pid).context("open target")?;
    let rt = cpython::locate_runtime(&src)?;
    eprintln!("CPython {} in {}", rt.version, rt.module.name);
    let opts = DumpOptions::default();
    let counters = CounterReader::new(&src, &rt).ok();
    let mut det = Detector::new(a.detect, a.pid, counters)?;
    let mut log = match &a.log {
        Some(p) => Some(BufWriter::new(File::create(p)?)),
        None => None,
    };
    let mut frames = match &a.frames {
        Some(p) => Some(BufWriter::new(File::create(p)?)),
        None => None,
    };

    let workers = match a.workers {
        Some(n) => n,
        // One core stays with the target, one with this thread.
        None => std::thread::available_parallelism()
            .map(|n| n.get().saturating_sub(2))
            .unwrap_or(0)
            .min(8),
    };
    std::thread::scope(|sc| -> Result<()> {
        let pool = (workers > 0).then(|| crate::pool::Pool::new(sc, workers, &src, &rt, &opts));
        if workers > 0 {
            eprintln!("{workers} parse workers");
        }
        cpython::session(&src, &rt, &opts, |sess| {
            run(
                &a,
                &src,
                &rt,
                &opts,
                sess,
                &mut det,
                &mut log,
                &mut frames,
                pool.as_ref(),
            )
            .map_err(|e| heapspy_reader::Error::Unsupported(format!("{e:#}")))
        })?;
        Ok(())
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run(
    a: &Args,
    src: &Tracer,
    rt: &cpython::RuntimeLocation,
    opts: &DumpOptions,
    sess: &mut Session<'_, '_>,
    det: &mut Detector,
    log: &mut Option<BufWriter<File>>,
    frames: &mut Option<BufWriter<File>>,
    pool: Option<&crate::pool::Pool>,
) -> Result<()> {
    let start_cpu = rusage().0;
    // Baseline for the detector before the walk, so what changes during
    // the walk shows up in round 1.
    let t0 = Instant::now();
    det.start(src, src)?;
    let baseline_ms = t0.elapsed().as_secs_f64() * 1e3;
    src.invalidate();
    let b0 = src.bytes.load(Ordering::Relaxed);
    let t0 = Instant::now();
    let mut g = Graph::full_walk(sess, src, pool);
    g.mask = !a.no_mask;
    g.slice_filter = match a.slice_filter {
        Toggle::On => true,
        Toggle::Off => false,
        Toggle::Auto => matches!(a.detect, Detect::Uffdwp | Detect::Softdirty),
    };
    if std::env::var_os("HEAPSPY_WATCH_DEBUG").is_some() {
        g.slice_types = Some(FastMap::default());
        g.debug = true;
    }
    let offs = cpython::offsets_for(src, rt).ok();
    g.list_offsets = offs.as_ref().map(|o| (o.list_ob_item, o.list_allocated));
    g.long_offsets = offs.as_ref().map(|o| (o.long_tag, o.long_digits));
    g.str_offsets = offs.as_ref().map(|o| (o.str_length, o.str_state));
    g.unwatch_leaves();
    g.compact();
    trim();
    let mem_walk = memory_now();
    let walk = t0.elapsed();
    let walk_bytes = src.bytes.load(Ordering::Relaxed) - b0;
    let t0 = Instant::now();
    let mut d = dom::compute(&g);
    g.dom_reset();
    trim();
    let mem_dom = memory_now();
    let dom_ms = t0.elapsed().as_secs_f64() * 1e3;
    let edges = g.edge_count();
    eprintln!(
        "full walk done at {:.3}: {} objects, {} edges in {:.2} s, {:.0} MiB read; detector baseline {:.0} ms; \
         dominators {:.0} ms; graph {:.0} MiB",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0),
        g.live,
        edges,
        walk.as_secs_f64(),
        walk_bytes as f64 / 1048576.0,
        baseline_ms,
        dom_ms,
        g.heap_bytes() as f64 / 1048576.0
    );
    let full = json!({
        "objects": g.live, "edges": edges, "walk_s": walk.as_secs_f64(),
        "walk_bytes": walk_bytes, "baseline_ms": baseline_ms, "dominators_ms": dom_ms,
        "graph_mb": g.heap_bytes() as f64 / 1048576.0,
        "watcher_maxrss_mb": rusage().1 as f64 / 1048576.0,
    });
    let mut lay: Option<Layout> = None;
    let mut drift: FastMap<usize, i64> = FastMap::default();
    let mut server = match &a.serve {
        Some(addr) => Some(crate::serve::Server::bind(addr)?),
        None => None,
    };
    let fo = heapspy_reader::cpython::frame_offsets(src, rt).ok();
    let mut codes = FastMap::default();
    let mut last_frame = String::from("{}");
    let mut last_act = Activity::default();
    let want_frames = frames.is_some() || server.is_some();
    if want_frames {
        lay = Some(dom::layout(
            &g,
            &d,
            sess,
            a.frame_min_share,
            a.frame_max_nodes,
        ));
    }

    // HEAPSPY_WATCH_PROFILE=prefix (built with --features profile):
    // sample the watch loop and write prefix.svg and prefix.txt at the end.
    #[cfg(feature = "profile")]
    let prof = std::env::var("HEAPSPY_WATCH_PROFILE").ok().map(|p| {
        (
            p,
            pprof::ProfilerGuardBuilder::default()
                .frequency(997)
                .blocklist(&["libc", "libgcc", "pthread", "vdso"])
                .build()
                .expect("profiler"),
        )
    });
    let interval = Duration::from_secs_f64(a.interval);
    let begin = Instant::now();
    let watch_cpu0 = rusage().0;
    let (mut minflt, mut tcpu) = target_stat(a.pid);
    let mut next = begin + interval;
    let mut rounds: Vec<Round> = Vec::new();
    let mut dom_times = Vec::new();
    let mut graph_mb = 0.0;
    let mut job: Option<std::thread::JoinHandle<(DomResult, f64)>> = None;
    while a.duration == 0.0 || begin.elapsed().as_secs_f64() < a.duration {
        let now = Instant::now();
        // A server gets a slice every round even when rounds run late, so
        // the page stays responsive when the watcher cannot keep up.
        if next > now || server.is_some() {
            match server.as_mut() {
                Some(srv) => {
                    let mut ctx = crate::serve::Ctx {
                        g: &g,
                        d: &d,
                        act: &last_act,
                        frame: &last_frame,
                        src,
                        fo: fo.as_ref(),
                        runtime: rt.runtime_addr,
                        show_contents: a.show_contents,
                        min_share: a.frame_min_share,
                        max_nodes: a.frame_max_nodes,
                        codes: &mut codes,
                    };
                    srv.serve_until(next.max(now + Duration::from_millis(40)), sess, &mut ctx);
                }
                None => std::thread::sleep(next - now),
            }
        }
        let late = Instant::now().saturating_duration_since(next);
        next += interval;
        let r = round(a, src, sess, det, &mut g, pool)?;
        let mut rec = r.0;
        let act = r.1;
        rec.late_ms = late.as_secs_f64() * 1e3;
        rec.t = begin.elapsed().as_secs_f64();
        rec.unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        // Dominators: the copy is made here, the solve runs on its own
        // thread, and the result is used once it is done.
        if job.as_ref().is_some_and(|j| j.is_finished()) {
            let (res, solve_ms) = job.take().unwrap().join().expect("dominator thread");
            d = res;
            trim();
            rec.ms.dominators_solve_ms = Some(solve_ms);
            dom_times.push(solve_ms);
            if want_frames {
                lay = Some(dom::layout(
                    &g,
                    &d,
                    sess,
                    a.frame_min_share,
                    a.frame_max_nodes,
                ));
                drift.clear();
            }
        }
        let due = a.dominators_every > 0 && g.round % a.dominators_every == 0 && job.is_none();
        // Few changes since the tree in hand: update it in place of a
        // full solve (see `incdom`).
        let touched = g.dom_touched().filter(|_| due && a.incremental_dominators);
        if let Some(touched) = touched {
            let t = Instant::now();
            let (res, st) = dom::update(&g, &d, touched);
            d = res;
            g.dom_reset();
            let ms = t.elapsed().as_secs_f64() * 1e3;
            rec.ms.dominators_ms = Some(ms);
            rec.dominators_update = Some(st);
            dom_times.push(ms);
            if want_frames {
                lay = Some(dom::layout(
                    &g,
                    &d,
                    sess,
                    a.frame_min_share,
                    a.frame_max_nodes,
                ));
                drift.clear();
            }
        } else if due {
            let t = Instant::now();
            let p = dom::prepare(&g);
            g.dom_reset();
            rec.ms.dominators_ms = Some(t.elapsed().as_secs_f64() * 1e3);
            job = Some(std::thread::spawn(move || {
                let t = Instant::now();
                let r = p.solve();
                (r, t.elapsed().as_secs_f64() * 1e3)
            }));
        }
        let (cpu, rss) = rusage();
        rec.watcher_cpu_s = cpu - start_cpu;
        rec.watcher_maxrss_mb = rss as f64 / 1048576.0;
        if g.round % 64 == 0 {
            trim();
        }
        // Walks every node: only now and then (it was most of the CPU).
        if g.round % 256 == 1 {
            graph_mb = g.heap_bytes() as f64 / 1048576.0;
        }
        rec.graph_mb = graph_mb;
        let (mf, tc) = target_stat(a.pid);
        rec.target_minflt = mf - minflt;
        rec.target_cpu_ticks = tc - tcpu;
        (minflt, tcpu) = (mf, tc);
        if let Some(l) = lay.as_ref() {
            let nodes = l.frame(&g, &d, &act, &mut drift);
            let fr = json!({
                "round": rec.round, "t": rec.t, "dom_round": d.round,
                "objects": g.live, "dirty_pages": rec.detect.dirty_pages,
                "heap_pages": rec.detect.heap_pages, "bytes_read": rec.bytes_read,
                "reparsed": rec.patch.reparsed, "added": rec.patch.added,
                "freed": rec.patch.freed, "round_ms": rec.ms.round_ms,
                "detect": a.detect, "interval_s": a.interval,
                "watcher_cpu": rec.watcher_cpu_s, "nodes": nodes,
            });
            if let Some(f) = frames.as_mut() {
                serde_json::to_writer(&mut *f, &fr)?;
                writeln!(f)?;
            }
            last_frame = fr.to_string();
        }
        last_act = act;
        if let Some(f) = log.as_mut() {
            serde_json::to_writer(&mut *f, &rec)?;
            writeln!(f)?;
            f.flush()?;
        }
        eprintln!(
            "round {:>3}: dirty {:>7}/{:<7} pages, re-read {:>7}, +{} -{} objects, \
             {:>6.1} MiB read, {:>6.1} ms",
            rec.round,
            rec.detect.dirty_pages,
            rec.detect.heap_pages,
            rec.patch.reparsed,
            rec.patch.added,
            rec.patch.freed,
            rec.bytes_read as f64 / 1048576.0,
            rec.ms.round_ms
        );
        rounds.push(rec);
    }
    #[cfg(feature = "profile")]
    if let Some((path, guard)) = prof {
        crate::profile::write(&path, &guard)?;
    }
    if let Some(h) = &g.slice_types {
        let mut v: Vec<_> = h.iter().collect();
        v.sort_by_key(|(_, &n)| std::cmp::Reverse(n));
        for (t, n) in v.into_iter().take(12) {
            eprintln!(
                "slice-changed {n:>9}  {}",
                g.type_names.get(t).map(|s| s.as_str()).unwrap_or("?")
            );
        }
    }
    let watch_wall = begin.elapsed().as_secs_f64();
    let watch_cpu = rusage().0 - watch_cpu0;
    if let Some(f) = frames.as_mut() {
        f.flush()?;
    }

    let mem_rounds = memory_now();
    // The tree in hand must be the one the touched slots are relative to.
    if let Some(j) = job.take() {
        d = j.join().expect("dominator thread").0;
    }
    // One last update of the tree in hand, checked against a full solve.
    let inc_check = g
        .dom_touched()
        .filter(|_| a.incremental_dominators)
        .map(|touched| {
            let t = Instant::now();
            let (res, st) = dom::update(&g, &d, touched);
            (res, st, t.elapsed().as_secs_f64() * 1e3, touched.len())
        });
    let t = Instant::now();
    let p = dom::prepare(&g);
    let prep_ms = t.elapsed().as_secs_f64() * 1e3;
    d = p.solve();
    let dom_end_ms = t.elapsed().as_secs_f64() * 1e3;
    dom_times.push(dom_end_ms);
    let inc_check = inc_check.map(|(res, st, ms, touched)| {
        json!({"ms": ms, "touched": touched, "stats": st,
               "differs_from_full_solve": dom::differing(&res, &d)})
    });

    let verify = if a.verify {
        Some(verify(a, src, rt, opts, sess, det, &mut g, pool)?)
    } else {
        None
    };
    let _ = d;

    let summary = json!({
        "pid": a.pid, "detect": a.detect, "interval_s": a.interval, "mask": !a.no_mask,
        "full_walk": full,
        "refused_reads_total": src.refused.load(Ordering::Relaxed),
        "rounds": rounds.len(),
        "watch_wall_s": watch_wall,
        "watch_cpu_s": watch_cpu,
        "watch_cpu_share": watch_cpu / watch_wall,
        "watcher_maxrss_mb": rusage().1 as f64 / 1048576.0,
        "graph_mb": g.heap_bytes() as f64 / 1048576.0,
        "dominators_ms": dom_times,
        "dominators_end": {"prepare_ms": prep_ms, "total_ms": dom_end_ms, "objects": g.live},
        "dominators_update_end": inc_check,
        "memory": {"after_walk": mem_walk, "after_first_dominators": mem_dom, "after_rounds": mem_rounds,
                   "end": memory_now(), "graph": g.memory()},
        "per_round": summarize(&rounds),
        "verify": verify,
    });
    let text = serde_json::to_string_pretty(&summary)?;
    match &a.summary {
        Some(p) => std::fs::write(p, &text)?,
        None => println!("{text}"),
    }
    Ok(())
}

fn round(
    a: &Args,
    src: &Tracer,
    sess: &mut Session<'_, '_>,
    det: &mut Detector,
    g: &mut Graph,
    pool: Option<&crate::pool::Pool>,
) -> Result<(Round, Activity)> {
    let t = Instant::now();
    let (b0, c0, r0) = (
        src.bytes.load(Ordering::Relaxed),
        src.calls.load(Ordering::Relaxed),
        src.refused.load(Ordering::Relaxed),
    );
    src.invalidate();
    let ch = {
        let gr: &Graph = g;
        let masker = |p: u64, w: &mut [u64]| gr.mask_words(p, w);
        let mask: crate::detect::Mask<'_> = if gr.mask { Some(&masker) } else { None };
        det.changes(src, src, mask)?
    };
    let detect_ms = t.elapsed().as_secs_f64() * 1e3;
    let forced = if a.detect == Detect::Pooldiff {
        let mut f = g.containers();
        f.extend(g.in_pools(&ch.pools));
        f
    } else {
        Vec::new()
    };
    let n1 = src.nanos.load(Ordering::Relaxed);
    let tp = Instant::now();
    let mut act = Activity::default();
    let st = g.patch(
        sess,
        src,
        &ch.dirty_pages,
        &ch.given,
        &forced,
        &mut act,
        pool,
    );
    let patch_ms = tp.elapsed().as_secs_f64() * 1e3;
    let reads_ms = (src.nanos.load(Ordering::Relaxed) - n1) as f64 / 1e6;
    Ok((
        Round {
            round: g.round,
            t: 0.0,
            unix: 0.0,
            detect: ch.stats,
            patch: st,
            ms: Phases {
                detect_ms,
                reads_ms,
                parse_patch_ms: patch_ms - reads_ms,
                dominators_ms: None,
                dominators_solve_ms: None,
                round_ms: t.elapsed().as_secs_f64() * 1e3,
            },
            bytes_read: src.bytes.load(Ordering::Relaxed) - b0,
            read_calls: src.calls.load(Ordering::Relaxed) - c0,
            refused_reads: src.refused.load(Ordering::Relaxed) - r0,
            objects: g.live,
            watcher_cpu_s: 0.0,
            watcher_maxrss_mb: 0.0,
            graph_mb: 0.0,
            target_minflt: 0,
            target_cpu_ticks: 0,
            late_ms: 0.0,
            dominators_update: None,
        },
        act,
    ))
}

fn summarize(rounds: &[Round]) -> serde_json::Value {
    // Round 1 also catches up on what changed during the full walk.
    let rs: Vec<&Round> = rounds.iter().skip(1).collect();
    if rs.is_empty() {
        return json!(null);
    }
    let stat = |f: &dyn Fn(&Round) -> f64| {
        let mut v: Vec<f64> = rs.iter().map(|r| f(r)).collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mean = v.iter().sum::<f64>() / v.len() as f64;
        json!({"mean": mean, "p50": v[v.len() / 2], "max": v[v.len() - 1]})
    };
    json!({
        "dirty_share": stat(&|r| r.detect.dirty_pages as f64 / r.detect.heap_pages.max(1) as f64),
        "dirty_pages": stat(&|r| r.detect.dirty_pages as f64),
        "heap_pages": stat(&|r| r.detect.heap_pages as f64),
        "pools_changed": stat(&|r| r.detect.pools_changed as f64),
        "reparsed": stat(&|r| r.patch.reparsed as f64),
        "refcount_only_pages": stat(&|r| r.patch.refcount_only_pages as f64),
        "candidates": stat(&|r| r.patch.candidates as f64),
        "added": stat(&|r| r.patch.added as f64),
        "freed": stat(&|r| r.patch.freed as f64),
        "bytes_read_mb": stat(&|r| r.bytes_read as f64 / 1048576.0),
        "read_calls": stat(&|r| r.read_calls as f64),
        "detect_ms": stat(&|r| r.ms.detect_ms),
        "reads_ms": stat(&|r| r.ms.reads_ms),
        "parse_patch_ms": stat(&|r| r.ms.parse_patch_ms),
        "round_ms": stat(&|r| r.ms.round_ms),
        "late_ms": stat(&|r| r.late_ms),
        "target_minflt": stat(&|r| r.target_minflt as f64),
        "first_round": {
            "reparsed": rounds[0].patch.reparsed, "added": rounds[0].patch.added,
            "freed": rounds[0].patch.freed, "round_ms": rounds[0].ms.round_ms,
        },
    })
}

/// Stop the target, bring the incremental graph up to date, take a fresh
/// full walk and compare the two. Resumes the target before returning.
#[allow(clippy::too_many_arguments)]
fn verify(
    a: &Args,
    src: &Tracer,
    rt: &cpython::RuntimeLocation,
    opts: &DumpOptions,
    sess: &mut Session<'_, '_>,
    det: &mut Detector,
    g: &mut Graph,
    pool: Option<&crate::pool::Pool>,
) -> Result<serde_json::Value> {
    stop(a.pid, libc::SIGSTOP)?;
    let res = (|| -> Result<serde_json::Value> {
        let (r, _) = round(a, src, sess, det, g, pool)?;
        let before_sweep = g.live;
        let swept = g.sweep_all();
        src.invalidate();
        let t = Instant::now();
        let f = cpython::session(src, rt, opts, |s2| Ok(Graph::full_walk(s2, src, pool)))?;
        let fresh_s = t.elapsed().as_secs_f64();
        let mut v = compare(g, &f, before_sweep, swept, fresh_s, r.ms.round_ms);
        // What the objects only the incremental graph has look like now.
        let fa: FastSet<u64> = f.map.keys().copied().collect();
        let sample: Vec<_> = g
            .nodes
            .iter()
            .filter(|n| n.live && !fa.contains(&n.addr))
            .take(12)
            .map(|n| {
                use heapspy_reader::MemorySourceExt;
                json!({
                    "addr": n.addr, "type": g.type_name(n.type_id), "tracked": n.tracked,
                    "indeg": n.indeg, "root": g.is_root(g.map[&n.addr]),
                    "refcnt": src.read_u64(n.addr).ok(),
                    "type_now": src.read_u64(n.addr + 8).ok(), "type_was": n.type_addr,
                    "gc_next": src.read_u64(n.addr - 16).ok(),
                })
            })
            .collect();
        v["only_incremental_sample"] = json!(sample);
        Ok(v)
    })();
    stop(a.pid, libc::SIGCONT)?;
    res
}

fn compare(
    g: &Graph,
    f: &Graph,
    before_sweep: u64,
    swept: u64,
    fresh_s: f64,
    catchup_ms: f64,
) -> serde_json::Value {
    let addrs =
        |x: &Graph| -> FastSet<u64> { x.nodes.iter().filter(|n| n.live).map(|n| n.addr).collect() };
    let (ga, fa) = (addrs(g), addrs(f));
    let only_inc: Vec<u64> = ga.difference(&fa).copied().collect();
    let only_fresh: Vec<u64> = fa.difference(&ga).copied().collect();
    let by_type = |x: &Graph, only: &[u64]| -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for a in only {
            let n = &x.nodes[x.map[a] as usize];
            *m.entry(x.type_name(n.type_id).to_string()).or_insert(0) += 1;
        }
        m
    };
    let counts = |x: &Graph| -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for n in x.nodes.iter().filter(|n| n.live) {
            *m.entry(x.type_name(n.type_id).to_string()).or_insert(0) += 1;
        }
        m
    };
    let (gc, fc) = (counts(g), counts(f));
    let mut type_diffs = BTreeMap::new();
    for k in gc.keys().chain(fc.keys()) {
        let (x, y) = (
            gc.get(k).copied().unwrap_or(0),
            fc.get(k).copied().unwrap_or(0),
        );
        if x != y {
            type_diffs.insert(k.clone(), json!({"incremental": x, "fresh": y}));
        }
    }
    let edges = |x: &Graph| -> FastSet<(u64, u64)> {
        let mut s = FastSet::default();
        for n in x.nodes.iter().filter(|n| n.live) {
            for &t in n.edges.iter() {
                s.insert((n.addr, x.nodes[t as usize].addr));
            }
        }
        s
    };
    let (ge, fe) = (edges(g), edges(f));
    let common: FastSet<u64> = ga.intersection(&fa).copied().collect();
    let e_only_inc = ge
        .difference(&fe)
        .filter(|(s, t)| common.contains(s) && common.contains(t))
        .count();
    let e_only_fresh = fe
        .difference(&ge)
        .filter(|(s, t)| common.contains(s) && common.contains(t))
        .count();
    let size_diff = common
        .iter()
        .filter(|a| g.nodes[g.map[*a] as usize].size != f.nodes[f.map[*a] as usize].size)
        .count();
    // In-degrees are bookkeeping of the incremental graph (they decide
    // what is dropped as unreachable and what hangs off the root in the
    // dominator tree): compare them too.
    let mut indeg_diff = 0u64;
    let mut indeg_sample: Vec<serde_json::Value> = Vec::new();
    for a in &common {
        let (gn, fnode) = (&g.nodes[g.map[a] as usize], &f.nodes[f.map[a] as usize]);
        if gn.indeg != fnode.indeg {
            indeg_diff += 1;
            if indeg_sample.len() < 12 {
                indeg_sample.push(
                    json!({"type": g.type_name(gn.type_id), "incremental": gn.indeg,
                    "fresh": fnode.indeg, "tracked": gn.tracked, "leafy": gn.leafy}),
                );
            }
        }
    }
    // Who refers to the first few of those, in each graph (type: edges).
    let indeg_referrers: Vec<serde_json::Value> = common
        .iter()
        .filter(|a| g.nodes[g.map[*a] as usize].indeg != f.nodes[f.map[*a] as usize].indeg)
        .take(4)
        .map(|a| {
            let refs = |x: &Graph| {
                let s = x.map[a];
                let mut m: std::collections::BTreeMap<String, u32> = Default::default();
                for n in x.nodes.iter().filter(|n| n.live) {
                    let k = n.edges.iter().filter(|&&e| e == s).count() as u32;
                    if k > 0 {
                        *m.entry(x.type_name(n.type_id).to_string()).or_default() += k;
                    }
                }
                (m, x.is_root(s))
            };
            let (gi, fi) = (refs(g), refs(f));
            json!({"incremental": gi.0, "incremental_root": gi.1, "fresh": fi.0, "fresh_root": fi.1})
        })
        .collect();
    let (gd, fd): (DomResult, DomResult) = (dom::compute(g), dom::compute(f));
    let (gt, ft) = (dom::top_holders(g, &gd, 20), dom::top_holders(f, &fd, 20));
    let fset: FastMap<u64, u64> = ft.iter().map(|h| (h.addr, h.retained)).collect();
    let overlap = gt.iter().filter(|h| fset.contains_key(&h.addr)).count();
    let max_rel = gt
        .iter()
        .filter_map(|h| {
            fset.get(&h.addr)
                .map(|&r| (h.retained as f64 - r as f64).abs() / r.max(1) as f64)
        })
        .fold(0.0, f64::max);
    // Who holds what one side misses, to tell the causes apart.
    let only_f: FastSet<u64> = only_fresh.iter().copied().collect();
    let mut referrers: BTreeMap<u64, (String, usize, usize, u64)> = BTreeMap::new();
    for n in f.nodes.iter().filter(|n| n.live) {
        for &t in n.edges.iter() {
            if only_f.contains(&f.nodes[t as usize].addr) && g.map.contains_key(&n.addr) {
                let inc = g.map.get(&n.addr).map(|&s| g.nodes[s as usize].edges.len());
                let e = referrers.entry(n.addr).or_insert((
                    f.type_name(n.type_id).to_string(),
                    n.edges.len(),
                    inc.unwrap_or(usize::MAX),
                    0,
                ));
                e.3 += 1;
            }
        }
    }
    let referrers: Vec<_> = referrers
        .into_iter()
        .take(10)
        .map(|(a, (t, fe, ie, k))| {
            let (mut dead, mut not_fresh) = (0, 0);
            if let Some(&s) = g.map.get(&a) {
                for &e in g.nodes[s as usize].edges.iter() {
                    let n = &g.nodes[e as usize];
                    if !n.live {
                        dead += 1;
                    } else if !fa.contains(&n.addr) {
                        not_fresh += 1;
                    }
                }
            }
            json!({"addr": a, "type": t, "fresh_edges": fe,
                   "incremental_edges_to_dead": dead,
                   "incremental_edges_to_not_fresh": not_fresh,
                   "incremental_edges": if ie == usize::MAX { None } else { Some(ie) },
                   "missing_targets": k})
        })
        .collect();
    json!({
        "only_fresh_referrers": referrers,
        "catchup_round_ms": catchup_ms,
        "fresh_walk_s": fresh_s,
        "incremental_objects_before_sweep": before_sweep,
        "swept_unreachable": swept,
        "incremental_objects": g.live,
        "fresh_objects": f.live,
        "only_incremental": only_inc.len(),
        "only_fresh": only_fresh.len(),
        "only_incremental_by_type": by_type(g, &only_inc),
        "only_fresh_by_type": by_type(f, &only_fresh),
        "type_count_diffs": type_diffs,
        "incremental_edges": ge.len(),
        "fresh_edges": fe.len(),
        "edges_only_incremental_between_common": e_only_inc,
        "edges_only_fresh_between_common": e_only_fresh,
        "common_objects_size_differs": size_diff,
        "common_objects_indegree_differs": indeg_diff,
        "indegree_sample": indeg_sample,
        "indegree_referrers": indeg_referrers,
        "top20_overlap": overlap,
        "top20_max_relative_retained_diff": max_rel,
        "top_incremental": gt.iter().take(10).collect::<Vec<_>>(),
        "top_fresh": ft.iter().take(10).collect::<Vec<_>>(),
    })
}
