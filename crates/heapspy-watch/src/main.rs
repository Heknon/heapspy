//! Proof of concept: a realtime heap watcher for CPython.
//!
//! One full walk builds an in-memory object graph; every round after it
//! re-reads only what changed (see `detect`), patches edges, records added
//! and freed objects, and logs what each phase cost. Dominators and
//! retained sizes are computed from the cached graph on demand. See
//! `docs/poc-realtime-watch.md`.

#[cfg(target_os = "linux")]
mod detect;
#[cfg(target_os = "linux")]
mod dom;
#[cfg(target_os = "linux")]
mod graph;
#[cfg(target_os = "linux")]
mod incdom;
#[cfg(target_os = "linux")]
mod par;
#[cfg(target_os = "linux")]
mod pool;
#[cfg(all(target_os = "linux", feature = "profile"))]
mod profile;
#[cfg(target_os = "linux")]
mod serve;
#[cfg(target_os = "linux")]
mod source;
#[cfg(target_os = "linux")]
mod watch;

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = watch::main() {
        eprintln!("heapspy-watch: {e:#}");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("heapspy-watch: only implemented on Linux");
        std::process::exit(1);
    }
}
