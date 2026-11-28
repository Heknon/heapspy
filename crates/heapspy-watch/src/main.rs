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

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    // Freed memory goes back to the system at once (the default waits,
    // which kept the full walk's temporaries resident for seconds).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: sets an allocator option; no allocation depends on it.
    unsafe {
        // `mi_option_purge_delay` (15 in mimalloc.h, v2 and v3), which
        // the bindings do not name.
        libmimalloc_sys::mi_option_set(15, 0);
    }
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
