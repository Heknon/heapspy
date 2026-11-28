# Proof of concept: a realtime heap watcher

Question: after one full walk of a running CPython process, how cheaply can
heapspy keep the object graph up to date by re-reading only what changed,
and what does that cost the target?

This is a proof of concept on branch `poc/realtime-watch`. It changes no
existing behaviour. The code is in `crates/heapspy-watch` (binary
`heapspy-watch`) and `examples/realtime-watch/` (workload, experiment driver,
table generator, video renderer). The numbers below are raw measurements from
one sandbox VM, not verdicts.

<!-- VIDEO -->

## Environment and what it allows

| | |
|---|---|
| machine | cloud sandbox VM (Firecracker), 4 vCPU Intel Xeon @ 2.1 GHz, 15 GiB RAM, no swap |
| kernel | Linux 6.18.44, running as root (no Yama: `/proc/sys/kernel/yama` absent) |
| toolchain | rustc 1.97.0; CPython 3.13.18 (`/usr/local/bin/python3`, GIL build) |
| reading another process | works: `process_vm_readv` and `/proc/<pid>/mem` |
| soft-dirty bits | **not available**: `CONFIG_MEM_SOFT_DIRTY` is off in this kernel. Writing `4` to `clear_refs` is accepted, but bit 55 of `pagemap` is never set, not even on pages a process has never cleared |
| idle-page tracking | not available (`CONFIG_IDLE_PAGE_TRACKING` off) |
| userfaultfd write-protect | built in (`CONFIG_USERFAULTFD`, `PTE_MARKER_UFFD_WP`), but it must be registered from inside the target, so not usable from outside |
| hardware counters | not available: `perf_event_open` for cycles returns `ENOENT` (no PMU in the guest); the `perf` tool is not installed. Software events (task clock, page faults) work |

So the soft-dirty path is written (`--detect softdirty`) and refuses to run
here with an explanation; its cost on real hardware is not measured. Two
fallbacks were measured instead:

- **`pagehash`**: read every present heap page each round and compare a
  64-bit hash per page with the previous round's. It finds exactly the pages
  whose *content* changed, at the price of reading the whole heap per round.
  A page written back to the same bytes (a reference count taken and dropped
  between two scans) is not seen, so its dirty share is a lower bound of
  what soft-dirty would report.
- **`pooldiff`** (the fallback the task named): diff pymalloc pool headers
  (`count`, `freeblock`, `nextoffset`) to find pools where blocks were
  allocated or freed, re-read the objects in those pools, and re-read every
  container (GC-aware object) in the graph every round.

## How the watcher works

1. **Full walk.** `heapspy_reader::cpython::Session` (new, see below) walks
   the GC lists and the roots exactly the way `heapspy dump` does, but hands
   each parsed object back instead of writing a snapshot. The watcher keeps
   the graph in memory: per object its address, type, size, edges (as slot
   numbers) and in-degree. While parsing, the memory source logs which
   ranges each parse read; the pages of the object's own memory and of its
   larger reads (item arrays, dict tables) become its *footprint*, kept in a
   page → objects index.
2. **Each round.** The detector names changed pages (or pools). The objects
   whose footprint touches them are re-read: if the header no longer looks
   live (zero refcount, free-list link, other type), the object is freed;
   otherwise it is parsed again and its edges are diffed and patched. Edge
   targets the graph does not know are new objects and are parsed in turn,
   as are new roots (frames, thread state). Untracked objects nothing points
   at any more are dropped, the way a dump only emits untracked objects it
   reaches. Pages that disappeared (pymalloc unmapping an empty arena) count
   as changed.
3. **Dominators** run on demand from the cached graph with the analyzer's
   Lengauer–Tarjan code (`heapspy_analyzer::dominators`, made public). The
   graph is copied into CSR form on the round's thread and solved on another
   thread, so rounds keep going.
4. **Verification** (`--verify`): `SIGSTOP` the target, run one catch-up
   round, take a fresh full walk, compare, `SIGCONT`.

Things found while making the incremental graph match a fresh walk, kept in
the code:

- Reading a running target tears fields. A list caught mid-`extend` or
  mid-free reported `allocated` as garbage, and the walker then asked for a
  2 GiB item array; the first version read 324 GB during one full walk. The
  watcher's memory source now refuses single reads over 256 MiB, and a parse
  that comes back partial or over 1 GiB is kept for the next round instead
  of applied.
- An edge read mid-update can point at junk that parses as an object with a
  nonsense type. New objects must have a live-looking header and a type
  name that looks like one; if a target fails, its referrer is re-read next
  round (twice at most), because the target may only have been half-built.
- A static type reached through an edge has words in front of it that look
  like a GC header. New objects therefore go through the same checks a dump
  applies to untracked targets (`Session::parse_checked`).
- Slots are never reused: a referrer that has not been re-read yet may still
  hold an edge to a freed slot.

### Changes outside the new crate

All additive; `heapspy dump` output is unchanged (checked below).

- `heapspy-reader`: an opt-in capture mode on the walker and a public
  `cpython::Session` / `cpython::session()` API (parse one object, list GC
  objects, read roots, look up a dict key). `CounterReader::pools()` lists
  pymalloc pool headers; the arena-table code it shares with the counters
  moved into a helper.
- `heapspy-analyzer`: `pub mod dominators` (was private).

<!-- RESULTS -->

## Caveats

- **Sandbox, not real hardware.** One 4-vCPU VM, shared with other tenants:
  messages/s with nothing attached varied by ±10–20% between windows of the
  same run, which is about the size of the effects measured. The workload
  was pinned to CPU 0 and heapspy to CPU 1 (`taskset`); "off" is the mean of
  a window before and after the watcher ran. No hardware counters, so no
  cycles/instructions or cache-miss numbers.
- **No soft-dirty here.** The design point the task had in mind (kernel
  tells us which pages were written) could not be measured. `pagehash` pays
  a full read of the heap per round instead; with soft-dirty that cost would
  be a `pagemap` read (8 bytes per page: about 2 MiB for a 1 GiB heap) plus
  the re-reads. `pagehash` also undercounts: it sees content changes only,
  so its dirty share is a lower bound of soft-dirty's (CPython writes
  reference counts even on reads; a count raised and lowered between two
  scans leaves the page unchanged here but soft-dirty).
- **clear_refs costs the target.** With soft-dirty, writing `4` to
  `clear_refs` write-protects every page of the target; its next write to
  each page takes a minor fault. That cost is per round and per written page
  and is not measured here (the minor-fault columns above are for `pagehash`
  and `pooldiff`, which do not write to the target's page tables).
- **Torn reads.** The target runs during every read. A round's view is
  never a consistent snapshot: objects are read at slightly different times,
  and a field read mid-update can be garbage. The watcher defends against
  the failure modes it met (see "How the watcher works") and corrects itself
  on later rounds, but a graph read at one instant can be off in ways the
  stopped comparisons above do not show. The comparisons stop the target
  and run one catch-up round first.
- **The footprint is a heuristic.** An object is re-read when a page its
  last parse read changes, counting only its own memory and reads of 24
  bytes or more. A change elsewhere that matters to the parse (a key's text
  in another object, a type object's fields) is not tracked. Type objects
  and str labels are cached for the life of the session.
- **Objects the GC holds but nothing reaches.** A dump lists every object on
  the GC lists; the watcher finds new objects only through edges and roots,
  so a cycle created and dropped between two rounds is missed until the
  collector frees it (it never was reachable). Dropped untracked objects
  are found through in-degree, not a full reachability pass.
- **Memory.** The graph keeps roughly 100 bytes per object plus the
  footprint index; the full walk peaks well above that. Slots of freed
  objects are not reused.
- **Workload.** One synthetic workload; real programs differ in how much of
  the heap they touch per second, which is what decides the cost.
