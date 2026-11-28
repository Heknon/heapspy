# Proof of concept: a realtime heap watcher

Question: after one full walk of a running CPython process, how cheaply can
heapspy keep the object graph up to date by re-reading only what changed,
and what does that cost the target?

This is a proof of concept on branch `poc/realtime-watch`. It changes no
existing behaviour. The code is in `crates/heapspy-watch` (binary
`heapspy-watch`) and `examples/realtime-watch/` (workload, experiment driver,
table generator, video renderer). The numbers below are raw measurements from
one sandbox VM, not verdicts.

Two recordings are in this directory:

- `poc-realtime-watch.mp4`: 60 s of a live 1 GB CPython process (13.6M
  objects) as the watcher saw it, drawn from its real rounds
  (`examples/realtime-watch/render.py`): the top of the dominator tree,
  with what each round re-read (yellow), added (green) and freed (red). The
  `LEAK` list grows; a batch job appears as `BATCH` and is dropped every
  12 s. Played at 0.78× so 47 s of rounds fill 60 s.
- `poc-live-view.mp4`: the interactive view (`heapspy-watch --serve`) on a
  live 1 GB process, driven by a script: inspect `CACHE`, `SESSIONS` and
  `LEAK`, zoom into what `LEAK` holds, open a leaked record and its `blob`
  string (95k referrers: one interned string shared by every record), back
  to the whole heap.

### The interactive live view

`heapspy-watch --pid N --detect uffdwp --serve 127.0.0.1:8377` serves a
single page (`crates/heapspy-watch/src/ui.html`, no dependencies) from the
watch loop itself, between rounds, so requests see the graph without locks.
It shows the top of the dominator tree, animated round by round; click an
object to inspect it, double-click to zoom into what it holds, breadcrumbs to
go back. The inspector reads the object *now*: fields with their labels
(`.attr`, `['key']`, `[3]`), referrers and under which label they hold it,
the dominator path from a root, what it keeps alive by type, when the
watcher first saw it and how often its edges changed. Values of str, int
and float objects are shown only with `--show-contents`. A side panel shows
each thread's Python stack (function, line, and the opcode byte the frame is
at), read live: the hook for showing executed opcodes later. The API is
listed in `crates/heapspy-watch/src/serve.rs`.


## Environment and what it allows

| | |
|---|---|
| machine | cloud sandbox VM (Firecracker), 4 vCPU Intel Xeon @ 2.1 GHz, 15 GiB RAM, no swap |
| kernel | Linux 6.18.44, running as root (no Yama: `/proc/sys/kernel/yama` absent) |
| toolchain | rustc 1.97.0; CPython 3.13.18 (`/usr/local/bin/python3`, GIL build) |
| reading another process | works: `process_vm_readv` and `/proc/<pid>/mem` |
| soft-dirty bits | **not available**: `CONFIG_MEM_SOFT_DIRTY` is off in this kernel. Writing `4` to `clear_refs` is accepted, but bit 55 of `pagemap` is never set, not even on pages a process has never cleared |
| idle-page tracking | not available (`CONFIG_IDLE_PAGE_TRACKING` off) |
| userfaultfd async write-protect + `PAGEMAP_SCAN` | **works**: built in (`CONFIG_USERFAULTFD`, `PTE_MARKER_UFFD_WP`, kernel ≥ 6.7). Registration has to happen inside the target (a few lines of Python, `uffd_agent.py`); reading which pages were written, and re-arming, works from another process through `/proc/<pid>/pagemap`. Checked first with a 64-page test (16 written → 16 reported, re-armed → 0, 8 written → 8) |
| hardware counters | not available: `perf_event_open` for cycles returns `ENOENT` (no PMU in the guest); the `perf` tool is not installed. Software events (task clock, page faults) work |

So the soft-dirty path is written (`--detect softdirty`) and refuses to run
here with an explanation. Three other detectors were measured:

- **`uffdwp`**: the kernel tracks writes. A helper in the target registers
  its anonymous memory once for userfaultfd *asynchronous* write-protect
  (`UFFD_FEATURE_WP_ASYNC`): the kernel resolves the write fault itself and
  marks the page written, with no round trip to user space. Each round the
  watcher asks `PAGEMAP_SCAN` for the written pages and write-protects them
  again in the same call. This feature was added to Linux to emulate
  Windows' `GetWriteWatch`, which is the same model (see the platform notes
  below). It sees every write, including CPython's reference-count writes.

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
   Before that, each page reported written is read once and hashed with
   the words the graph does not depend on masked out: the reference count
   of every object in it, and the GC links in front of every GC object
   (only "tracked or not" is kept). If that hash did not change, nothing on
   the page is re-read. CPython writes reference counts even when it only
   reads an object, and a collection rewrites GC links, so this removes
   most written pages (see the results).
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

## What next: algorithmic milestones

Researched after the measurements above (sources at the end of each item).
Ranked by expected effect on this tool; "measured" means seen in this POC,
"[inf]" means an inference not yet measured.

1. **Change detection everywhere, the same way.** The detector that made
   rounds cheap here is the kernel tracking writes for pages a helper in the
   target registered. Every platform has a version of that, none from the
   outside alone:
   - Linux 6.7+: userfaultfd async write-protect + `PAGEMAP_SCAN`
     (measured here); soft-dirty where compiled in.
     [man PAGEMAP_SCAN](https://man7.org/linux/man-pages/man2/pagemap_scan.2const.html),
     [pagemap docs](https://docs.kernel.org/admin-guide/mm/pagemap.html).
   - Windows: no external dirty-page API. `GetWriteWatch` works in-process
     on memory allocated with `MEM_WRITE_WATCH`
     ([docs](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-getwritewatch)).
     A helper installs `PyObject_SetArenaAllocator`
     ([docs](https://docs.python.org/3/c-api/memory.html#customize-pymalloc-arena-allocator))
     so pymalloc arenas are allocated with `MEM_WRITE_WATCH`, calls
     `GetWriteWatch(WRITE_WATCH_FLAG_RESET)` each round and publishes the
     bitmap in shared memory. Objects over 512 bytes and large item arrays
     come from the raw allocator, so it also needs a `PyMem_SetAllocator`
     wrapper backed by a write-watched heap; arenas made before the helper
     loads fall back to page hashing [inf].
   - macOS: `mach_vm_page_range_query` reports dirty relative to the pager
     with no reset, so it cannot give deltas; an in-process `mprotect` (or
     Mach exception) barrier on the arenas can, as GCs do [inf].
   - Prior art: Boehm GC's "virtual dirty bit" back ends (mprotect,
     soft-dirty, `GetWriteWatch`) in
     [os_dep.c](https://github.com/ivmai/bdwgc/blob/master/os_dep.c).
2. **Object-level deltas instead of page-level re-parsing.** Today a really
   changed page re-reads every object on it (~50) in full; a dict of a
   million entries is re-read whole when one entry changes. Keep each
   object's parsed pointer slots and re-read only the dirty byte ranges:
   for a dict, entries `[old dk_nentries, new dk_nentries)` plus dirty pages
   of the entries array (a new `ma_keys` means a resize: read it all); for a
   list, the dirty pages of `ob_item`. Work per round becomes proportional
   to changed pointer slots, and the output is a stream of edge insertions
   and deletions, which item 4 needs [inf, from CPython's layouts].
3. **Dominators on a reduced graph.** A node with one predecessor is
   dominated by it, and heaps are mostly tree-shaped, so contracting
   in-degree-1 chains before solving could shrink 13.6M nodes several-fold;
   use Semi-NCA (LLVM moved to it for speed). Keep retained sizes in an
   Euler tour with a Fenwick tree so a size change costs O(log n) instead of
   a re-aggregation. Measured cost today: 2.1–2.8 s per solve at 13.6M
   objects. [inf; measure the in-degree-1 share first]
   [LLVM dominator talk](https://llvm.org/devmtg/2017-10/slides/Kuderski-Dominator_Trees.pdf).
4. **Dynamic dominators.** Update the tree from the edge deltas of item 2
   instead of recomputing: depth-based search for insertions and a cheap
   test that most deletions do not change dominators
   ([Georgiadis, Italiano, Laura, Santaroni](https://arxiv.org/abs/1604.02711)),
   with a recompute when a round's affected set is large. LLVM's DomTree
   uses this in production, and its incremental results are identical to
   recomputation. Their benchmarks are on graphs far smaller than 27M
   edges, so this needs measuring here.
5. **Consistent snapshots with millisecond pauses.** The write tracking also
   gives live-migration-style pre-copy: walk while the target runs, re-read
   dirty pages until the set stops shrinking (about 1% of pages here), then
   stop the target only to read the last dirty set. Today's stopped dump of
   this heap pauses it 25–43 s. On Windows, `PssCaptureSnapshot` with
   `PSS_CAPTURE_VA_CLONE` gives a copy-on-write clone to walk instead
   ([docs](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ne-processsnapshot-pss_capture_flags));
   on Linux, an injected `fork()` does the same
   ([CRIU iterative migration](https://criu.org/Iterative_migration)).
6. **Interpreter change logs where available.** `PyRefTracer` (3.13+)
   reports every object created and destroyed
   ([docs](https://docs.python.org/3/c-api/profiling.html)): an exact
   allocation log, with a per-object cost to measure. Dict watchers
   (3.12+) fire only for dicts watched one by one; `ma_version_tag` is
   gone in 3.14 ([PEP 699](https://peps.python.org/pep-0699/)). The young
   GC generation lists recently tracked containers and can be read from
   outside, as a hint only.
7. **Sampled sizes with error bars while the exact tree catches up.** Byte
   sampling as in [tcmalloc](https://github.com/google/tcmalloc/blob/master/docs/sampling.md)
   gives unbiased retained-size estimates (error ~1/√k) for the large
   holders the view ranks, so the view can show "±x%" between exact solves.

What the measurements say about where the remaining time goes: on a mostly
cold heap, the page-level detector and the mask leave rounds dominated by
re-parsing whole objects on changed pages (item 2) and by dominator solves
(items 3–4); on a hot heap, where most of the 1M records are touched every
second, any page-level scheme re-reads most of the heap each round, and only
object-level deltas (item 2) or interpreter logs (item 6) change that.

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
