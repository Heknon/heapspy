# Proof of concept: a realtime heap watcher

Question: after one full walk of a running CPython process, how cheaply can
heapspy keep the object graph up to date by re-reading only what changed,
and what does that cost the target?

This is a proof of concept on branch `poc/realtime-watch`. It changes no
existing behaviour. The code is in `crates/heapspy-watch` (binary
`heapspy-watch`) and `examples/realtime-watch/` (workload, experiment driver,
table generator, video renderer). The numbers below are raw measurements from
one sandbox VM, not verdicts.

**In short** (1 GiB CPython heap, 13.6M objects): today's stopped dump
pauses the process 25–43 s. The watcher walks it once while it runs
(~35 s), then keeps the graph current in **38–45 ms per round** on a mostly
cold heap with kernel write tracking (7% of a core at 1 s rounds, 18% at
0.25 s), matching a fresh walk of the stopped process to within one object.
Without kernel help, hashing every page costs ~450 ms per round. When most
of the heap changes every second (the hot workload), a round cost ~14 s on
one thread; parallel phases (`--workers 3`) brought it to ~6 s, and
re-reading only the pointers that moved, without parsing the object again,
to ~1.0–1.2 s (results section 6); batched lookups, reused page buffers
and pointer masks in the page index to **~0.5 s** (section 7; 3.8 s on one
thread). The watcher then keeps up with that workload, at a price to the
target that grows with the round rate: at two rounds a second, ~300k
write-protection faults per second and 25–30% fewer messages/s. CPython
3.13's object-creation hooks were measured too: they would only replace the
"find new objects" step (2–14% of a round), cost the target 10–22% of its
throughput once they record addresses, and say nothing about mutations or
the glibc native heap.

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
go back. Search (`/`) finds names, types, addresses and roots; a "Growing"
panel lists what has grown steadily over the last minute (the leak shows as
"28k × dict in LEAK, +10 MB/min"); groups of small objects ("180k × dict")
open into their largest members with their keys; keyboard navigation and a
help overlay. Before/after screenshots of the UI iterations are in
`docs/ui-iterations/`. The inspector reads the object *now*: fields with their labels
(`.attr`, `['key']`, `[3]`), referrers and under which label they hold it,
the dominator path from a root, what it keeps alive by type, when the
watcher first saw it and how often its edges changed. Values of str, int
and float objects are shown only with `--show-contents`. A side panel shows
each thread's Python stack (function, line, and the CPython 3.13 opcode the
frame is at, by name), read live: the hook for showing executed opcodes
later. The API is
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
3. **Parallelism** (`--workers N`, default cores − 2, at most 8; 0 = one
   thread). Walker parses go to N worker threads, each with its own walker
   session over the shared memory source (type ids are mapped back through
   type object addresses; workers also compute each object's footprint).
   The read-only phases of a round run on short-lived scoped threads
   (`par.rs`): the bulk page fetch, the per-page mask/slice filter, the
   header checks of candidates, and resolving new edge targets to slots.
   Everything that writes the graph (allocating nodes, the page index,
   in-degrees, the sweep) stays on one thread, in the same order as the
   single-threaded code, so results do not depend on N.
   **Pointer-only re-reads.** Most changes replace a pointer and nothing
   else (`d[k] = v`, `obj.x = v`). At parse time the watcher records which
   word of memory each edge was read from, when every edge is a plain
   field. On a changed page it hashes each object's bytes twice: as they
   are, and with those words zeroed. If only the first hash changed, only
   pointers did: the words are read again from the pages already fetched,
   and the edges whose word moved are patched by position. No walker, no
   new footprint. Anything else (a resize, a new key, a length) changes
   the second hash and takes the walker as before.
   **Unwatched leaves.** Ints, floats, and small exact `str` (compact
   ASCII) and `bytes` objects have no edges and never change, and are only
   in the graph while something points at them; they are nodes, but have
   no entry in the page index. The re-read of whatever pointed at one is
   what notices it going (its in-degree drops to zero). What that cannot
   see is the leaf's block reused by another object, so a pointer that
   newly lands on a known leaf checks its type and its length against
   memory.
4. **Dominators** run on demand from the cached graph with the analyzer's
   Lengauer–Tarjan code (`heapspy_analyzer::dominators`, made public). The
   graph is copied into CSR form on the round's thread and solved on another
   thread, so rounds keep going.
5. **Verification** (`--verify`): `SIGSTOP` the target, run one catch-up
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
  moved into a helper. `ParsedObject::exact` says whether every edge was
  read from a field; `Session::leaf_token` identifies immutable leaves
  (exact compact-ASCII `str`, exact `bytes`); `Session::type_id` maps a
  type address to this session's id.
- `heapspy-analyzer`: `pub mod dominators` (was private).

## Results

All runs: 1 GiB target (1,000,000 records, ~13.6M objects, ~26.6M edges),
workload pinned to CPU 0 and heapspy to CPU 1, rounds of 1 s unless the
run name says otherwise, every verified run compared with a fresh walk of
the stopped target after one catch-up round. "cold": the hot loop touches a
small hot set; "hot": every message touches a random record of the whole
cache. Raw result files (without per-round logs) are in
`docs/poc-results/`; `examples/realtime-watch/summarize.py` makes these
tables from them.

### Today's heapspy on the same process

| shape | dump (stopped): total s | pause ms | dump --no-stop: total s | analyze s | objects |
|---|---:|---:|---:|---:|---:|
| cold | 30.55 | 25,228 | 51.15 | 7.93 | 13,559,403 |
| hot | 48.03 | 42,834 | 29.13 | 10.49 | 13,559,418 |

The stopped dump pauses this process for 25–43 s. The watcher's full walk
(the target keeps running) takes 34–40 s and reads 2.4–5 GiB; every later
round costs what the tables below show.

### 1. Without kernel help: page hashing and the pool-header fallback

| run | interval s | rounds | dirty pages / heap pages | dirty share | re-read objects | +added / −freed | MiB read | detect ms | reads ms | parse+patch ms | round ms | late ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-baseline-pagehash-1 | 1.0 | 30 | 326 / 266,494 | 0.12% | 19,712 | +1,578 / −6 | 1,069.1 | 382 | 12.6 | 123 | 518 | 12 |
| cold-pagehash-0.25 | 0.25 | 39 | 322 / 263,451 | 0.12% | 19,592 | +1,506 / −45 | 1,032.8 | 384 | 1.8 | 59 | 445 | 5,357 |
| cold-pagehash-5 | 5.0 | 8 | 340 / 263,488 | 0.13% | 19,397 | +2,174 / −37 | 1,036.9 | 393 | 3.3 | 129 | 525 | 0 |
| cold-pooldiff-0.25 | 0.25 | 2 | 16 pools changed | – | 4,023,462 | +3,326 / −5 | 1,258.5 | 177 | 481.1 | 13,012 | 13,850 | 13,618 |
| cold-pooldiff-1 | 1.0 | 3 | 18 pools changed | – | 4,024,786 | +3,220 / −24 | 1,258.7 | 228 | 493.6 | 13,084 | 14,022 | 19,700 |
| cold-pooldiff-5 | 5.0 | 3 | 18 pools changed | – | 4,025,020 | +3,186 / −10 | 1,258.7 | 212 | 494.7 | 13,176 | 14,111 | 14,240 |
| hot-baseline-pagehash-1 | 1.0 | 2 | 165,816 / 266,525 | 62.21% | 8,200,560 | +192,819 / −23 | 2,460.4 | 463 | 707.3 | 18,717 | 19,887 | 19,135 |
| hot-pagehash-0.25 | 0.25 | 2 | 165,809 / 263,480 | 62.93% | 8,205,609 | +188,228 / −24 | 2,263.4 | 455 | 636.1 | 19,006 | 20,098 | 18,516 |
| hot-pagehash-5 | 5.0 | 2 | 165,813 / 263,488 | 62.93% | 8,213,569 | +185,551 / −27 | 2,254.0 | 442 | 655.6 | 17,689 | 18,787 | 14,029 |
| hot-pooldiff-0.25 | 0.25 | 2 | 20 pools changed | – | 4,024,807 | +158,012 / −6 | 1,742.1 | 220 | 730.1 | 14,612 | 15,792 | 15,336 |
| hot-pooldiff-1 | 1.0 | 2 | 18 pools changed | – | 4,024,096 | +162,579 / −13 | 1,754.4 | 183 | 746.2 | 14,364 | 15,534 | 14,464 |
| hot-pooldiff-5 | 5.0 | 3 | 25 pools changed | – | 4,027,220 | +164,640 / −16 | 1,763.2 | 243 | 768.7 | 15,676 | 16,965 | 17,927 |

| run | watcher CPU (share of one core) | watcher RSS during rounds MiB | peak RSS incl. verify MiB | graph MiB | msgs/s off (before / after) | msgs/s on | change | msgs/s during full walk | minor faults/s off | minor faults/s on |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-baseline-pagehash-1 | 57% | 3,062 | 6,675 | 1,306 | 580,238 / 568,491 | 556,416 | -3.1% | 568,596 | 2.4 | 2.4 |
| cold-pagehash-0.25 | 98% | 3,060 | 6,673 | 1,306 | 538,027 / 544,626 | 523,221 | -3.3% | 525,803 | 2.4 | 2.3 |
| cold-pagehash-5 | 12% | 3,060 | 6,690 | 1,306 | 518,457 / 534,244 | 529,001 | +0.5% | 531,550 | 2.4 | 2.4 |
| cold-pooldiff-0.25 | 98% | 3,055 | 3,660 | 1,305 | 553,984 / 557,113 | 575,291 | +3.6% | 573,733 | 2.4 | 2.2 |
| cold-pooldiff-1 | 97% | 3,055 | 6,704 | 1,306 | 580,409 / 554,866 | 549,239 | -3.2% | 552,739 | 2.4 | 2.4 |
| cold-pooldiff-5 | 89% | 3,055 | 3,669 | 1,306 | 562,148 / 549,860 | 546,679 | -1.7% | 545,052 | 2.4 | 2.4 |
| hot-baseline-pagehash-1 | 97% | 3,096 | 6,713 | 1,310 | 249,600 / 202,012 | 240,074 | +6.3% | 235,874 | 2.6 | 2.3 |
| hot-pagehash-0.25 | 99% | 3,076 | 6,711 | 1,310 | 244,878 / 232,732 | 239,939 | +0.5% | 246,061 | 3.5 | 2.4 |
| hot-pagehash-5 | 88% | 3,044 | 6,706 | 1,309 | 243,399 / 243,740 | 230,357 | -5.4% | 238,275 | 2.6 | 2.4 |
| hot-pooldiff-0.25 | 98% | 3,039 | 3,661 | 1,304 | 237,625 / 245,817 | 257,929 | +6.7% | 245,977 | 2.5 | 2.5 |
| hot-pooldiff-1 | 96% | 3,038 | 6,718 | 1,307 | 250,681 / 249,828 | 239,433 | -4.3% | 250,825 | 2.6 | 2.4 |
| hot-pooldiff-5 | 91% | 3,038 | 3,647 | 1,305 | 244,537 / 244,224 | 233,169 | -4.6% | 229,984 | 2.6 | 2.4 |

| run | catch-up round ms | fresh walk s | objects inc / fresh | only inc | only fresh | types differing | edges differing (between common objects) | sizes differing | top-20 overlap | max top-20 retained diff |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-baseline-pagehash-1 | 425 | 35.6 | 13,566,000 / 13,566,000 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| cold-pagehash-0.25 | 565 | 35.6 | 13,560,714 / 13,560,714 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| cold-pagehash-5 | 721 | 37.1 | 13,561,828 / 13,561,828 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| cold-pooldiff-1 | 14,632 | 34.4 | 13,561,953 / 13,561,955 | 0 | 2 | 2 | 0 | 33 | 20/20 | 0.006% |
| hot-baseline-pagehash-1 | 20,345 | 42.2 | 13,566,547 / 13,566,547 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| hot-pagehash-0.25 | 19,010 | 40.3 | 13,561,840 / 13,561,840 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| hot-pagehash-5 | 18,743 | 39.2 | 13,561,834 / 13,561,834 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| hot-pooldiff-1 | 15,177 | 37.5 | 13,561,301 / 13,561,302 | 0 | 1 | 3 | 0 | 28 | 20/20 | 0.000% |

`cold-softdirty-1` failed: heapspy-watch: not supported: soft-dirty tracking is not available: none of 263323 present heap pages has bit 55 set (kernel built without CONFIG_MEM_SOFT_DIRTY?)

`pooldiff` (the fallback named in the task) re-reads every container each
round: ~4M objects and ~14 s per round, whatever the interval. On the hot
heap 62% of pages change content every second, and a round costs about as
much as a full walk.

### 2. With write tracking (uffdwp), before the optimization rounds

| run | interval s | rounds | dirty pages / heap pages | dirty share | re-read objects | +added / −freed | MiB read | detect ms | reads ms | parse+patch ms | round ms | late ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-uffdwp-0.25 | 0.25 | 80 | 589 / 270,259 | 0.22% | 21,330 | +235 / −68 | 4.0 | 17 | 1.7 | 47 | 65 | 17 |
| cold-uffdwp-1 | 1.0 | 30 | 619 / 270,047 | 0.23% | 22,485 | +245 / −70 | 4.4 | 16 | 2.0 | 61 | 80 | 0 |
| cold-uffdwp-5 | 5.0 | 8 | 625 / 271,740 | 0.23% | 22,714 | +435 / −20 | 4.4 | 18 | 1.8 | 52 | 72 | 0 |
| cold-uffdwp-nomask-1 | 1.0 | 30 | 607 / 271,133 | 0.22% | 31,646 | +1,855 / −50 | 192.2 | 22 | 91.5 | 589 | 703 | 4 |
| hot-uffdwp-1 | 1.0 | 2 | 207,921 / 271,283 | 76.64% | 8,199,588 | +197,026 / −32 | 2,066.8 | 33 | 969.7 | 18,100 | 19,104 | 21,676 |
| hot-uffdwp-5 | 5.0 | 2 | 207,934 / 271,283 | 76.65% | 8,207,764 | +191,906 / −60 | 2,049.6 | 45 | 980.8 | 18,987 | 20,013 | 16,284 |
| hot-uffdwp-nomask-1 | 1.0 | 2 | 207,936 / 271,283 | 76.65% | 9,740,085 | +195,431 / −23 | 1,595.4 | 60 | 802.4 | 21,032 | 21,895 | 21,512 |

| run | watcher CPU (share of one core) | watcher RSS during rounds MiB | peak RSS incl. verify MiB | graph MiB | msgs/s off (before / after) | msgs/s on | change | msgs/s during full walk | minor faults/s off | minor faults/s on |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-uffdwp-0.25 | 54% | 3,219 | 7,081 | 1,306 | 574,037 / 580,722 | 571,819 | -1.0% | 584,923 | 9.0 | 2,435.0 |
| cold-uffdwp-1 | 17% | 3,219 | 7,085 | 1,306 | 558,962 / 562,204 | 545,441 | -2.7% | 542,451 | 8.2 | 630.5 |
| cold-uffdwp-5 | 5% | 3,219 | 3,736 | 1,306 | 548,409 / 551,623 | 541,320 | -1.6% | 540,815 | 8.1 | 127.7 |
| cold-uffdwp-nomask-1 | 75% | 3,219 | 7,090 | 1,306 | 557,739 / 530,972 | 539,840 | -0.8% | 555,915 | 9.1 | 605.5 |
| hot-uffdwp-0.25 | 98% | 3,278 | 7,219 | 1,306 | 257,707 / 259,925 | 0 | – | 239,321 | 21.3 | 0.0 |
| hot-uffdwp-1 | 97% | 3,284 | 7,227 | 1,310 | 244,793 / 229,860 | 235,093 | -0.9% | 236,367 | 21.0 | 10,834.7 |
| hot-uffdwp-5 | 89% | 3,278 | 3,992 | 1,304 | 234,980 / 230,624 | 226,035 | -2.9% | 233,620 | 10.9 | 10,342.6 |
| hot-uffdwp-nomask-1 | 97% | 3,325 | 7,211 | 1,311 | 258,361 / 241,493 | 237,958 | -4.8% | 234,406 | 26.6 | 9,445.7 |

| run | catch-up round ms | fresh walk s | objects inc / fresh | only inc | only fresh | types differing | edges differing (between common objects) | sizes differing | top-20 overlap | max top-20 retained diff |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold-uffdwp-0.25 | 67 | 36.5 | 13,564,567 / 13,564,567 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| cold-uffdwp-1 | 105 | 35.6 | 13,565,279 / 13,565,279 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| cold-uffdwp-nomask-1 | 686 | 36.5 | 13,565,133 / 13,565,134 | 0 | 1 | 1 | 0 | 0 | 20/20 | 0.000% |
| hot-uffdwp-0.25 | 19,992 | 38.9 | 13,564,702 / 13,564,702 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| hot-uffdwp-1 | 20,662 | 39.6 | 13,565,928 / 13,565,928 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| hot-uffdwp-nomask-1 | 21,480 | 41.4 | 13,565,932 / 13,565,932 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |

With write tracking, CPython writes about 0.22% of the heap's pages per
second on the cold workload (77% on the hot one), about twice what content
hashing sees, because reference counts change on reads. The masked filter
(refcount and GC-link writes ignored) took a round from 703 ms to 80 ms.
Each written page costs the target one minor fault per round: 610/s at 1 s
rounds, 2,400/s at 0.25 s, 10,800/s on the hot heap; messages/s stayed
within this VM's noise.

### 3. After profiling and optimization

| run | interval s | rounds | dirty pages / heap pages | dirty share | re-read objects | +added / −freed | MiB read | detect ms | reads ms | parse+patch ms | round ms | late ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| final-cold-pagehash-1 | 1.0 | 30 | 320 / 263,463 | 0.12% | 5,674 | +1,335 / −56 | 1,033.2 | 404 | 1.9 | 46 | 452 | 0 |
| final-cold-uffdwp-0.25 | 0.25 | 80 | 600 / 270,003 | 0.22% | 3,669 | +122 / −22 | 3.0 | 2 | 1.2 | 36 | 38 | 10 |
| final-cold-uffdwp-1 | 1.0 | 30 | 606 / 271,027 | 0.22% | 3,725 | +166 / −81 | 3.3 | 1 | 1.2 | 42 | 45 | 0 |
| final-hot-pagehash-1 | 1.0 | 2 | 165,817 / 263,467 | 62.94% | 4,436,548 | +176,792 / −24 | 1,907.7 | 743 | 419.3 | 13,727 | 14,889 | 14,829 |
| final-hot-uffdwp-1 | 1.0 | 2 | 207,686 / 270,003 | 76.92% | 1,965,459 | +190,519 / −77 | 2,242.0 | 12 | 894.8 | 10,781 | 11,688 | 16,539 |
| final-leak-uffdwp-0.5 | 0.5 | 120 | 932 / 277,575 | 0.34% | 3,758 | +1,992 / −16 | 5.0 | 3 | 1.9 | 41 | 45 | 9 |

| run | watcher CPU (share of one core) | watcher RSS during rounds MiB | peak RSS incl. verify MiB | graph MiB | msgs/s off (before / after) | msgs/s on | change | msgs/s during full walk | minor faults/s off | minor faults/s on |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| final-cold-pagehash-1 | 45% | 3,886 | 8,213 | 1,785 | 566,443 / 520,533 | 535,205 | -1.5% | 543,573 | 2.4 | 2.4 |
| final-cold-uffdwp-0.25 | 18% | 3,866 | 8,208 | 1,785 | 528,412 / 528,469 | 535,026 | +1.2% | 520,818 | 10.2 | 2,478.0 |
| final-cold-uffdwp-1 | 7% | 3,866 | 8,208 | 1,785 | 538,425 / 512,740 | 520,742 | -0.9% | 541,937 | 8.2 | 609.4 |
| final-hot-pagehash-1 | 97% | 4,366 | 8,479 | 1,785 | 239,275 / 244,366 | 248,814 | +2.9% | 244,196 | 2.5 | 2.3 |
| final-hot-uffdwp-1 | 96% | 3,830 | 8,318 | 1,786 | 241,550 / 230,514 | 234,915 | -0.5% | 238,571 | 17.2 | 17,665.2 |
| final-leak-uffdwp-0.5 | 11% | 3,882 | 8,385 | 1,797 | 533,020 / 514,304 | 531,001 | +1.4% | 518,009 | 217.6 | 1,823.8 |

| run | catch-up round ms | fresh walk s | objects inc / fresh | only inc | only fresh | types differing | edges differing (between common objects) | sizes differing | top-20 overlap | max top-20 retained diff |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| final-cold-pagehash-1 | 429 | 35.7 | 13,561,075 / 13,561,076 | 0 | 1 | 1 | 0 | 0 | 20/20 | 0.000% |
| final-cold-uffdwp-0.25 | 41 | 34.9 | 13,564,561 / 13,564,562 | 0 | 1 | 1 | 0 | 0 | 20/20 | 0.000% |
| final-cold-uffdwp-1 | 48 | 35.5 | 13,564,993 / 13,564,993 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| final-hot-pagehash-1 | 15,121 | 36.3 | 13,561,236 / 13,561,236 | 0 | 0 | 0 | 0 | 0 | 20/20 | 0.000% |
| final-hot-uffdwp-1 | 11,141 | 37.0 | 13,565,057 / 13,565,114 | 0 | 57 | 4 | 2 | 0 | 20/20 | 0.000% |
| final-leak-uffdwp-0.5 | 57 | 35.5 | 13,980,143 / 13,980,144 | 0 | 1 | 1 | 0 | 0 | 20/20 | 0.000% |

Before → after, same setups:

| run | round | watcher CPU | objects re-read per round |
|---|---:|---:|---:|
| cold, uffdwp, 1 s | 80 → 45 ms | 17% → 7% | 22.5k → 3.7k |
| cold, uffdwp, 0.25 s | 65 → 38 ms | 54% → 18% | 21.3k → 3.7k |
| leak 2,000/s, uffdwp, 0.5 s | 155 → 45 ms | 46% → 11% | 47.4k → 3.8k |
| cold, pagehash, 1 s | 518 → 452 ms | 57% → 45% | 19.7k → 5.7k |
| hot, uffdwp, 1 s | 19.1 → 11.7 s | 97% → 96% | 8.2M → 2.0M |

The price is memory: the graph with its page index grew from 1.3 to 1.8 GiB
(footprint entries now carry byte ranges and hashes), and the watcher holds
~3.9 GiB during rounds for this 1 GiB heap (8.2 GiB peak while verifying,
when two graphs exist).

The hot heap is the limit of a single thread: rounds take ~12 s because
each one faces ~12 s of mutations (about 240k records changed per second
and as many new ints and floats). The watcher handles about 200–300k object
changes per second; section 4 parallelizes it.

### 4. Parallel rounds and the hot heap

Same 1 GiB workloads, `uffdwp`, the watcher pinned to CPUs 1–3 (the target
on CPU 0), `--workers 0..3`. Hot runs last 100 s (7–16 rounds after the
full walk), so round times are medians. "Parse only" is the first version,
where only walker parses ran on the workers; "all" adds the parallel page
fetch, filter, header checks and edge resolution. Raw data:
`poc-results/4-parallel/`.

| hot heap, 1 s | full walk s | round (parse only) | round (all) | objects re-read / s | watcher CPU |
|---|---:|---:|---:|---:|---:|
| 0 workers | 39.1 | 13.6 s | 14.2 s | 150k | 98% |
| 1 worker | 44.2 | 13.3 s | 13.2 s | 160k | 98% |
| 2 workers | 34.8 | 14.8 s ¹ | 8.1 s | 231k | 144% |
| 3 workers | 26.1 | 8.2 s | **6.0 s** | 278k | 174% |

¹ Three rounds only; one slow round. The 100 s runs replace it.

Where a hot round's time goes (median ms per phase, "all" version):

| phase | 0 workers | 3 workers | speedup | runs on |
|---|---:|---:|---:|---|
| page fetch (reads) | 543 | 542 | 1.0× | threads (bound by the kernel copy) |
| filter (mask, slices) | 1,601 | 982 | 1.6× | threads |
| header checks | 865 | 414 | 2.1× | threads |
| walker parses | 6,596 | 1,863 | 3.5× | workers |
| footprint bookkeeping | 1,984 | 1,032 | 1.9× | one thread (footprints computed on workers) |
| new objects | 532 | 324 | 1.6× | workers + one thread |
| edges | 2,047 | 993 | 2.1× | threads (resolve) + one thread (in-degrees) |
| sweep | 242 | 128 | — | one thread |
| **round** | **14,238** | **6,002** | **2.4×** | |

On the cold heap rounds are already short and change little: 36 → 28 ms
(parse only) → 22 ms (all) at 0.25 s, at 17–19% of a core either way. The
target's messages/s with the watcher on stayed within the noise (±5% cold,
up to ±18% between "off" windows on the hot runs), but its minor faults grow
with the round rate: each round re-arms write protection on every page it
saw written (hot: 14.6k/s at 0 workers, 34.3k/s at 3 workers, which runs
2.3× more rounds).

What keeps it from scaling further on 3 cores, by Amdahl: the writing
phases (footprint index, in-degrees, node allocation, sweep) are ~2 s of
the 6 s round and do not parallelize without sharding the graph; the page
fetch is bounded by `process_vm_readv` copying ~1.3 GiB per round. More
cores would mostly shrink the parse share (1.9 s). Shorter rounds also see
fewer changes (1.95M re-reads per round at 14 s, 1.55M at 6 s: an object
changed twice in one round is read once). Rounds run back to back, so on this
workload the graph is always one round old: ~6 s stale with 3 workers,
~14 s with one thread. Keeping up at 1 s would take another ~6× of
throughput, which no number of cores here gives; it needs less work per
change (object-level deltas, milestone 2), not more threads.

Correctness with 3 workers (300 MiB hot heap, stopped and compared after
30 s): 4,113,618 vs 4,113,670 objects, 0 only in the incremental graph, 52
only in the fresh walk, 0 differing edges or sizes between common objects,
top-20 retained sizes identical. Earlier single-thread hot runs showed the
same kind of gap (57 of 13.6M): objects created between the catch-up
round's reads.

Memory grows with the workers (each has a walker session and page cache):
4.5 → 5.3 GiB RSS during hot rounds at 0 → 3 workers.

### 5. CPython 3.13 object hooks (`PyRefTracer`)

Could the interpreter tell the watcher what changed instead? 3.13 added
`PyRefTracer_SetTracer`: a C callback on every object creation and
destruction. `examples/realtime-watch/reftrace/` is a small extension with
three modes: an empty callback (`noop`), counters (`count`), and a 1M-entry
ring of `(address, event)` that a watcher would drain (`ring`).
`reftrace/measure.py` runs the workload under each (300 MiB, 2 × 15 s per
mode; raw data in `poc-results/4-parallel/reftrace.json`):

| mode | cold msgs/s | hot msgs/s | events/s (create + destroy) |
|---|---:|---:|---:|
| none | 512–536k | 249k | — |
| noop | 523–526k (~0%) | 236–250k (0 to −5%) | — |
| count | 511–524k (−1 to −2%) | 242–244k (−2%) | 24.9M cold / 12.5M hot |
| ring | 399–440k (−18 to −22%) | 211–225k (−10 to −15%) | 19–21M cold / 11M hot |

- **The volume is the problem.** The workload creates and destroys ~6–12M
  objects per second, almost all temporaries that die within the same
  message. A 1M-entry ring wraps in ~0.1 s, so a watcher polling every
  second would have to drain a ~100–200 MB ring, or the callback would have
  to filter (for example, ignore objects destroyed before the next round),
  which is more work on the target's hot path.
- **It replaces only one step.** Creations tell the watcher where new
  objects are: the "new objects" step, 2% of a cold round, 6–8% of a hot
  one, 14% under a heavy leak. And a creation event arrives before the
  object has its contents, so it still has to be parsed later. Hooks say
  nothing about **mutations** of existing objects (a dict value replaced,
  a list appended to), which is where most of a round goes, and nothing about
  the **glibc native heap** (`malloc` from C extensions, buffers, numpy
  data) that heapspy also reads: that needs page-level change tracking
  whatever the interpreter reports.
- **Destroy events** would replace the header liveness checks (0.4–0.9 s of
  a hot round), but only for Python objects, and at the same per-event
  cost.

Verdict: write tracking (uffdwp here, soft-dirty or a write watch on
Windows) remains the detector; `PyRefTracer` is not worth its 10–22% target
cost for this, except perhaps as an opt-in "exact allocation log" mode on a
filtered set of types.

### 6. Pointer-only re-reads and unwatched leaves

Hot heap, 1 GiB, `uffdwp`, 1 s interval, `--workers 3` (watcher on CPUs
1–3). Each row is the median round of a 60–100 s run of the code as it
stood after that step; the VM's speed drifted by ±20% over the day, so
steps were compared back to back and the last column is from those pairs.
Raw data of the last rows: `poc-results/5-fast-path/`.

| step | hot round, 3 workers | against the step before (same hour) |
|---|---:|---|
| one thread, everything parsed by the walker (section 3) | 14.2 s | |
| parallel parse and read-only phases (section 4) | 6.0 s | 2.4× |
| pointer-only re-reads | 4.0 s | 1.5× |
| ints and floats unwatched | 4.1–4.2 s | ~1.0× (5.4 → 4.1 s in its pair) |
| str and bytes unwatched; only moved edges patched | 2.3–2.4 s | 1.8× |
| headers and pointers read straight from the fetched pages | 1.7 s (1.2–1.3 s in a quieter hour) | 1.4–1.5× |
| leaf probe only where it is needed | **1.0–1.2 s** | ~1.1× |

A round at the end (median ms, two runs): page fetch 272–277, filter
483–510, header checks and pointer reads 200–250, walker parses 68–74,
edge patching 194–255. 99.5% of re-reads take the pointer-only path
(432k of 434k objects per round). Rounds of 1.0–1.2 s against a 1 s
interval: the graph is about one round old, and no longer falls further
behind as it did at 6 s.

What it costs the target on this workload: 77% of the heap's pages are
written every second, each round write-protects them again, and the
target takes a minor fault on its next write to each: 150–167k faults/s,
and 193–201k messages/s against ~255k before the watcher started
(−20%; the "off" windows after the watcher were lower too, so −8 to −12%
against the mean of both). On the cold heap nothing changed: ~40 ms
rounds, 2.6k faults/s, messages/s within noise.

Other numbers:

- **Cold heap**: unchanged in back-to-back runs (40 against 41 ms per
  round at 0.25 s with 3 workers in a slow hour; 22 ms in section 4's):
  parsing a few thousand objects was not the bottleneck there.
- **One thread, hot**: 9.4 s (measured before the last two steps), from
  14.2 s.
- **Memory**: the graph with its index is 1.88 GiB (1.79 before: edge
  word addresses added ~290 MiB, unwatched leaves removed ~190 MiB of
  index); watcher RSS during hot rounds 6.3–6.9 GiB with 3 workers,
  because every written page of the round (~800 MiB) is held while it is
  processed, on top of per-worker page caches.

Correctness, incremental graph against a fresh walk of the stopped
target (the check now also compares every object's in-degree):

| run | objects inc / fresh | only inc | only fresh | edges differing | sizes differing | in-degrees differing |
|---|---:|---:|---:|---:|---:|---:|
| hot 1 GiB, 3 workers | 13,565,624 / 13,565,685 | 0 | 61 | 0 | 0 | 0 |
| leak 2,000/s + batch job, 1 GiB ¹ | 13,939,053 / 13,939,054 | 0 | 1 | 0 | 0 | – |
| pagehash, leak, 1 GiB ¹ | 13,879,029 / 13,879,029 | 0 | 0 | 0 | 0 | – |
| hot 300 MiB with leak and batch job (3 runs) | 4.32M | 0 | 0–1 | 0 | 0 | 0–2 |
| cold 300 MiB with leak and batch job (2 runs) | 4.32M | 0 | 0–1 | 0 | 0 | 0–60 |

¹ Measured two steps earlier (before "headers from fetched pages").
The 61 objects only in the fresh walk on the hot heap are the same kind
as before (ints and tuples created between the catch-up round's reads).
Differing in-degrees all belong to the one object not found yet.

Things the comparison caught on the way, all fixed:

- A slot that holds temporaries (a frame's stack and locals) keeps one
  address while the object behind it is freed and another built: 10 dicts
  were still labelled `str`. Frames, generators and coroutines now also
  check their unmoved pointers to leaves on written pages.
- "This page was not written, so the leaf is unchanged" is only true as
  of the round's page scan, and a pointer can be read after it: 84 dicts
  labelled `str` in one run. A pointer that moved is always checked
  against memory.
- An old bug: a list switching to slot-by-slot tracking counted every
  item's in-degree twice (320k `Record`s with in-degree 2), so those
  objects would never have been dropped as unreachable. Found only once
  in-degrees were compared.
- The bulk page fetch was capped at 512 MiB; a hot round writes 830 MiB,
  and the rest went through per-thread caches one page per system call.

**Incremental dominators** (`--incremental-dominators`, off by default;
`incdom.rs`). The watcher records which objects' edges or referrers
changed since the last dominator tree. Subtrees of the old tree with no
such object are collapsed into their top node (which keeps the edges
leaving the subtree), Lengauer–Tarjan runs on what is left, and nodes
that end up under a collapsed top are placed inside it by a common-
ancestor pass. It matches a full solve on 16,000 random change rounds in
the unit test and on the real heap (0 of 4.3M nodes differ, checked at the
end of every run). It is not faster here: on the 300 MiB cold heap an
update takes 1.0–1.2 s against 0.8 s for a full solve (0.3 s copy + 0.5 s
solve), because the heap is flat. A million records hang directly under
two containers, every untouched record is still a node of the reduced
graph (1.6M of 4.3M nodes, 5.5M edges), and the passes around the solve
are single-threaded. It should pay on heaps with deep ownership; that was
not measured.

### 7. Batched lookups, reused buffers, page baselines (current code)

What was left after section 6 was memory traffic: a chain of cache misses
per changed object (its node, its edge words, its targets' nodes, the
address map), 200k page buffers allocated and copied twice per round, and
two more misses per changed object in the filter. Three changes, none
algorithmic:

- **Batched checks with prefetching.** Candidates are checked 64 at a
  time; their nodes, edge words and targets' nodes are requested ahead
  (`_mm_prefetch`), the address-map lookups of every moved pointer run in
  one tight loop so the CPU overlaps their misses, and the slot found is
  reused by the edge patch (it was looked up twice). This is the group
  prefetching of hash joins
  ([Chen et al.](https://www.pdl.cmu.edu/ftp/Database/icde04.pdf)).
- **Reused fetch buffers.** The round's pages are read into a few 16 MiB
  buffers that are kept and filled again next round, with an index of
  where each page is.
- **Edge-word masks in the page index.** Each entry carries a bit mask of
  which of its words are edge words, so the filter decides "only pointers
  changed" from the page alone.

Hot heap, 1 GiB, `uffdwp`, 3 workers, back to back in a quiet hour (the
"before" build measured 1.0–1.2 s in section 6's noisier hour):

| | round | filter (incl. page fetch) | checks | edges | walker |
|---|---:|---:|---:|---:|---:|
| section 6's code | 740–790 ms | 373–393 | 140–154 | 140–153 | 45–48 |
| + batched checks, fresh leaf reads | 722–749 ms | 365–388 | 175–188 | 93–96 | 46–49 |
| + reused buffers, masks (0.5 s interval) | **504–508 ms** | 283–286 | 115–119 | 62–64 | 8 |

Batching alone was a wash: the edge patch got faster and the fresh leaf
reads (below) cost as much. One thread: 3.8 s per round (filter 0.9 s,
checks 1.9 s); the page work alone is ~0.9 s per round on one core, so a
single-threaded round under a second is out of reach on this workload.
Cold heap: 29 ms per round at 0.25 s. Watcher RSS during hot rounds fell
to 5.8 GiB (from 6.3–6.9); the graph is 1.97 GiB (masks add 8 bytes per
index entry).

Cost to the target at two rounds a second: 298–305k minor faults/s and
184–196k messages/s against 232–291k in the windows around (−25 to −32%).
Halving the round time doubled the re-arming. At this point the watcher's
speed is no longer the limit on the hot heap; what it does to the target
is, and `--interval` is the knob.

Correctness on this code (1 GiB):

| run | objects inc / fresh | only inc | only fresh | edges | sizes | in-degrees |
|---|---:|---:|---:|---:|---:|---:|
| hot, 3 workers | 13,565,525 / 13,565,526 | 0 | 1 | 1 | 0 | 1 |
| leak 2,000/s + batch job | 13,901,646 / 13,901,644 | 3 | 1 | 0 | 0 | 3 |
| pagehash, leak | 13,856,518 / 13,856,518 | 0 | 0 | 0 | 0 | 0 |

Twelve 300 MiB runs with the leak and the batch job: 0–3 objects only in
the incremental graph (a list and its two items the target had freed), 0–1
only in the fresh walk, no differing sizes.

Three more things the comparison and the logs turned up, fixed here:

- **The target's first full garbage collection stalled the watcher.** A
  page written for the first time has no earlier hash, so every object on
  it was re-parsed. A full collection rewrites the GC header of every
  object, i.e. writes every page: 1.2M walker parses and 5–9 s in one
  round on the 300 MiB cold heap (and, in one run, a watcher killed for
  memory, most likely the same round). The watcher now takes baselines
  (masked page hash and slice hashes) of never-written pages, 16k pages a
  round, so such a page is recognised as unchanged; a baseline is dropped
  if the page turns out to have been written while it was taken. The same
  round now takes 0.6 s (0.5 s of it parsing 250k new objects).
- **A round's pages are not copied at one instant.** A pointer read from
  one page can be newer than the copy of the page it points into, and an
  unwatched leaf checked against that older copy passed as itself (160
  dicts labelled `str`). A leaf behind a moved pointer is now read from
  the target at that moment, in batches.
- **A check cannot be reused for a pointer read after it.** The "already
  checked" memo for shared key strings is cleared before every batch.

Still open:

- In some runs ~58 dicts have an in-degree one lower than in the fresh
  walk. They are referenced by a `collections.deque`, whose items the
  walker finds by scanning its blocks under a budget (speculative edges);
  the two graphs do not always scan the same blocks.
- The one out-of-memory kill was not reproduced in eleven further runs of
  that scenario and is not explained with certainty.

### 8. The watcher's memory

Measured with the watcher's own accounting (`"memory"` in the summary:
resident memory at four points, and the graph's parts). 1 GiB target,
13.6M objects, cold heap, 3 workers; raw data in `poc-results/7-memory/`.

| | before | after |
|---|---:|---:|
| peak (end of the full walk) | 5.7 GiB | 4.8 GiB |
| right after the full walk | 3.7 GiB | 2.4 GiB |
| steady, with a dominator result held | 4.3 GiB | 3.05 GiB |
| steady on the hot heap (holds the round's ~800 MiB of pages) | 5.8 GiB | 3.95 GiB |
| graph and page index alone | 2.33 GiB | 1.96 GiB |

Where the "before" memory was: the graph 2.3 GiB; 1.0–1.5 GiB of freed
memory glibc's allocator could not return (millions of long-lived edge
lists scattered among the walk's temporaries); ~0.5 GiB of dominator
results; the rest per-thread page caches and walker state. What changed:

- **An allocator with per-size pages** (mimalloc, purging at once) for the
  watcher binary: the freed memory goes back. It costs the full walk
  time: 45–49 s against 30–35 s.
- **No spare capacity**: the node array and the page index were grown by
  doubling (a quarter and a half of them unused); they are trimmed after
  the walk and the node array then grows by an eighth.
- **The walk links edges in chunks**: planning the edges of all 13.6M
  objects at once was the peak.
- Per-thread page caches capped at 32 MiB (were 128).

The graph's 1.96 GiB, by part: nodes 1,164 MiB (80 bytes each), edge
word addresses 242, page index entries 190 (6.1M × 32 bytes), address
map 182, edge lists 163, the rest ~20. That is ~145 bytes per object,
and the target's heap is ~76 bytes per object, so **this implementation**
cannot fit in less than the heap size on a heap of small objects. That is
a property of the layout, which was chosen for round time, not of the
problem: 26.6M edges at 4 bytes and ~18 bytes per object (address, type,
size, edge offset) are ~0.35 GiB, and the page index, change hashes and
in-degrees a live graph needs on top are ~0.2 GiB more, about half the
heap. Memory follows the number of objects, not their bytes, so a heap of
large strings or arrays would be watched for a fraction of its size; that
was not measured. What would cut the current layout further, estimated,
not done:

- edge lists and edge word addresses in two shared arrays instead of a
  heap block per object, edge words as 16-bit offsets: nodes ~48 bytes,
  about −0.8 GiB;
- dominator results without the address copy and with 32-bit sizes where
  they fit: about −0.2 GiB, and nothing held when dominators are off;
- the walk's deferred edge lists in one flat array: about −0.4 GiB of
  peak.

With those the steady state would be around 1.5–2 GiB for this 1 GiB
heap, and the peak around 3.5.

## How the optimization rounds went

Profiling inside the sandbox: `perf` is not installed and
`perf_event_paranoid` is 2, so `samply` cannot attach; changing that setting
was not done. Instead the watcher logs time per phase of every round
(`patch.phase_ms` in the round log), and `--features profile` adds a
`SIGPROF` sampler (pprof) that needs no perf permissions:
`HEAPSPY_WATCH_PROFILE=out heapspy-watch ...` writes `out.svg` (flame graph)
and `out.txt` (top functions). What each step found and changed:

| found (profile or counters) | change |
|---|---|
| 56% of CPU in a per-round "graph memory" statistic walking 14M nodes | compute it every 256 rounds |
| 15% in mutex atomics: two locks per field read | page cache and read log thread-local |
| 6% walking every page of every mapping to find new memory | interval arithmetic |
| one serial hash chain per page; masking every page in the scan | 4-lane hash; mask only pages whose raw hash changed |
| ~60 objects re-read per really-changed page | per-object byte ranges (from each parse's read log) and their last hash in the page index: only objects whose bytes changed are re-read (`--slice-filter`) |
| 40% of a hot round in random node accesses from the page index | entries carry offset, ranges, GC flag and hash, so filtering touches no node |
| hash lookups for every edge of every re-read object | positional edge diff and a per-object edge signature |
| `int`/`float` were most re-reads (counters replaced in place) | header check instead of a parse; new ints/floats created without the walker |
| one system call per changed page | batched `process_vm_readv`, 1,024 pages per call |
| a growing list re-parsed whole every round | big lists diffed slot by slot against the last item array |

The churn verification (300 MB, 2,000 leaked objects/s, a 50k-record batch
built and dropped every 6 s, compared with a fresh walk) caught six bugs
these changes introduced or exposed, each fixed and re-verified: a dict's
key-table header read in short reads was left out of its footprint; masks
of freed objects hid changes in objects that reused their blocks; objects
partial on every read were never updated; a torn list length grew the
watcher to 13 GiB; an edge-signature skip kept an edge to a dead object
whose address had been reused; the page-hash path judged pages on bytes
from an earlier scan. With write tracking the per-object filter verifies
exactly (3 of 3 runs); with page hashing it missed objects in 1 run of 3,
so `--slice-filter auto` turns it on only with kernel write tracking.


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
2. **Object-level deltas instead of page-level re-parsing.** *Done for
   pointer changes (results section 6): an object whose bytes changed only
   at edge words is patched without a parse. Still parsed in full: any
   change of shape, such as a dict gaining a key. Earlier,
   in the optimization rounds:* each object's footprint holds the byte
   ranges its parse read and their hash, so only objects whose bytes changed
   are re-read, and big lists are diffed slot by slot. Still to do: dicts
   re-read in full when one entry changes, and the per-object filter with
   page hashing. Today a really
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

8. **Parallel re-parsing** — done, see results section 4: 2.4× on 3
   cores for hot rounds, 1.5× for the full walk. The next step there is
   sharding the graph's writing phases (footprint index, in-degrees) by
   slot range so they parallelize too; they are ~40% of a parallel round.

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
- **A pointer that does not move.** The watcher learns that an object
  was replaced from the pointer to it changing, or (for watched objects)
  from its own bytes. If a slot is emptied and filled again between two
  rounds and the new object lands at the old address, the pointer's value
  is the same: an unwatched leaf there keeps its old type and size in
  the graph until its holder is next re-read by the walker. Frames,
  generators and coroutines are checked for this every time; dicts,
  lists and instances are not (it was a quarter of a hot round's CPU).
  It cannot hide growth: new objects are found through pointers that
  did change. Leaves over 512 bytes and non-ASCII strings stay watched.
- **Faster rounds cost the target more.** Each round re-arms write
  protection on every page it saw written; on the hot heap that is ~200k
  faults/s in the target and 10–20% of its throughput at ~1 s rounds,
  ~300k faults/s and 25–30% at 0.5 s.
  Slower rounds (or a larger `--interval`) trade freshness for that.
- **Memory.** About 145 bytes per object for the graph and its index,
  3–4 GiB resident for a 1 GiB heap of small objects and 4.8 GiB at the
  peak of the full walk (results section 8). Slots of freed objects are
  not reused.
- **Workload.** One synthetic workload; real programs differ in how much of
  the heap they touch per second, which is what decides the cost.
