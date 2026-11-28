"""Target workload for the realtime-watch POC (see docs/poc-realtime-watch.md).

- A large module-level cache of dicts, strings and small objects, built until
  the process RSS reaches --heap-mb.
- A hot loop that "processes messages" as fast as it can: parse a small JSON
  payload, look up and update objects, build a result.
    --shape cold: the lookups hit a small hot set (--hot objects).
    --shape hot:  the lookups hit random records across the whole cache.
- A slow leak: LEAK grows by --leak-per-s small records every second.
- Optionally (--burst-every S), a batch job every S seconds that builds a
  list of --burst-size records and drops it 3 seconds later.
- Every second, one line "<unix time> <messages in that second>" is appended
  to --rate-file.
"""

import argparse
import json
import os
import random
import sys
import time


class Record:
    __slots__ = ("rid", "name", "score", "hits", "tags")

    def __init__(self, rid, name, score, tags):
        self.rid = rid
        self.name = name
        self.score = score
        self.hits = 0
        self.tags = tags


class Session:
    def __init__(self, sid):
        self.sid = sid
        self.state = {"count": 0, "last": None}
        self.history = []


CACHE = {}  # rid -> dict row
RECORDS = []  # Record objects
SESSIONS = {}  # sid -> Session, the hot set in --shape cold
LEAK = []  # grows forever
BATCH = []  # the optional periodic batch job


def rss_mb():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20


def build_cache(heap_mb, rng):
    i = 0
    while True:
        if i % 20000 == 0 and rss_mb() >= heap_mb:
            break
        name = f"user-{i:08d}-" + "x" * rng.randrange(8, 64)
        tags = [f"t{rng.randrange(1000)}" for _ in range(rng.randrange(1, 5))]
        CACHE[i] = {
            "id": i,
            "name": name,
            "email": f"{name}@example.com",
            "tags": tags,
            "score": rng.random(),
            "meta": (i, i * 2, str(i)),
        }
        RECORDS.append(Record(i, name, rng.random(), tags))
        i += 1
    return i


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heap-mb", type=int, default=1024)
    ap.add_argument("--shape", choices=["cold", "hot"], default="cold")
    ap.add_argument("--hot", type=int, default=2000)
    ap.add_argument("--leak-per-s", type=int, default=50)
    ap.add_argument("--rate-file", default="rate.log")
    ap.add_argument("--ready-file", default=None)
    ap.add_argument("--burst-every", type=float, default=0)
    ap.add_argument("--burst-size", type=int, default=50000)
    ap.add_argument("--reftrace", choices=["noop", "count", "ring"], default=None,
                    help="install a CPython 3.13 PyRefTracer (reftrace/), to measure its cost")
    ap.add_argument("--uffd-wp", action="store_true",
                    help="register the heap for write tracking (uffd_agent.py)")
    args = ap.parse_args()

    rng = random.Random(1)
    n = build_cache(args.heap_mb, rng)
    for s in range(args.hot):
        SESSIONS[s] = Session(s)
    if args.uffd_wp:
        import uffd_agent

        uffd_agent.start()
    if args.ready_file:
        with open(args.ready_file, "w") as f:
            f.write(f"{os.getpid()} {n} {rss_mb():.0f}\n")

    rt = None
    if args.reftrace:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "reftrace"))
        import reftrace as rt

        rt.start(args.reftrace)
    rate = open(args.rate_file, "a", buffering=1)
    payloads = [
        json.dumps({"sid": rng.randrange(args.hot), "rid": rng.randrange(n), "v": i})
        for i in range(4096)
    ]
    hot = args.shape == "hot"
    msgs = 0
    k = 0
    next_tick = time.monotonic() + 1.0
    next_burst = time.monotonic() + args.burst_every if args.burst_every else None
    burst_end = None
    while True:
        for _ in range(256):
            msg = json.loads(payloads[k & 4095])
            k += 1
            if hot:
                # Spread the work over the whole cache.
                rid = rng.randrange(n)
                row = CACHE[rid]
                rec = RECORDS[rid]
            else:
                rid = msg["rid"] % 64  # a few hot rows
                row = CACHE[rid]
                rec = RECORDS[rid]
            sess = SESSIONS[msg["sid"]]
            sess.state["count"] += 1
            sess.state["last"] = msg["v"]
            if len(sess.history) >= 8:
                sess.history.pop(0)
            sess.history.append(msg["v"])
            rec.hits += 1
            row["score"] = row["score"] * 0.5 + msg["v"] * 1e-6
            result = {"sid": sess.sid, "name": rec.name, "n": sess.state["count"]}
            del result
            msgs += 1
        now = time.monotonic()
        if now >= next_tick:
            if rt is not None:
                c, d, _ = rt.counts()
                rate.write(f"{time.time():.3f} {msgs} {c} {d}\n")
            else:
                rate.write(f"{time.time():.3f} {msgs}\n")
            msgs = 0
            for j in range(args.leak_per_s):
                LEAK.append({"t": now, "j": j, "blob": "leak" * 8})
            next_tick += 1.0
            if next_burst is not None and now >= next_burst:
                BATCH.extend(
                    {"job": k, "i": i, "payload": [i, str(i), float(i)]}
                    for i in range(args.burst_size)
                )
                burst_end = now + 3.0
                next_burst += args.burst_every
            if burst_end is not None and now >= burst_end:
                BATCH.clear()
                burst_end = None


if __name__ == "__main__":
    main()
