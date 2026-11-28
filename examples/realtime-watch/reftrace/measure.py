"""Cost of a CPython 3.13 PyRefTracer on the workload: messages/s with no
tracer and with each mode, and events/s. One JSON line per run.

    python3 measure.py --heap-mb 300 --shape cold --seconds 15 --repeat 2
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def run(heap, shape, mode, seconds):
    d = tempfile.mkdtemp(prefix="rt-")
    rate, ready = os.path.join(d, "rate"), os.path.join(d, "ready")
    cmd = ["taskset", "-c", "0", sys.executable, os.path.join(HERE, "..", "workload.py"),
           "--heap-mb", str(heap), "--shape", shape, "--rate-file", rate, "--ready-file", ready]
    if mode != "none":
        cmd += ["--reftrace", mode]
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        while not (os.path.exists(ready) and os.path.getsize(ready)):
            time.sleep(0.2)
        time.sleep(3)
        t0 = time.time()
        time.sleep(seconds)
        rows = [l.split() for l in open(rate) if float(l.split()[0]) - 1 >= t0]
    finally:
        p.kill()
        p.wait()
    msgs = [int(r[1]) for r in rows]
    out = {"shape": shape, "mode": mode, "msgs_per_s": sum(msgs) / max(len(msgs), 1)}
    if len(rows) >= 2 and len(rows[0]) >= 4:
        dt = float(rows[-1][0]) - float(rows[0][0])
        out["created_per_s"] = (int(rows[-1][2]) - int(rows[0][2])) / dt
        out["destroyed_per_s"] = (int(rows[-1][3]) - int(rows[0][3])) / dt
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heap-mb", type=int, default=300)
    ap.add_argument("--seconds", type=float, default=15)
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--shapes", default="cold,hot")
    a = ap.parse_args()
    for _ in range(a.repeat):
        for shape in a.shapes.split(","):
            for mode in ("none", "noop", "count", "ring"):
                print(json.dumps(run(a.heap_mb, shape, mode, a.seconds)), flush=True)


if __name__ == "__main__":
    main()
