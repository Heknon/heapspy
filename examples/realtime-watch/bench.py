"""Drive one realtime-watch experiment end to end (see docs/poc-realtime-watch.md).

Starts workload.py, measures its messages/s and minor faults with nothing
attached, optionally times today's `heapspy dump` (stopped and --no-stop) and
`heapspy analyze`, runs heapspy-watch, and measures the target again while
the watcher runs. Writes one JSON result file.

    python3 bench.py --heap-mb 1024 --shape cold --interval 1 --duration 30 \
        --detect pagehash --out result.json [--baseline] [--verify] [--frames f.jsonl]
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def minflt(pid):
    with open(f"/proc/{pid}/stat") as f:
        rest = f.read().rsplit(")", 1)[1].split()
    return int(rest[7])


def rates(path, t0, t1):
    out = []
    with open(path) as f:
        for line in f:
            t, n = line.split()[:2]
            # A line at t counts the second before t.
            if t0 <= float(t) - 1.0 and float(t) <= t1:
                out.append(int(n))
    return out


def window(pid, rate_file, seconds):
    t0 = time.time()
    f0 = minflt(pid)
    time.sleep(seconds)
    t1 = time.time()
    r = rates(rate_file, t0, t1)
    return {
        "seconds": t1 - t0,
        "msgs_per_s_mean": sum(r) / max(len(r), 1),
        "msgs_per_s": r,
        "minflt_per_s": (minflt(pid) - f0) / (t1 - t0),
    }


def timed(cmd):
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True)
    out = {"cmd": " ".join(cmd), "s": time.time() - t, "rc": p.returncode,
           "stderr": p.stderr.strip()[-2000:]}
    if "--json" in cmd:
        try:
            j = json.loads(p.stdout)
            out["pause_ms"] = j.get("pause_ms")
            out["objects"] = j.get("objects")
        except ValueError:
            pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--heap-mb", type=int, default=1024)
    ap.add_argument("--shape", default="cold")
    ap.add_argument("--leak-per-s", type=int, default=50)
    ap.add_argument("--burst-every", type=float, default=0)
    ap.add_argument("--uffd-wp", action="store_true")
    ap.add_argument("--no-mask", action="store_true")
    ap.add_argument("--watch-args", default="", help="extra heapspy-watch arguments")
    ap.add_argument("--hs-cpus", default="1", help="CPUs for heapspy with --pin (e.g. 1-3)")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--duration", type=float, default=30)
    ap.add_argument("--detect", default="pagehash")
    ap.add_argument("--dominators-every", type=int, default=0)
    ap.add_argument("--frame-min-share", type=float, default=None)
    ap.add_argument("--off-seconds", type=float, default=10)
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--frames")
    ap.add_argument("--out", required=True)
    ap.add_argument("--pin", action="store_true",
                    help="run the workload on CPU 0 and heapspy on the others (taskset)")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release"))
    a = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="rtw-")
    rate_file = os.path.join(tmp, "rate.log")
    ready = os.path.join(tmp, "ready")
    pin_wl = ["taskset", "-c", "0"] if a.pin else []
    pin_hs = ["taskset", "-c", a.hs_cpus] if a.pin else []
    wl = subprocess.Popen(
        pin_wl + [a.python, os.path.join(HERE, "workload.py"), "--heap-mb", str(a.heap_mb),
         "--shape", a.shape, "--rate-file", rate_file, "--ready-file", ready,
         "--leak-per-s", str(a.leak_per_s), "--burst-every", str(a.burst_every)]
        + (["--uffd-wp"] if a.uffd_wp else []),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    res = {"args": vars(a)}
    try:
        t = time.time()
        while not (os.path.exists(ready) and os.path.getsize(ready)):
            if wl.poll() is not None:
                raise SystemExit("workload exited")
            time.sleep(0.2)
        pid, records, rss = open(ready).read().split()
        res["workload"] = {"pid": int(pid), "records": int(records), "rss_mb": float(rss),
                           "build_s": time.time() - t}
        pid = int(pid)
        time.sleep(3)  # let the hot loop settle
        res["off_before"] = window(pid, rate_file, a.off_seconds)

        if a.baseline:
            snap = os.path.join(tmp, "s.hpy")
            heapspy = os.path.join(a.bin, "heapspy")
            b = {}
            b["dump_stopped"] = timed(pin_hs + [heapspy, "dump", "--pid", str(pid), "-o", snap, "--json"])
            b["analyze"] = timed(pin_hs + [heapspy, "analyze", snap])
            b["dump_no_stop"] = timed(pin_hs + [heapspy, "dump", "--pid", str(pid), "--no-stop", "-o", snap + "2", "--json"])
            for p in (snap, snap + "2"):
                if os.path.exists(p):
                    b.setdefault("snapshot_bytes", []).append(os.path.getsize(p))
                    os.remove(p)
            res["baseline"] = b
            time.sleep(2)

        log = os.path.join(tmp, "rounds.jsonl")
        summary = os.path.join(tmp, "summary.json")
        cmd = pin_hs + [os.path.join(a.bin, "heapspy-watch"), "--pid", str(pid),
               "--interval", str(a.interval), "--duration", str(a.duration),
               "--detect", a.detect, "--dominators-every", str(a.dominators_every),
               "--log", log, "--summary", summary]
        if a.verify:
            cmd.append("--verify")
        if a.no_mask:
            cmd.append("--no-mask")
        cmd += a.watch_args.split()
        if a.frames:
            cmd += ["--frames", a.frames]
        if a.frame_min_share is not None:
            cmd += ["--frame-min-share", str(a.frame_min_share)]
        f0, t0 = minflt(pid), time.time()
        p = subprocess.run(cmd, capture_output=True, text=True)
        t1 = time.time()
        res["watch_stderr"] = p.stderr[-4000:]
        if p.returncode != 0:
            res["watch_error"] = p.returncode
        else:
            res["watch"] = json.load(open(summary))
            rounds = [json.loads(line) for line in open(log)]
            res["rounds"] = rounds
            if rounds:
                r0, r1 = rounds[0]["unix"], rounds[-1]["unix"]
                r = rates(rate_file, r0, r1)
                faults = sum(x["target_minflt"] for x in rounds[1:])
                res["on"] = {
                    "msgs_per_s_mean": sum(r) / max(len(r), 1),
                    "msgs_per_s": r,
                    "minflt_per_s": faults / max(r1 - r0, 1e-9),
                }
                walk_end = next((float(line.split()[4].rstrip(":"))
                                 for line in p.stderr.splitlines()
                                 if line.startswith("full walk done at")), None)
                if walk_end:
                    w = rates(rate_file, t0, walk_end)
                    res["during_full_walk"] = {"msgs_per_s_mean": sum(w) / max(len(w), 1),
                                               "msgs_per_s": w}
        res["watch_wall_s"] = t1 - t0
        time.sleep(2)
        res["off_after"] = window(pid, rate_file, a.off_seconds)
    finally:
        try:
            os.kill(wl.pid, 18)  # SIGCONT, in case a run was cut short while stopped
        except ProcessLookupError:
            pass
        wl.kill()
        wl.wait()
    with open(a.out, "w") as f:
        json.dump(res, f, indent=1)
    w = res.get("watch", {})
    print(json.dumps({k: w.get(k) for k in ("full_walk", "watch_cpu_share", "watcher_maxrss_mb")}))
    print("off", res["off_before"]["msgs_per_s_mean"], "on", res.get("on", {}).get("msgs_per_s_mean"))


if __name__ == "__main__":
    main()
