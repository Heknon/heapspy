"""Compare scenarios: per-function cycles, instructions, cache misses, CPI and
MPKI, and each scenario's change against the baseline.

Usage: report.py out/   (expects <scenario>.json and <scenario>.rate.json)
"""

import json
import sys
from pathlib import Path

FUNCS = ["parse", "enrich", "aggregate", "serialize"]


def load(d, name):
    prof = json.loads((d / f"{name}.json").read_text())
    rate = json.loads((d / f"{name}.rate.json").read_text())
    return prof, rate


def ev(prof, f, e):
    return prof.get(f, {}).get(e, 0)


def main():
    d = Path(sys.argv[1])
    names = [p.stem for p in sorted(d.glob("*.json")) if not p.stem.endswith(".rate")]
    order = [n for n in ("baseline", "neighbor", "regress") if n in names]
    data = {n: load(d, n) for n in order}
    miss = None
    for prof, _ in data.values():
        for f in prof.values():
            for e in f:
                if "miss" in e or "cache" in e:
                    miss = e
    for n in order:
        prof, rate = data[n]
        msgs = rate["messages"]
        print(f"\n== {n}: {rate['messages_per_s']} msg/s ==")
        print(f"{'function':12s} {'cycles/msg':>11s} {'instr/msg':>10s} {'CPI':>6s}"
              + (f" {'misses/msg':>11s} {'MPKI':>6s}" if miss else ""))
        for f in FUNCS + ["[no python frame]"]:
            c, i = ev(prof, f, "cycles"), ev(prof, f, "instructions")
            row = f"{f:12s} {c / msgs:11.0f} {i / msgs:10.0f} {c / i if i else 0:6.2f}"
            if miss:
                m = ev(prof, f, miss)
                row += f" {m / msgs:11.2f} {1000 * m / i if i else 0:6.2f}"
            print(row)
    if "baseline" not in data:
        return
    base, brate = data["baseline"]
    for n in order[1:]:
        prof, rate = data[n]
        print(f"\n== {n} vs baseline (ratio, per message) ==")
        print(f"{'function':12s} {'cycles':>7s} {'instr':>7s}" + (f" {'misses':>7s}" if miss else ""))
        for f in FUNCS:
            def r(e):
                b = ev(base, f, e) / brate["messages"]
                x = ev(prof, f, e) / rate["messages"]
                return x / b if b else float("nan")
            row = f"{f:12s} {r('cycles'):7.2f} {r('instructions'):7.2f}"
            if miss:
                row += f" {r(miss):7.2f}"
            print(row)


if __name__ == "__main__":
    main()
