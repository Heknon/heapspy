"""Attribute sampled hardware events to Python functions.

Reads `perf script -F period,event,ip,sym` output (recorded with -g and
`python -X perf`). Each sample is charged to the innermost Python frame on
its call chain (`py::<func>:<file>` symbols from CPython's perf map).
Writes one JSON object: {func: {event: count}} with counts = sum of periods.
"""

import json
import re
import sys
from collections import defaultdict

HEADER = re.compile(r"^\s*(\d+)\s+([A-Za-z0-9_\-.]+)[:/]")


def parse(lines):
    out = defaultdict(lambda: defaultdict(int))
    period = event = None
    frames = []

    def flush():
        if event is None:
            return
        func = "[no python frame]"
        for sym in frames:
            if sym.startswith("py::"):
                func = sym[4:].split(":", 1)[0]
                break
        out[func][event] += period

    for line in lines:
        if not line.strip():
            continue
        # Frames start with a tab; a sample header starts with the
        # right-aligned period.
        m = None if line.startswith("\t") else HEADER.match(line)
        if m:
            flush()
            period, event = int(m.group(1)), m.group(2)
            frames = []
        else:
            parts = line.split(None, 1)
            if len(parts) == 2:
                frames.append(parts[1].split("+0x", 1)[0].split(" (", 1)[0].strip())
    flush()
    return {f: dict(e) for f, e in out.items()}


if __name__ == "__main__":
    json.dump(parse(sys.stdin), sys.stdout, indent=1)
