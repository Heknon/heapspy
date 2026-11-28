#!/usr/bin/env bash
# Throughput of workload.py with and without a profiler. Everything, the
# profiler included, is pinned to CPU 0, so lost throughput is the
# profiler's whole cost. Rounds are interleaved to spread out noise.
set -uo pipefail
cd "$(dirname "$0")"
PY=${PY:-python3}
SECS=${SECS:-15}
ROUNDS=${ROUNDS:-3}
W="workload.py --seconds $SECS"
rate() { grep -o '"messages_per_s": [0-9]*' | grep -o '[0-9]*$'; }

for r in $(seq 1 "$ROUNDS"); do
  echo "plain $(taskset -c 0 $PY $W | rate)"
  echo "pyroscope-sdk-100hz $(taskset -c 0 $PY with_pyroscope.py --seconds "$SECS" | rate)"
  echo "py-spy-100hz $(taskset -c 0 py-spy record -r 100 -o /tmp/p.txt -f raw -- $PY $W 2>/dev/null | rate)"
  echo "py-spy-100hz-nonblocking $(taskset -c 0 py-spy record -r 100 --nonblocking -o /tmp/p.txt -f raw -- $PY $W 2>/dev/null | rate)"
done | tee bench.txt
echo "== median msg/s and cost against plain"
$PY - <<'PY'
import statistics, collections
d = collections.defaultdict(list)
for line in open("bench.txt"):
    k, *v = line.split()
    if v and v[0].isdigit():
        d[k].append(int(v[0]))
base = statistics.median(d["plain"])
for k, v in d.items():
    m = statistics.median(v)
    print(f"{k:28s} {m:8.0f} msg/s  {100 * (1 - m / base):5.1f}% slower  runs={v}")
PY
