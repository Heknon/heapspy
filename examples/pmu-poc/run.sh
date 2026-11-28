#!/usr/bin/env bash
# Hardware counters per Python function, in three scenarios:
#   baseline  the workload alone
#   neighbor  the same workload with L3-thrashing neighbours on the other CPUs
#   regress   the workload alone, with a 4x code regression in aggregate()
# Needs Linux, perf, Python 3.12+ (for -X perf), a C compiler, and root (or a
# permissive perf_event_paranoid).
set -euo pipefail
cd "$(dirname "$0")"
PY=${PY:-python3}
SECS=${SECS:-20}
OUT=out
mkdir -p "$OUT"

echo "== environment"
uname -r
lscpu | grep -E 'Model name|^CPU\(s\)|L3|Hypervisor' || true
$PY -V
echo "== can we count hardware events?"
STAT=$(perf stat -e cycles,instructions,cache-misses -- true 2>&1 || true)
echo "$STAT" | tail -n 8
if echo "$STAT" | grep -qE 'not supported|not counted'; then
  echo "RESULT: this machine does not expose hardware counters (no PMU access); cannot run the POC here"
  exit 0
fi

cc -O2 -o neighbor neighbor.c
NCPU=$(nproc)
EVENTS="cycles/period=2000003/,instructions/period=2000003/,cache-misses/period=20011/"

echo "== cost of sampling: baseline without perf"
taskset -c 0 $PY workload.py --seconds "$SECS" | tee "$OUT/noperf.rate.txt"

run() {
  local name=$1; shift
  echo "== $name"
  perf record -q -g -e "$EVENTS" -o "$OUT/$name.data" -- \
    taskset -c 0 $PY -X perf workload.py --seconds "$SECS" "$@" | tee "$OUT/$name.rate.json"
  perf script -i "$OUT/$name.data" -F period,event,ip,sym 2>/dev/null \
    | $PY summarize.py > "$OUT/$name.json"
}

run baseline
pids=()
for c in $(seq 1 $((NCPU - 1))); do taskset -c "$c" ./neighbor 512 & pids+=($!); done
sleep 2
run neighbor
kill "${pids[@]}" 2>/dev/null || true
wait 2>/dev/null || true
run regress --regress

$PY report.py "$OUT" | tee "$OUT/report.txt"
