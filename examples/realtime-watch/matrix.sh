#!/bin/sh
# The measurement matrix of docs/poc-realtime-watch.md. Needs root (ptrace,
# /proc/<pid>/mem, clear_refs) and a release build:
#   cargo build --release -p heapspy -p heapspy-watch
# Usage: matrix.sh OUTDIR [HEAP_MB]
set -eu
out=$1
mb=${2:-1024}
here=$(dirname "$0")
mkdir -p "$out"
run() { name=$1; shift; python3 "$here/bench.py" --pin --heap-mb "$mb" --out "$out/$name.json" "$@" || echo "$name failed"; }
for shape in cold hot; do
    run "$shape-baseline-pagehash-1" --shape "$shape" --interval 1 --duration 30 --detect pagehash --baseline --verify
    run "$shape-pagehash-0.25" --shape "$shape" --interval 0.25 --duration 20 --detect pagehash --verify
    run "$shape-pagehash-5" --shape "$shape" --interval 5 --duration 40 --detect pagehash --verify
    run "$shape-pooldiff-1" --shape "$shape" --interval 1 --duration 30 --detect pooldiff --verify
    run "$shape-pooldiff-0.25" --shape "$shape" --interval 0.25 --duration 20 --detect pooldiff
    run "$shape-pooldiff-5" --shape "$shape" --interval 5 --duration 40 --detect pooldiff
done
run cold-softdirty-1 --shape cold --interval 1 --duration 10 --detect softdirty --off-seconds 3

# Write tracking (userfaultfd async write-protect; needs Linux 6.7+), with
# and without the refcount mask. The workload registers its heap itself.
for shape in cold hot; do
    run "$shape-uffdwp-1" --shape "$shape" --interval 1 --duration 30 --detect uffdwp --uffd-wp --verify
    run "$shape-uffdwp-nomask-1" --shape "$shape" --interval 1 --duration 30 --detect uffdwp --uffd-wp --no-mask --verify
    run "$shape-uffdwp-0.25" --shape "$shape" --interval 0.25 --duration 20 --detect uffdwp --uffd-wp --verify
    run "$shape-uffdwp-5" --shape "$shape" --interval 5 --duration 40 --detect uffdwp --uffd-wp
done
