"""Markdown tables from the bench.py result files of matrix.sh.

    python3 summarize.py RESULT_DIR > tables.md
"""

import glob
import json
import os
import sys


def load(d):
    out = {}
    for p in sorted(glob.glob(os.path.join(d, "*.json"))):
        try:
            out[os.path.basename(p)[:-5]] = json.load(open(p))
        except ValueError:
            pass
    return out


def f(v, nd=1):
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:,.{nd}f}"
    return f"{v:,}"


def mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def pr(r, key, stat="mean"):
    v = r.get("watch", {}).get("per_round") or {}
    return (v.get(key) or {}).get(stat)


def main():
    res = load(sys.argv[1])
    print("### Workloads\n")
    print("| run | records | RSS (MB) | objects (full walk) | edges |")
    print("|---|---:|---:|---:|---:|")
    for k, r in res.items():
        w, fw = r.get("workload", {}), r.get("watch", {}).get("full_walk", {})
        print(f"| {k} | {f(w.get('records'))} | {f(w.get('rss_mb'), 0)} | {f(fw.get('objects'))} | {f(fw.get('edges'))} |")

    print("\n### Baseline: today's heapspy\n")
    print("| shape | dump (stopped): total s | pause ms | dump --no-stop: total s | analyze s | objects |")
    print("|---|---:|---:|---:|---:|---:|")
    for k, r in res.items():
        b = r.get("baseline")
        if not b:
            continue
        print(f"| {r['args']['shape']} | {f(b['dump_stopped']['s'], 2)} | {f(b['dump_stopped'].get('pause_ms'), 0)} "
              f"| {f(b['dump_no_stop']['s'], 2)} | {f(b['analyze']['s'], 2)} | {f(b['dump_stopped'].get('objects'))} |")

    print("\n### Full walk of the watcher (target running)\n")
    print("| run | walk s | MiB read | dominators ms | graph MiB | watcher RSS after walk MiB |")
    print("|---|---:|---:|---:|---:|---:|")
    for k, r in res.items():
        fw = r.get("watch", {}).get("full_walk")
        if fw:
            print(f"| {k} | {f(fw['walk_s'], 2)} | {f(fw['walk_bytes'] / 2**20, 0)} | {f(fw['dominators_ms'], 0)} "
                  f"| {f(fw['graph_mb'], 0)} | {f(fw['watcher_maxrss_mb'], 0)} |")

    print("\n### Rounds (mean per round, round 1 excluded)\n")
    print("| run | interval s | rounds | dirty pages / heap pages | dirty share | re-read objects | +added / −freed "
          "| MiB read | detect ms | reads ms | parse+patch ms | round ms | late ms |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for k, r in res.items():
        w = r.get("watch")
        if not w or not w.get("per_round"):
            continue
        det = r["args"]["detect"]
        dirty = (f"{f(pr(r, 'dirty_pages'), 0)} / {f(pr(r, 'heap_pages'), 0)}" if det != "pooldiff"
                 else f"{f(pr(r, 'pools_changed'), 0)} pools changed")
        share = f"{100 * pr(r, 'dirty_share'):.2f}%" if det != "pooldiff" else "–"
        print(f"| {k} | {r['args']['interval']} | {w['rounds']} | {dirty} | {share} | {f(pr(r, 'reparsed'), 0)} "
              f"| +{f(pr(r, 'added'), 0)} / −{f(pr(r, 'freed'), 0)} | {f(pr(r, 'bytes_read_mb'), 1)} "
              f"| {f(pr(r, 'detect_ms'), 0)} | {f(pr(r, 'reads_ms'), 1)} | {f(pr(r, 'parse_patch_ms'), 0)} "
              f"| {f(pr(r, 'round_ms'), 0)} | {f(pr(r, 'late_ms'), 0)} |")

    print("\n### Cost to the watcher and to the target\n")
    print("| run | watcher CPU (share of one core) | watcher RSS during rounds MiB | peak RSS incl. verify MiB | graph MiB | msgs/s off (before / after) "
          "| msgs/s on | change | msgs/s during full walk | minor faults/s off | minor faults/s on |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for k, r in res.items():
        w = r.get("watch")
        if not w:
            continue
        rr = r.get("rounds") or [{}]
        off = mean([r["off_before"]["msgs_per_s_mean"], r.get("off_after", {}).get("msgs_per_s_mean")])
        on = r.get("on", {}).get("msgs_per_s_mean")
        ch = f"{100 * (on - off) / off:+.1f}%" if on and off else "–"
        dw = r.get("during_full_walk", {}).get("msgs_per_s_mean")
        foff = mean([r["off_before"]["minflt_per_s"], r.get("off_after", {}).get("minflt_per_s")])
        print(f"| {k} | {100 * w['watch_cpu_share']:.0f}% | {f(rr[-1].get('watcher_maxrss_mb'), 0)} | {f(w['watcher_maxrss_mb'], 0)} | {f(w['graph_mb'], 0)} "
              f"| {f(r['off_before']['msgs_per_s_mean'], 0)} / {f(r.get('off_after', {}).get('msgs_per_s_mean'), 0)} "
              f"| {f(on, 0)} | {ch} | {f(dw, 0)} | {f(foff, 1)} | {f(r.get('on', {}).get('minflt_per_s'), 1)} |")

    print("\n### Dominators on the cached graph\n")
    print("| run | objects | after full walk ms | at the end ms (copy + solve) | copy ms |")
    print("|---|---:|---:|---:|---:|")
    for k, r in res.items():
        w = r.get("watch")
        if not w:
            continue
        e = w.get("dominators_end", {})
        print(f"| {k} | {f(e.get('objects'))} | {f(w['full_walk']['dominators_ms'], 0)} | {f(e.get('total_ms'), 0)} "
              f"| {f(e.get('prepare_ms'), 0)} |")

    print("\n### Correctness: incremental graph vs a fresh walk of the stopped target\n")
    print("| run | catch-up round ms | fresh walk s | objects inc / fresh | only inc | only fresh "
          "| types differing | edges differing (between common objects) | sizes differing | top-20 overlap | max top-20 retained diff |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for k, r in res.items():
        v = (r.get("watch") or {}).get("verify")
        if not v:
            continue
        print(f"| {k} | {f(v['catchup_round_ms'], 0)} | {f(v['fresh_walk_s'], 1)} "
              f"| {f(v['incremental_objects'])} / {f(v['fresh_objects'])} | {f(v['only_incremental'])} "
              f"| {f(v['only_fresh'])} | {len(v['type_count_diffs'])} "
              f"| {v['edges_only_incremental_between_common'] + v['edges_only_fresh_between_common']} "
              f"| {v['common_objects_size_differs']} | {v['top20_overlap']}/20 "
              f"| {100 * v['top20_max_relative_retained_diff']:.3f}% |")
    for k, r in res.items():
        if r.get("watch_error") is not None:
            print(f"\n`{k}` failed: {r['watch_stderr'].strip().splitlines()[-1]}")


if __name__ == "__main__":
    main()
