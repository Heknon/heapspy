"""A message processor shaped like a high-rate consumer.

Each message goes through four functions with different memory behaviour:

- parse:     json.loads of a small payload. Touches little memory (cache-friendly).
- enrich:    random lookups into a large state dict. Cache-sensitive: the
             working set is sized to be around the size of a server's L3.
- aggregate: arithmetic on locals. Touches almost no memory.
- serialize: json.dumps of a small result.

--regress makes aggregate do 4x the work: a code regression in one function.
Prints messages per second at the end.
"""

import argparse
import json
import random
import time


def build_state(entries):
    rng = random.Random(1)
    state = {}
    for i in range(entries):
        state[f"user-{i}"] = {"tier": rng.randrange(5), "score": rng.random(), "seen": 0}
    return state


def parse(raw):
    return json.loads(raw)


def enrich(msg, state, keys, rng):
    total = 0.0
    # Several dependent random lookups per message, like joining a message
    # against in-memory state.
    for _ in range(8):
        rec = state[keys[rng.randrange(len(keys))]]
        rec["seen"] += 1
        total += rec["score"] * rec["tier"]
    msg["enriched"] = total
    return msg


def aggregate(msg, rounds):
    acc = 0
    v = msg["value"]
    for i in range(rounds):
        acc = (acc * 31 + v + i) & 0xFFFFFFFF
    msg["agg"] = acc
    return msg


def serialize(msg):
    return json.dumps(msg)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--entries", type=int, default=150_000)
    ap.add_argument("--regress", action="store_true")
    args = ap.parse_args()

    state = build_state(args.entries)
    keys = list(state)
    rng = random.Random(2)
    rounds = 200 * (4 if args.regress else 1)
    payloads = [json.dumps({"id": i, "value": i * 7, "kind": "evt", "tags": ["a", "b"]})
                for i in range(1000)]

    n = 0
    start = time.perf_counter()
    deadline = start + args.seconds
    while True:
        for raw in payloads:
            msg = parse(raw)
            msg = enrich(msg, state, keys, rng)
            msg = aggregate(msg, rounds)
            serialize(msg)
        n += len(payloads)
        if time.perf_counter() >= deadline:
            break
    elapsed = time.perf_counter() - start
    print(json.dumps({"messages": n, "seconds": round(elapsed, 2),
                      "messages_per_s": round(n / elapsed)}))


if __name__ == "__main__":
    main()
