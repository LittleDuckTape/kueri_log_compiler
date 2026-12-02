"""Benchmark: naive tree-walking interpreter vs compiled bytecode (with/without optimiser).

    python tools/bench.py --sizes 10000 100000 300000

Records are parsed once up front, so the numbers measure query evaluation only
(log parsing cost is reported separately). Each timing is the best of 3 runs.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gen_logs import gen_auth  # noqa: E402

from kueri.adapters import AUTH_SCHEMA, parse_auth  # noqa: E402
from kueri.driver import compile_query, execute  # noqa: E402

QUERIES = {
    "Q1 equality": "event = failed_password",
    "Q2 regex first": "msg ~ /Failed password for (root|admin)/ AND src_ip = 203.0.113.77",
    "Q3 OR chain": "user = root OR user = admin OR user = backup OR user = test OR user = oracle",
    "Q4 mixed": "NOT NOT (event = failed_password) AND time in [2026-11-28 .. 2026-11-28] AND msg ~ /root/",
    "Q5 aggregate": "event = failed_password | top 10 src_ip",
}
ENGINES = [("tree", False, "tree"), ("vm", False, "vm-noopt"), ("vm", True, "vm-opt")]


def best_of(fn, k=3):
    best = float("inf")
    for _ in range(k):
        t = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t)
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[10_000, 100_000, 300_000])
    a = ap.parse_args()

    print("| lines | query | " + " | ".join(lbl + " (s)" for *_, lbl in ENGINES) + " | speed-up | matches |")
    print("|---|---|" + "---|" * (len(ENGINES) + 2))
    for n in a.sizes:
        lines = list(gen_auth(n, seed=1))
        t = time.perf_counter()
        records = list(parse_auth(lines))
        parse_s = time.perf_counter() - t
        print(f"| {len(records):,} | *(parse log)* | {parse_s:.3f} | | | | |", flush=True)
        for qname, q in QUERIES.items():
            times, counts = [], []
            for engine, optimized, _ in ENGINES:
                plan = compile_query(q, AUTH_SCHEMA, optimized=optimized)
                out = []
                times.append(best_of(lambda: out.append(len(list(execute(plan, records, engine))))))
                counts.append(out[-1])
            assert len(set(counts)) == 1, f"engines disagree on {qname}: {counts}"
            print(f"| {len(records):,} | {qname} | " + " | ".join(f"{x:.3f}" for x in times) +
                  f" | {times[0] / times[-1]:.2f}x | {counts[0]:,} |", flush=True)


if __name__ == "__main__":
    main()