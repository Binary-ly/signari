"""Verify the evidence file used for a five-round discovery check."""
import json
import math
import statistics
import sys


def check(records, version, workers, warmup, window):
    if not version or version in ("latest", "unknown") or len(records) != 5:
        raise ValueError("supply the exact release and all five rounds")
    for n, row in enumerate(records, start=1):
        expected = {"version": version, "warmup": warmup, "window": window}
        if row.get("scenario") != "discovery" or row.get("discovery_check") != expected:
            raise ValueError(f"round {n} lacks the expected discovery method")
        if row["round"] != n or row["concurrency"] != workers or row["target"] != records[0]["target"]:
            raise ValueError(f"round {n} differs in target, order or worker count")
        if row["ops"] <= 0 or row["errors"] != 0 or row["shed"] != 0:
            raise ValueError(f"round {n} includes errors, rejected requests or no successful requests")
        values = [row[k] for k in ("p50_ms", "p95_ms", "p99_ms", "max_ms")]
        if not all(math.isfinite(x) and x >= 0 for x in values) or sorted(values) != values:
            raise ValueError(f"round {n} has invalid latency measurements")
        if row["seconds"] <= 0 or not math.isclose(row["per_second"], row["ops"] / row["seconds"]):
            raise ValueError(f"round {n} throughput does not match the measured duration")
    rates = [row["per_second"] for row in records]
    return min(rates), statistics.median(rates), max(rates)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: python3 tools/bench/check_discovery.py records.jsonl version")
    with open(sys.argv[1], encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream]
    low, median, high = check(records, sys.argv[2], 2, "1s", "2s")
    print(f"Five discovery rounds verified. Requests per second, min {low:.1f}, median {median:.1f}, max {high:.1f}.")
