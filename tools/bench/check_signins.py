"""Validate both orders and keep warm-up, measured and TLS cases separate."""
import argparse
import json
import math
import re
from pathlib import Path
from statistics import mean

from check_visits import counts, latency, positive, require
from check_resources import check_resources, efficiency

SPANS = ("total", "form", "exchange", "profile")
PHASE_KEYS = {"seconds", "ops", "per_second", "errors", "shed", "full_tls", "completions", *SPANS}


def plan():
    cases = []
    for mode in ("reused", "fresh", "split"):
        waits, lengths = ((6, 120), (28, 360)) if mode == "reused" else ((5, 10), (25, 65))
        cases.extend((mode, w, n) for w in waits for n in lengths)
    for order, sequence in (("AB", cases), ("BA", reversed(cases))):
        for mode, warmup, seconds in sequence:
            for target in order:
                yield dict(mode=mode, order=order, target=target, workers=12,
                           warmup_s=warmup, window_s=seconds)


def check_phase(label, data, mode, seconds, limits=None):
    expected = PHASE_KEYS if limits is None else PHASE_KEYS | {"resources"}
    require(isinstance(data, dict) and set(data) == expected, label + " unexpected fields")
    ops, elapsed, tls = data["ops"], data["seconds"], data["full_tls"]
    require(counts(ops, tls, data["errors"], data["shed"]) and ops > 0 and
            data["errors"] == data["shed"] == 0, label + " unsuccessful requests")
    require(positive(elapsed, data["per_second"]) and seconds <= elapsed <= seconds+30 and
            math.isclose(ops / elapsed, data["per_second"]), label + " wrong elapsed time or rate")
    bins = data["completions"]
    if limits is not None:
        check_resources(data, limits, label)
    require(isinstance(bins, list) and len(bins) == math.ceil(seconds/60) and
            counts(*bins) and sum(bins) == ops, label + " completion totals")
    if mode == "reused":
        require(0 < tls < ops, label + " no connection reuse")
    else:
        require(tls == ops * (2 if mode == "split" else 1), label + " wrong handshake count")
    for span in SPANS:
        times = data[span]
        require(isinstance(times, dict) and set(times) == {"p50_ms", "p95_ms", "p99_ms"} and
                latency(times), label + " invalid latency")
        require(all(times[k] <= data["total"][k] for k in times), label + " stage exceeds total")


def check(records, versions, *, resources=False):
    require(len(versions) == 2 and all(re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", v) or
            (i == 0 and re.fullmatch(r"[a-f0-9]{12}", v)) for i, v in enumerate(versions)),
            "pin both versions in column order")
    schedule = list(plan())
    require(len(records) == len(schedule), "incomplete sign-in study")
    groups = {}
    limits = {} if resources else None
    for index, (record, want) in enumerate(zip(records, schedule), 1):
        label = f"visit {index}"
        require(isinstance(record, dict) and set(record) == set(want) | {"version", "warmup", "measured"},
                label + " unexpected fields")
        require(all(type(record[k]) is type(v) and record[k] == v for k, v in want.items()),
                label + " wrong method or order")
        require(record["version"] == versions["AB".index(want["target"])], label + " wrong version")
        for key, seconds in (("warmup", want["warmup_s"]), ("measured", want["window_s"])):
            check_phase(label + " " + key, record[key], want["mode"], seconds, limits)
        group = (want["mode"], want["warmup_s"], want["window_s"], want["target"])
        groups.setdefault(group, []).append(record)
    return groups


def summary(records, versions, *, resources=False):
    # Keep the individual visits. Two orders are not a confidence interval.
    for (mode, warm, seconds, target), visits in check(records, versions, resources=resources).items():
        rows = [v["measured"] for v in visits]
        rates = [r["per_second"] for r in rows]
        yield dict(mode=mode, target=target, version=visits[0]["version"], warmup_s=warm,
                   window_s=seconds, mean_rate=mean(rates), low=min(rates), high=max(rates),
                   by_order={v["order"]: dict(rate=v["measured"]["per_second"],
                       warm_rate=v["warmup"]["per_second"], full_tls=v["measured"]["full_tls"],
                       p95_ms=v["measured"]["total"]["p95_ms"], p99_ms=v["measured"]["total"]["p99_ms"],
                       completions=v["measured"]["completions"],
                       **({"resources": efficiency(v["measured"]),
                           "warm_resources": efficiency(v["warmup"])} if resources else {}))
                             for v in visits})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resources", action="store_true", help="require matched application and database counters")
    parser.add_argument("path", type=Path)
    parser.add_argument("versions", nargs=2)
    args = parser.parse_args()
    data = [json.loads(line) for line in args.path.read_text(encoding="utf-8").splitlines()]
    for entry in summary(data, args.versions, resources=args.resources):
        print(json.dumps(entry, sort_keys=True))
