"""Run both schedules in a prepared, isolated lab. Never provision hosts or upload data."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import check_comparison
import check_signins
from check_resources import check_resources
from check_visits import HERE, require

SCHEMA = "quarterly-v1"
UTC = "%Y-%m-%dT%H:%M:%SZ"
COLUMNS = check_comparison.PROVIDERS
# Includes both preflights and the time for pending requests to finish.
DEADLINE = 6 * 3600


def utc_now():
    return datetime.now(timezone.utc)


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "duplicate JSON field")
    return data


def read_json(path, maximum=2 << 20):
    require(not path.is_symlink() and path.is_file(), "expected regular file")
    with path.open("rb") as source:
        raw = source.read(maximum + 1)
    require(len(raw) <= maximum, "input too large")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def versions(pins):
    require(isinstance(pins, dict) and set(pins) == set(COLUMNS), "need five pins")
    labels = []
    for key in COLUMNS:
        pin = pins[key]
        require(isinstance(pin, dict) and set(pin) == {"version", "commit"} and
                re.fullmatch("[0-9a-f]{40}", pin["commit"]), "invalid commit pin")
        label = pin["version"]
        require(label == pin["commit"][:12] if key == "A" else re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", label),
                "invalid release pin")
        labels.append(label)
    return labels


class StaleStudy(ValueError):
    """The measurements fall outside the current review period."""


def validate(study, now):
    require(isinstance(study, dict) and set(study) ==
            {"schema", "pins", "started_utc", "finished_utc", "services", "signins"} and
            study["schema"] == SCHEMA, "wrong study format")
    start, end = [datetime.strptime(study[k], UTC).replace(tzinfo=timezone.utc)
                  for k in ("started_utc", "finished_utc")]
    require(start.strftime(UTC) == study["started_utc"] and end.strftime(UTC) == study["finished_utc"],
            "timestamps must be in UTC with second precision")
    quarter = now.replace(month=1 + 3 * ((now.month - 1) // 3), day=1, hour=0, minute=0, second=0, microsecond=0)
    if start < quarter or (now.date() - start.date()).days >= 90:
        raise StaleStudy
    require(start < end <= now and (end - start).total_seconds() <= DEADLINE, "invalid study time")
    labels = versions(study["pins"])
    services, signins = study["services"], study["signins"]
    require(isinstance(services, list) and isinstance(signins, list), "expected two schedules")
    grouped = check_comparison.validate(services, labels, services=True, resources=True)
    logins = check_signins.check(signins, labels[:4], four=True)
    # Both readers check every sample within their own schedule. Compare the
    # two sets of limits too, before returning either set of results.
    limits = {}
    check_resources(services[0], limits, "services")
    check_resources(signins[0]["warmup"], limits, "sign-ins")
    minimum = sum(s["warmup_s"] + max(s["seconds"], s["window_s"]) for s in services)
    minimum += sum(s["warmup"]["seconds"] + s["measured"]["seconds"] for s in signins)
    require((end - start).total_seconds() >= int(minimum), "insufficient time for sequential visits")
    return grouped, logins


def fixtures(path, labels, password=False):
    require(not path.stat().st_mode & 0o077, "fixtures must be private")
    records = read_json(path, 32 << 10)
    require(isinstance(records, list) and len(records) == len(labels), "incorrect fixture count")
    fields = {"version", "client", "secret", "issuer"}
    for record, label in zip(records, labels):
        # Only accept the canonical keys. The driver still checks each issuer,
        # client, certificate, credential and group against the running lab.
        require(isinstance(record, dict) and fields <= set(record) and
                (set(record) == fields | {"password"} if password else set(record) <= fields | {"scope"})
                and record["version"] == label, "fixture fields or release differ")
    return records


def run(lab, output):
    require(not any(path.resolve().is_relative_to(HERE.parents[1]) for path in (lab, output)),
            "keep the lab directory and output outside the checkout")
    output.mkdir(mode=0o700)
    pins = read_json(lab / "pins.json")
    labels = versions(pins)
    services = fixtures(lab / "services.json", labels)
    signins = fixtures(lab / "signins.json", labels[:4], password=True)
    require(all(a["issuer"] == b["issuer"] for a, b in zip(services, signins)), "different deployments")
    groups = (lab / "groups").read_text(encoding="utf-8").splitlines()
    require(len(groups) == 5, "expected five group mappings")
    started = utc_now()
    # The fixed driver only talks to loopback. Credentials go to stdin.
    # Keep private mappings and diagnostics out of the review file.
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        def drive(kind, check, configs, timeout):
            mapping = Path(tmp) / kind
            mapping.write_text("\n".join(groups[:len(configs)]) + "\n", encoding="utf-8")
            command = [HERE / "bench", kind, "-services" if kind == "compare" else "-four",
                       "-port", "8443", "-ca", lab / "lab.pem", "-cgroups", mapping]
            if check:
                command.append("-check")
            elif kind == "signins":
                command.append("-run")
            path = output / (kind + (".check" if check else ".jsonl"))
            with path.open("xb") as data:
                subprocess.run(command, input=json.dumps(configs).encode(), stdout=data, check=True,
                               timeout=timeout, env={"GOMAXPROCS": "2"})
            if not check:
                return [json.loads(row, object_pairs_hook=unique) for row in path.read_bytes().splitlines()]

        drive("compare", True, services, 3 * 60)
        drive("signins", True, signins, 3 * 60)
        windows = drive("compare", False, services, 115 * 60)
        check_comparison.validate(windows, labels, services=True, resources=True)
        visits = drive("signins", False, signins, 239 * 60)
    finished = utc_now()
    study = dict(schema=SCHEMA, pins=pins, started_utc=started.strftime(UTC),
                 finished_utc=finished.strftime(UTC), services=windows, signins=visits)
    validate(study, finished)
    with (output / "quarterly.json").open("x", encoding="utf-8") as dest:
        json.dump(study, dest, allow_nan=False, separators=(",", ":"))
        dest.write("\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", required=True, type=Path, help="private directory with fixtures, pins, CA and groups")
    parser.add_argument("--output", required=True, type=Path, help="new private directory for this run")
    parser.add_argument("--run", required=True, action="store_true", help="start both studies on the prepared host")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        run(args.lab, args.output)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        group = "service" if error.cmd[1] == "compare" else "sign-in"
        stage = "preflight" if "-check" in error.cmd else "measurement"
        result = "timed out" if isinstance(error, subprocess.TimeoutExpired) else "failed"
        raise SystemExit(f"The {group} {stage} {result}. Keep the partial files for diagnosis.") from None
    except FileExistsError:
        raise SystemExit("Choose a new output directory for this run.") from None
    except OSError:
        raise SystemExit("Check the lab files, driver executable and output permissions.") from None
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise SystemExit("Check the lab inputs, measurement records, dates and resource limits.") from None
