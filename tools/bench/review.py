"""Check public comparison evidence. No source from a provider is executed."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import cache
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote

import check_comparison
import check_signins
import quarterly
from check_visits import PAGE, RESULTS, PASSWORD, FRESH, MACHINE, validate, verify, require

COLUMNS = "ABCDE"
CITATION = re.compile(
    r"\[[^\]]+\]\(https://github\.com/([\w.-]+/[\w.-]+)/blob/([a-f0-9]{40})/"
    r"([\w./@-]+)#L([1-9]\d*)(?:-L([1-9]\d*))?\)", re.ASCII)
VERSION = re.compile(r"(?:version/)?(v?\d+\.\d+\.\d+)", re.ASCII)
DISPLAYED = (PASSWORD, FRESH, "discovery_saturation_4w", "jwks_saturation_4w",
             "cc_saturation_4w", "cc_stress_8w", "cc_stress_12w", "cc_stress_32w")


@dataclass(frozen=True)
class Source:
    repo: str
    revision: str
    path: str
    first: int
    last: int

    @classmethod
    def parse(cls, cell):
        match = CITATION.fullmatch(cell)
        require(match, "expected a pinned source citation")
        repo, revision, path, first, last = match.groups()
        require(not set(("", ".", "..")).intersection((repo + "/" + path).split("/")),
                "invalid source path")
        require(int(first) <= int(last or first), "backwards citation")
        return cls(repo, revision, path, int(first), int(last or first))


def table(page, marker):
    lines = page.splitlines()
    start, = (i for i, line in enumerate(lines) if line.startswith(marker))
    rows = []
    for line in lines[start:]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip("|").split("|")])
    return rows[0], rows[2:]


def evidence(page):
    headers, features = table(page, "| Feature |")
    _, providers = table(page, "| Software | Version |")
    require(len(providers) == 5 and len(features) >= 17, "incomplete comparison")
    require(len({row[0] for row in features}) == len(features), "duplicate feature")
    columns = {}
    for index, (product, version, _, link) in enumerate(providers, start=1):
        require(headers[index] == product + " " + version, "provider order changed")
        source = Source.parse(link)
        require(VERSION.fullmatch(version) or (index == 1 and version == source.revision[:12]),
                "invalid measured version")
        refs = [source]
        for row in features:
            require(len(row) == 6, "incomplete feature row")
            ref = Source.parse(row[index])
            require((ref.repo, ref.revision) == (source.repo, source.revision),
                    "feature and discovery revisions differ")
            refs.append(ref)
        columns[COLUMNS[index - 1]] = (version, refs)
    require(len({refs[0].repo for _, refs in columns.values()}) == 5, "duplicate repository")
    return columns


def github(path, raw=False):
    # Fixed API host. Never run downloaded files or put a token in an argument.
    media = "application/vnd.github.raw+json" if raw else "application/vnd.github+json"
    result = subprocess.run(["gh", "api", "--hostname", "github.com", "-H", "Accept: " + media, path],
                            timeout=40, capture_output=True)
    if result.returncode:
        raise RuntimeError("GitHub could not verify a release or file")
    return result.stdout if raw else json.loads(result.stdout)


@cache
def source_file(repo, revision, path):
    # The checkout includes the measured commit and might include a local
    # candidate that hasn't been published. Read committed blobs only.
    if repo == "Binary-ly/signari":
        result = subprocess.run(["git", "cat-file", "blob", f"{revision}:{path}"],
                                cwd=PAGE.parent, timeout=15, capture_output=True)
        if result.returncode:
            raise RuntimeError("local citation missing")
        return result.stdout.splitlines()
    return github(f"repos/{repo}/contents/{quote(path)}?ref={revision}", raw=True).splitlines()


def latest(repo):
    release = github(f"repos/{repo}/releases/latest")
    tag = release["tag_name"]
    version = VERSION.fullmatch(tag)
    require(version and not release["draft"] and not release["prerelease"], "unexpected release")
    obj = github(f"repos/{repo}/git/ref/tags/{tag}")["object"]
    # An annotated tag has its own SHA. Only the underlying commit
    # identifies the files we compare. Never follow URLs in the response.
    for _ in range(5):
        revision = obj["sha"]
        require(re.fullmatch("[0-9a-f]{40}", revision), "invalid revision")
        if obj["type"] == "commit":
            return version[1], revision
        require(obj["type"] == "tag", "invalid release tag")
        obj = github(f"repos/{repo}/git/tags/{revision}")["object"]
    raise ValueError("too many nested release tags")


def engine_revision(measured):
    def rev(spec):
        return subprocess.check_output(["git", "rev-parse", "--verify", spec],
                                       cwd=PAGE.parent, text=True).strip()
    # Pin the engine before the lab run. Adding its report must not change
    # the pin, even if the engine already differs from the published build.
    tree = rev("HEAD:engine")
    if rev(measured + ":engine") == tree:
        return measured
    revision = subprocess.check_output(["git", "rev-list", "-1", "HEAD", "--", ":(top)engine"],
                                       cwd=PAGE.parent, text=True).strip()
    require(revision and rev(revision + ":engine") == tree, "cannot identify current engine")
    return revision


def check_file(group, revision, read):
    ref = group[0][1]
    old = read(ref.repo, ref.revision, ref.path)
    new = read(ref.repo, revision, ref.path)
    changes = []
    for row, cite in group:
        block = old[cite.first-1:cite.last]
        if len(old) < cite.last:
            changes.append(row + " has an invalid original line range")
        elif block != new[cite.first-1:cite.last]:
            # A line shift still needs a human to check the surrounding code.
            matches = (i for i, line in enumerate(new) if line == block[0] and new[i:i+len(block)] == block)
            first = next(matches, None)
            if first is not None and next(matches, None) is None:
                changes.append(f"{row} cited lines moved intact to L{first+1}-L{first+len(block)}.")
            else:
                changes.append(row + " source changed or moved")
    return changes


def check_sources(columns, current, read=source_file):
    findings = []
    jobs = []
    for column, (version, refs) in columns.items():
        if column not in current:
            continue
        next_version, revision = current[column]
        if next_version.lstrip("v") != version.lstrip("v"):
            findings.append(f"Column {column} changed from {version} to {next_version}. Repeat measurements.")
        elif revision != refs[0].revision:
            findings.append(f"Column {column} has a different commit for the same version.")
        grouped = {}
        for index, ref in enumerate(refs):
            name = f"feature {index}" if index else "discovery"
            grouped.setdefault(ref.path, []).append((f"Column {column}, {name}", ref))
        jobs.extend((group, revision) for group in grouped.values())
    with ThreadPoolExecutor(max_workers=2) as workers:
        futures = [workers.submit(check_file, group, revision, read) for group, revision in jobs]
        for (group, _), future in zip(jobs, futures):
            try:
                findings.extend(future.result())
            except (RuntimeError, subprocess.TimeoutExpired):
                findings.extend(name + " source unavailable" for name, _ in group)
    return findings


def leader(pairs, case, group, metric):
    # The public green highlight requires non-overlapping ranges and
    # no refusals or errors by the leader. Only compare the same host.
    sign = 1 if metric == "per_second" else -1
    for column in group:
        own = pairs[case, column]
        if any(row["errors"] or row["shed"] for row in own):
            continue
        if min(sign * row[metric] for row in own) > max(
                sign * row[metric] for other in group if other != column for row in pairs[case, other]):
            return column
    return "no clear lead"


def changes(before, after, cases=DISPLAYED):
    findings = []
    for case in cases:
        for group in (("AB", "CD") if case in (PASSWORD, FRESH) else (COLUMNS,)):
            for metric in ("per_second", "p99_ms"):
                a, b = [leader(pairs, case, group, metric) for pairs in (before, after)]
                if a != b:
                    findings.append(f"{case} ({group}) {metric} changed from {a} to {b}.")
            for column in group:
                for field in ("errors", "shed"):
                    a, b = [any(x[field] for x in pairs[case, column]) for pairs in (before, after)]
                    if a != b:
                        findings.append(f"{case} ({column}) {field} {'started' if b else 'stopped'}.")
    return findings


def load_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def compare_visits(records, versions, candidate, requested):
    """Reject data for an older release or a different method before comparing."""
    return changes(validate(records, versions), validate(candidate, requested))


def release_pins(current):
    require(set(current) == set(COLUMNS), "need all five revisions to pin a study")
    return {k: {"version": v, "commit": revision} for k, (v, revision) in current.items()}


def compare_services(records, versions, candidate, current, pins):
    """Compare leads within each study. Never pool visits from different studies."""
    require(pins == release_pins(current), "release or commit changed since the study was prepared")
    grouped = check_comparison.validate(candidate, [pins[k]["version"] for k in COLUMNS],
                                        services=True, resources=True)
    return service_changes(validate(records, versions), grouped)


def service_changes(before, grouped):
    after = {}
    notes = []
    cases = []
    for name, workers, warm, seconds in check_comparison.SERVICES:
        case = {"discovery": "discovery_saturation_4w", "jwks": "jwks_saturation_4w",
                "client-credentials": ("cc_saturation_4w" if workers == 4 else f"cc_stress_{workers}w")}[name]
        require(MACHINE[case] == (workers, warm, seconds, 0), "service schedules differ")
        cases.append(case)
        for column in COLUMNS:
            rows = grouped[column, name, workers]
            after[case, column] = rows
            shed = sum(x["checks"]["warmup_shed"] for x in rows)
            if shed:
                notes.append(f"{case} ({column}) had {shed} warm-up refusals.")
    require(set(cases) == set(DISPLAYED) - {PASSWORD, FRESH}, "incomplete service review")
    return changes(before, after, cases) + notes


def compare_signins(records, versions, candidate, current, pins):
    """Compare only within the two original pairs, separately for each transport."""
    require(pins == release_pins(current), "release or commit changed since the study was prepared")
    grouped = check_signins.check(candidate, [pins[k]["version"] for k in "ABCD"], four=True)
    return signin_changes(validate(records, versions), grouped)


def signin_changes(before, grouped):
    after = {}
    for (mode, warm, seconds, column), visits in grouped.items():
        case = {"reused": PASSWORD, "fresh": FRESH}[mode]
        require(all((r["workers"], r["warmup_s"], r["duration_s"]) == (12, warm, seconds)
                    for r in before[case, column]), "sign-in schedules differ")
        after[case, column] = [dict(per_second=m["per_second"], p99_ms=m["total"]["p99_ms"],
                                    errors=m["errors"], shed=m["shed"])
                               for m in (v["measured"] for v in visits)]
    return changes(before, after, (PASSWORD, FRESH))


def review_quarter(path, current, before, now):
    def reject(reason):
        return ("No new leads were calculated.",
                [reason + " Run both studies with current pins and review the results."])

    if not path.exists():
        return reject("This quarter's lab measurements are missing.")
    try:
        study = quarterly.read_json(path)
        services, signins = quarterly.validate(study, now)
    except quarterly.StaleStudy:
        return reject("The lab measurements are stale or from a previous quarter.")
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        # Never copy input, exception messages or arbitrary field names into issues.
        return reject("The lab file failed validation. Check both schedules, times and resource limits.")
    if study["started_utc"][:10] < RESULTS.stem:
        return reject("The lab measurements predate the published study.")
    if set(current) != set(COLUMNS) or study["pins"] != release_pins(current):
        return reject("The lab pins differ from the latest verified builds or could not be verified.")
    scope = (f"Compared 150 service windows and 40 sign-in visits from {study['finished_utc'][:10]} "
             "with the published results. The five rounds and two original orders use different methods. "
             "Sign-in changes are limited to the original pairs AB and CD.")
    return scope, service_changes(before, services) + signin_changes(before, signins)


def age_warning(measured, today):
    days = (today - measured).days
    require(days >= 0, "measurement date in the future")
    return [f"The published visits are {days} days old. Repeat both orders."] if days >= 90 else []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", type=Path, help="new visits from a separate, isolated lab")
    mode.add_argument("--service-study", type=Path, help="five verified rounds with resource measurements")
    mode.add_argument("--sign-in-study", type=Path, help="four password providers on one host over five rounds")
    mode.add_argument("--quarterly", type=Path, help="require both studies for this quarter with matching limits")
    mode.add_argument("--save-pins", type=Path, help="save current releases and commits before measuring")
    parser.add_argument("--pins", type=Path, help="original release labels and commits for a five-round study")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if bool(args.service_study or args.sign_in_study) != bool(args.pins):
        parser.error("supply --pins with either --service-study or --sign-in-study")
    for path in (args.pins, args.candidate, args.service_study, args.sign_in_study, args.save_pins, args.quarterly):
        if path and args.report.resolve() == path.resolve():
            parser.error("use a separate report file")
    page = PAGE.read_text(encoding="utf-8")
    records = load_rows(RESULTS)
    verify(page, records)
    columns = evidence(page)
    now = datetime.now(timezone.utc)
    today = now.date()
    findings = age_warning(date.fromisoformat(RESULTS.stem), today)
    current = {}
    for key, (version, refs) in columns.items():
        # Compare the measured local build with the actual checked-out source.
        if key == "A":
            rev = engine_revision(refs[0].revision)
            current[key] = (rev[:12], rev)
            continue
        try:
            current[key] = latest(refs[0].repo)
        except (KeyError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            findings.append(f"Column {key} latest release could not be verified.")
    findings.extend(check_sources(columns, current))
    versions = {k: v for k, (v, _) in columns.items()}
    if args.quarterly:
        scope, notes = review_quarter(args.quarterly, current, validate(records, versions), now)
        findings.extend(notes)
    elif args.candidate:
        require(len(current) == 5, "cannot verify new visits without all five revisions")
        findings.extend(compare_visits(records, versions,
                                        load_rows(args.candidate), {k: v for k, (v, _) in current.items()}))
        scope = "Compared new lab visits with the published visits."
    elif args.sign_in_study:
        pins = json.loads(args.pins.read_text(encoding="utf-8"))
        findings.extend(compare_signins(records, versions, load_rows(args.sign_in_study), current, pins))
        scope = ("Compared five sign-in rounds on one host with the published two orders. "
                 "Only compare within the original pairs AB and CD. Review changes in light of "
                 "the different methods. Service requests were not measured again.")
    elif args.service_study:
        pins = json.loads(args.pins.read_text(encoding="utf-8"))
        findings.extend(compare_services(records, versions, load_rows(args.service_study), current, pins))
        scope = ("Compared service leads in five rotating rounds with the published two orders. "
                 "The methods differ. Review each change before drawing conclusions. "
                 "Password sign-ins were not measured again.")
    else:
        if args.save_pins:
            pins = release_pins(current)
            with args.save_pins.open("x", encoding="utf-8") as output:
                json.dump(pins, output, indent=2)
                output.write("\n")
        scope = "Recomputed the published tables. No fresh lab measurements were supplied."
    report = ["## Comparison review", "", f"Measured {RESULTS.stem}. Checked {today}.",
              scope,
              "Columns A through E follow the published page. Feature numbers start at one.",
              "Source changes need human review. No verdict has been published.", ""]
    report.extend("- " + item for item in findings)
    args.report.write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"Checked {len(records)} published visits. Findings for review: {len(findings)}.")
    return 10 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
