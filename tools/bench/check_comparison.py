"""Check all 75 windows, then summarise the successful operations in each."""
import json
import math
import re
import statistics
import sys

PROVIDERS = 'ABCDE'
WORKLOADS = ('discovery', 'jwks', 'client-credentials')
COUNTS = ('round', 'position', 'concurrency', 'warmup_s', 'window_s', 'ops', 'errors', 'shed')
TIMES = ('seconds', 'per_second', 'p50_ms', 'p95_ms', 'p99_ms', 'max_ms')
FIELDS = set(COUNTS + TIMES + ('version', 'target', 'scenario', 'signing'))


def validate(records, versions):
    if len(versions) != 5 or not all(re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+', v) for v in versions):
        raise ValueError('five release numbers required, in table order')
    if len(records) != 75:
        raise ValueError('expected 5 rounds × 3 workloads × 5 fixtures')
    grouped = {(p, w): [] for w in WORKLOADS for p in PROVIDERS}
    for index, row in enumerate(records):
        round_index, offset = divmod(index, 15)
        scenario, slot = divmod(offset, 5)
        target = (round_index + slot) % 5
        expected = (round_index + 1, slot + 1, PROVIDERS[target], versions[target],
                    WORKLOADS[scenario], 4, 2, 5, 'RS256/2048')
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError(f'line {index+1} unexpected fields')
        actual = tuple(row[k] for k in ('round', 'position', 'target', 'version', 'scenario',
                                         'concurrency', 'warmup_s', 'window_s', 'signing'))
        if expected != actual:
            raise ValueError(f'line {index+1} method, order or release changed')
        if not all(type(row[k]) is int and row[k] >= 0 for k in COUNTS):
            raise ValueError(f'line {index+1} invalid count')
        if not all(type(row[k]) in (int, float) and math.isfinite(row[k]) and row[k] >= 0 for k in TIMES):
            raise ValueError(f'line {index+1} invalid measurement')
        latency = [row[k] for k in TIMES[2:]]
        if (latency != sorted(latency) or not row['ops'] or row['errors'] or
                not 4.99 <= row['seconds'] <= 5.5 or
                not math.isclose(row['ops'] / row['seconds'], row['per_second'])):
            raise ValueError(f'line {index+1} failed or inconsistent window')
        grouped[row['target'], row['scenario']].append(row)
    return grouped


def summary(records, versions):
    for (p, w), rows in validate(records, versions).items():
        rates = [x['per_second'] for x in rows]
        yield dict(target=p, scenario=w, minimum=min(rates), maximum=max(rates),
                   median=statistics.median(rates),
                   p99_ms=statistics.median(x['p99_ms'] for x in rows),
                   errors=sum(x['errors'] for x in rows), shed=sum(x['shed'] for x in rows))


def table(records, releases):
    """Render the performance section. The header uses the same version pins as the feature table."""
    versions = [entry.rsplit(' ', 1)[1] for entry in releases]
    cells = {(r['scenario'], r['target']): r for r in summary(records, versions)}
    lines = []

    def row(name, values):
        lines.append('| ' + ' | '.join([name, *values]) + ' |')

    row('Measurement', releases)
    row('---', ['---'] * len(releases))
    for name, key in zip(('Discovery', 'Public keys', 'Client credentials'), WORKLOADS):
        results = [cells[key, p] for p in PROVIDERS]
        row(f'**{name} per second**', [f"{r['median']:,.0f}" for r in results])
        row('Low to high', [f"{r['minimum']:,.0f}–{r['maximum']:,.0f}" for r in results])
        row('p99 in ms', [f"{r['p99_ms']:,.2f}" for r in results])
        row('HTTP 429 responses', [f"{r['shed']:,}" for r in results])
    return '\n'.join(lines)


if __name__ == '__main__':
    if len(sys.argv) != 7:
        sys.exit('usage: check_comparison.py results.jsonl versionA versionB versionC versionD versionE')
    with open(sys.argv[1], encoding='utf-8') as f:
        data = [json.loads(line) for line in f]
    for entry in summary(data, sys.argv[2:]):
        print(json.dumps(entry, sort_keys=True))
