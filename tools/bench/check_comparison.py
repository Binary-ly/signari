"""Check a complete five-round run before summarising any window."""
import argparse
import json
import math
import re
import statistics

from check_resources import check_resources, efficiency

PROVIDERS = 'ABCDE'
WORKLOADS = ('discovery', 'jwks', 'client-credentials')
SHORT = tuple((name, 4, 2, 5) for name in WORKLOADS)
SERVICES = (('discovery', 4, 8, 25), ('jwks', 4, 8, 25),
            *(('client-credentials', workers, 8, 30) for workers in (4, 8, 12, 32)))
COUNTS = ('round', 'position', 'concurrency', 'warmup_s', 'window_s', 'ops', 'errors', 'shed')
TIMES = ('seconds', 'per_second', 'p50_ms', 'p95_ms', 'p99_ms', 'max_ms')
FIELDS = set(COUNTS + TIMES + ('version', 'target', 'scenario', 'signing'))
WARM_COUNTS = ('warmup_ops', 'warmup_errors', 'warmup_shed')
CHECK_METHOD = 'each-response-v1'


def validate(records, versions, *, services=False, resources=False):
    if len(versions) != 5 or not all(re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+', v) or
                                     (i == 0 and re.fullmatch('[a-f0-9]{12}', v))
                                     for i, v in enumerate(versions)):
        raise ValueError('five pinned versions required, in table order')
    cases = SERVICES if services else SHORT
    if len(records) != 25 * len(cases):
        raise ValueError(f'expected 5 rounds × {len(cases)} workloads × 5 fixtures')
    grouped = {(p, name, workers): [] for name, workers, _, _ in cases for p in PROVIDERS}
    limits = {}
    fields = FIELDS | {'resources'} if resources else FIELDS
    # Only the historical short schedule predates per-operation validation.
    # Never let a mixture of methods count as one five-round comparison.
    checked = services or (isinstance(records[0], dict) and 'checks' in records[0])
    if checked:
        fields = fields | {'checks'}
    for index, row in enumerate(records):
        round_index, offset = divmod(index, 5 * len(cases))
        scenario, slot = divmod(offset, 5)
        target = (round_index + slot) % 5
        expected = (round_index + 1, slot + 1, PROVIDERS[target], versions[target],
                    *cases[scenario], 'RS256/2048')
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError(f'line {index+1} unexpected fields')
        if checked:
            checks = row['checks']
            if (not isinstance(checks, dict) or set(checks) != {'method', *WARM_COUNTS} or
                    checks['method'] != CHECK_METHOD or
                    not all(type(checks[k]) is int and checks[k] >= 0 for k in WARM_COUNTS) or
                    not checks['warmup_ops'] or checks['warmup_errors']):
                raise ValueError(f'line {index+1} invalid response checks or failed warm-up')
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
                not row['window_s'] - .01 <= row['seconds'] <= row['window_s'] + .5 or
                not math.isclose(row['ops'] / row['seconds'], row['per_second'])):
            raise ValueError(f'line {index+1} failed or inconsistent window')
        if resources:
            check_resources(row, limits, f'line {index+1}')
        grouped[row['target'], row['scenario'], row['concurrency']].append(row)
    return grouped


def summary(records, versions, *, services=False, resources=False):
    grouped = validate(records, versions, services=services, resources=resources)
    for (p, w, workers), rows in grouped.items():
        rates = [x['per_second'] for x in rows]
        checks = {}
        if 'checks' in rows[0]:
            checks['method'] = CHECK_METHOD
            checks['warmup_shed'] = sum(x['checks']['warmup_shed'] for x in rows)
        yield dict(target=p, scenario=w, concurrency=workers, minimum=min(rates), maximum=max(rates),
                   median=statistics.median(rates),
                   p95_ms=statistics.median(x['p95_ms'] for x in rows),
                   p99_ms=statistics.median(x['p99_ms'] for x in rows),
                   errors=sum(x['errors'] for x in rows), shed=sum(x['shed'] for x in rows),
                   **checks,
                   **({'resources_by_round': [efficiency(x) for x in rows]} if resources else {}))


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--services', action='store_true', help='expect all six service workloads')
    parser.add_argument('--resources', action='store_true', help='require matched application and database counters')
    parser.add_argument('path')
    parser.add_argument('versions', nargs=5)
    args = parser.parse_args()
    with open(args.path, encoding='utf-8') as f:
        data = [json.loads(line) for line in f]
    for entry in summary(data, args.versions, services=args.services, resources=args.resources):
        print(json.dumps(entry, sort_keys=True))
