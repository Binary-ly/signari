"""Recompute the latest comparison from the public, aggregate visit records."""
import json
import math
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
RESULTS = HERE / 'results/2026-12-28.jsonl'
PAGE = HERE.parents[1] / 'docs/comparison.md'
PASSWORD = 'primary_password_12w_reused'
FRESH = 'password_12w_fresh_tls'
MIXED = 'mixed_oidc_paced_45rps'
CONDITIONAL = 'jwks_paced_120rps_conditional'
# Workers, warm-up seconds, measurement seconds and offered rate (0 = continuous).
MACHINE = {
    MIXED: (8, 10, 40, 45),
    'jwks_paced_120rps_full': (4, 5, 25, 120),
    CONDITIONAL: (4, 5, 25, 120),
    'discovery_saturation_4w': (4, 8, 25, 0),
    'jwks_saturation_4w': (4, 8, 25, 0),
    'cc_saturation_4w': (4, 8, 30, 0),
    'cc_stress_8w': (8, 8, 30, 0),
    'cc_stress_12w': (12, 8, 30, 0),
    'cc_stress_32w': (32, 8, 30, 0),
}
LANES = {'password-code+userinfo': 1, 'session-code+userinfo': 3, 'userinfo': 15, 'client-credentials': 10}
FIELDS = set('case target host order position version workers warmup_s duration_s seconds rate fresh ops '
             'per_second errors shed overdue error_5xx p50_ms p95_ms p99_ms'.split())


def require(ok, label):
    if not ok:
        raise ValueError(label)


def schedule():
    for host, group in [('five', 'ABCDE'), ('pair', 'AB'), ('peers', 'CD')]:
        rate = 116 if host == 'pair' else 29
        cases = MACHINE if host == 'five' else {
            PASSWORD: (12, 120, 360, 0), FRESH: (12, 10, 65, 0),
            f'mixed_interactive_paced_{rate}rps': (12, 15, 65, rate)}
        for case, settings in cases.items():
            for order in (group, group[::-1]):
                for index, target in enumerate(order, 1):
                    yield (host, case, target, order, index), settings


def counts(*numbers):
    return all(type(x) is int and x >= 0 for x in numbers)


def positive(*numbers):
    return all(type(x) in (int, float) and 0 < x < math.inf for x in numbers)


def latency(row):
    return (positive(row['p50_ms'], row['p95_ms'], row['p99_ms']) and
            row['p50_ms'] <= row['p95_ms'] <= row['p99_ms'])


def validate(records, versions):
    remaining = dict(schedule())
    pairs = {}
    for i, row in enumerate(records, 1):
        label = f'line {i}'
        case, target = row['case'], row['target']
        key = (row['host'], case, target, row['order'], row['position'])
        shape = tuple(row[k] for k in ('workers', 'warmup_s', 'duration_s', 'rate'))
        require(remaining.pop(key, None) == shape and counts(*shape, row['position']), label + ' schedule')
        require(row['version'] == versions[target], label + ' release')
        require(row['fresh'] is (case == FRESH or case.endswith('_fresh_tls')), label + ' transport')
        ok, elapsed, rate = row['ops'], row['seconds'], row['per_second']
        require(counts(ok, row['errors'], row['error_5xx'], row['shed'], row['overdue']) and ok > 0, label)
        # Time is recorded to milliseconds and throughput to hundredths. Include drain time.
        require(positive(elapsed, rate) and elapsed >= row['duration_s'] - .001 and latency(row), label)
        require(ok / (elapsed + .0005) - .005 <= rate <= ok / (elapsed - .0005) + .005, label + ' throughput')
        require(row['error_5xx'] <= row['errors'], label + ' outcomes')
        if row['rate']:
            require(ok + row['errors'] + row['shed'] == row['rate'] * row['duration_s'],
                    label + ' offered load')
        require(not row['overdue'], label + ' late starts')
        extra = set()
        if case == PASSWORD:
            extra = {'minutes', 'memory_kib', 'stages'}
            require(len(row['memory_kib']) == row['duration_s'] // 60 and counts(*row['memory_kib']) and min(row['memory_kib']) > 0, label)
            require(len(row['minutes']) == row['duration_s'] // 60 and counts(*row['minutes']) and sum(row['minutes']) == ok, label)
            require(set(row['stages']) == {'auth_form', 'token_verify', 'userinfo'}, label)
            for s in row['stages'].values():
                require(set(s) == {'p50_ms', 'p99_ms'} and positive(s['p50_ms'], s['p99_ms'])
                        and s['p50_ms'] <= s['p99_ms'], label)
        if case.startswith('mixed_interactive'):
            extra = {'lanes'}
            require(set(row['lanes']) == set(LANES) and ok == 65 * row['rate'], label)
            for lane, units in LANES.items():
                s = row['lanes'][lane]
                require(set(s) == {'ops', 'errors', 'shed', 'p50_ms', 'p95_ms', 'p99_ms'} and latency(s), label)
                require(counts(s['ops'], s['errors'], s['shed']) and
                        s['ops'] == units * ok // 29 and s['errors'] == s['shed'] == 0, label)
        if case == CONDITIONAL:
            extra = {'conditional'}
            c = row['conditional']
            require(set(c) == {'etag_offered', 'full_200', 'not_modified_304', 'body_bytes'}, label)
            require(counts(c['full_200'], c['not_modified_304'], c['body_bytes']), label)
            require(c['full_200'] + c['not_modified_304'] == ok and
                    c['etag_offered'] is bool(c['not_modified_304']) and bool(c['body_bytes']) == bool(c['full_200']), label)
        require(set(row) == FIELDS | extra, label + ' unexpected field')
        pairs.setdefault((case, target), []).append(row)
    require(not remaining, 'missing visits')
    return pairs


def tables(records, releases):
    ids = 'ABCDE'
    pairs = validate(records, dict(zip(ids, [s.split()[-1] for s in releases], strict=True)))
    output = []

    def line(title, cells):
        return '| ' + ' | '.join([title, *cells]) + ' |'

    def start(title):
        output.append([line(title, releases), line('---', ['---'] * 5)])

    def measurement(label, case):
        visits = [pairs.get((case, p)) for p in ids]
        for field, heading in [('per_second', f'**{label}**'), ('p99_ms', 'p99 in ms')]:
            missing = 'External' if field == 'per_second' else '—'
            cells = [f"{mean(v[field] for v in group):,.2f}" if group else missing for group in visits]
            output[-1].append(line(heading, cells))

    start('Password sign-in')
    measurement('Reused connection', PASSWORD)
    measurement('New connection', FRESH)
    start('Service requests')
    measurement('Discovery', 'discovery_saturation_4w')
    measurement('Public keys', 'jwks_saturation_4w')
    measurement('Tokens, 4 workers', 'cc_saturation_4w')
    for workers in (8, 12, 32):
        measurement(f'Tokens, {workers} workers', f'cc_stress_{workers}w')
    return ['\n'.join(section) for section in output]


def verify(page, records):
    header = next(line for line in page.splitlines() if line.startswith('| Feature |'))
    releases = [s.strip() for s in header.split('|')[2:-1]]
    for table in tables(records, releases):
        title = table.splitlines()[0]
        require(page.count(title) == 1 and title + page.split(title, 1)[1].split('\n\n', 1)[0] == table, title)
    require(page.count('../tools/bench/results/') == 1 and '../tools/bench/results/' + RESULTS.name in page,
            'expected one current dataset')
    require([sum(row[field] for row in records) for field in ('ops', 'errors', 'shed', 'overdue')] ==
            [2592459, 131, 129804, 0], 'outcome totals')
    # Keep the public caveats tied to the right provider and workload.
    affected = {}
    for row in records:
        # The fixed historical timeout counts are specific to this publication.
        # A new lab run can have different outcomes and must report them.
        expected = 0
        if (row['case'], row['target']) == ('cc_stress_32w', 'E'):
            expected = {'ABCDE': 57, 'EDCBA': 62}[row['order']]
        require(row['errors'] - row['error_5xx'] == expected, 'unexpected timeouts')
        if row['shed'] or row['errors']:
            key = (row['target'], row['case'])
            counts_by_kind = affected.setdefault(key, [0, 0, 0])
            for i, field in enumerate(('shed', 'error_5xx', 'errors')):
                counts_by_kind[i] += row[field]
    require(affected == {
        ('A', 'jwks_saturation_4w'): [129804, 0, 0],
        ('C', PASSWORD): [0, 2, 2],
        ('C', 'cc_stress_12w'): [0, 1, 1],
        ('E', 'cc_stress_32w'): [0, 9, 128],
    }, 'unexpected refusals or errors')
    require(sum(r['ops'] for r in records if r['case'] == 'cc_stress_32w' and r['target'] == 'E') == 22,
            'unexpected success count under load')
    # Recheck the prose too. A mean can conceal a reversal between visits.
    def rates(case, target):
        return [r['per_second'] for r in records if r['case'] == case and r['target'] == target]
    for case in (PASSWORD, FRESH):
        require(max(rates(case, 'A')) < min(rates(case, 'B')), 'sign-in lead')
    for stage in ('auth_form', 'token_verify', 'userinfo'):
        def medians(target):
            return [r['stages'][stage]['p50_ms'] for r in records
                    if r['case'] == PASSWORD and r['target'] == target]
        require(min(medians('A')) > max(medians('B')), 'sign-in stage ' + stage)
    for case in ('cc_saturation_4w', 'cc_stress_8w', 'cc_stress_12w'):
        require(mean(rates(case, 'A')) < mean(rates(case, 'B')), 'token rate')
    a, b = rates('cc_stress_12w', 'A'), rates('cc_stress_12w', 'B')
    require(max(min(a), min(b)) <= min(max(a), max(b)), '12-worker overlap')
    require(min(rates('cc_stress_32w', 'A')) > max(rates('cc_stress_32w', 'B')), '32-worker lead')


if __name__ == '__main__':
    visits = [json.loads(line) for line in RESULTS.read_text().splitlines()]
    verify(PAGE.read_text(), visits)
    print(f'Checked {len(visits)} visits and two published tables.')
