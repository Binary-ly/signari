"""Recompute the December 25 comparison from the public, aggregate visit records."""
import json
import math
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
RESULTS = HERE / 'results/2026-12-25.jsonl'
PAGE = HERE.parents[1] / 'docs/comparison.md'
PASSWORD = 'primary_password_12w_reused'
FRESH = 'password_12w_fresh_tls'
MIXED = 'mixed_oidc_paced_45rps'
CONDITIONAL = 'jwks_paced_120rps_conditional'
INTROSPECT = 'introspect_paced_35rps'
# Workers, warm-up seconds, nominal measurement seconds, offered requests/s (0 = closed loop).
MACHINE = {
    MIXED: (8, 15, 70, 45),
    'cc_paced_35rps_reused': (8, 8, 35, 35),
    'cc_paced_35rps_fresh_tls': (8, 8, 35, 35),
    'discovery_paced_120rps': (4, 5, 32, 120),
    'jwks_paced_120rps_full': (4, 5, 32, 120),
    CONDITIONAL: (4, 5, 32, 120),
    'cc_saturation_4w': (4, 8, 35, 0),
    'discovery_saturation_4w': (4, 8, 32, 0),
    'jwks_saturation_4w': (4, 8, 32, 0),
    'cc_stress_12w': (12, 8, 35, 0),
    INTROSPECT: (4, 5, 32, 35),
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
            PASSWORD: (12, 180, 1200, 0), FRESH: (12, 10, 65, 0),
            f'mixed_interactive_paced_{rate}rps': (12, 15, 65, rate)}
        for case, settings in cases.items():
            targets = 'AC' if case == INTROSPECT else group
            for order in (targets, targets[::-1]):
                name = order
                if case == INTROSPECT:
                    name = 'forward' if order == 'AC' else 'reverse'
                for index, target in enumerate(order, 1):
                    yield (host, case, target, name, index), settings


def counts(*numbers):
    return all(type(x) is int and x >= 0 for x in numbers)


def latency(row):
    return 0 < row['p50_ms'] <= row['p95_ms'] <= row['p99_ms'] < math.inf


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
        require(elapsed >= row['duration_s'] - .001 and math.isfinite(elapsed) and latency(row), label)
        require(ok / (elapsed + .0005) - .005 <= rate <= ok / (elapsed - .0005) + .005, label + ' throughput')
        require(row['errors'] == row['error_5xx'] and not row['overdue'], label + ' outcomes')
        extra = set()
        if case == PASSWORD:
            extra = {'minutes', 'memory_kib', 'stages'}
            require(len(row['memory_kib']) == 20 and counts(*row['memory_kib']) and min(row['memory_kib']) > 0, label)
            require(len(row['minutes']) == 20 and counts(*row['minutes']) and sum(row['minutes']) == ok, label)
            require(set(row['stages']) == {'auth_form', 'token_verify', 'userinfo'}, label)
            for s in row['stages'].values():
                require(set(s) == {'p50_ms', 'p99_ms'} and 0 < s['p50_ms'] <= s['p99_ms'] < math.inf, label)
        if case.startswith('mixed_interactive'):
            extra = {'lanes'}
            require(set(row['lanes']) == set(LANES) and ok == 65 * row['rate'], label)
            for lane, units in LANES.items():
                s = row['lanes'][lane]
                require(set(s) == {'ops', 'errors', 'shed', 'p50_ms', 'p95_ms', 'p99_ms'} and latency(s), label)
                require(s['ops'] == units * ok // 29 and s['errors'] == s['shed'] == 0, label)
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

    def row(label, metric, missing='—'):
        cells = []
        for p in ids:
            case = scenario
            if case == 'interactive':
                case = 'mixed_interactive_paced_116rps' if p in 'AB' else 'mixed_interactive_paced_29rps'
            v = pairs.get((case, p))
            cells.append(metric(v) if v else missing)
        output[-1].append(line(label, cells))

    def value(field, digits=2):
        return lambda v: f'{mean(item[field] for item in v):,.{digits}f}'

    def span(v):
        rates = [item['per_second'] for item in v]
        return f'{min(rates):,.2f}–{max(rates):,.2f}'

    start('Password sign-in')
    scenario = PASSWORD
    row('**Sign-ins per second**', value('per_second'), 'External')
    row('Low to high', span)
    row('Successful sign-ins', lambda v: f"{sum(x['ops'] for x in v):,}")
    for stat in ('p50', 'p95', 'p99'):
        row(stat + ' in ms', value(stat + '_ms'))
    row('Server errors', lambda v: str(sum(x['error_5xx'] for x in v)))
    row('HTTP 429 responses', lambda v: str(sum(x['shed'] for x in v)))
    for stage, title in [('auth_form', 'Sign-in form'), ('token_verify', 'Token exchange and checks'),
                         ('userinfo', 'Profile request')]:
        row(title + ' p99 in ms', lambda v: f"{mean(x['stages'][stage]['p99_ms'] for x in v):,.2f}")
    scenario = FRESH
    row('**Sign-ins/s, new connection**', value('per_second'), 'External')
    row('p99 in ms', value('p99_ms'))
    start('Mixed sign-in traffic')
    scenario = 'interactive'
    row('**Target requests/s**', value('rate', 0), 'External')
    for name, title in zip(LANES, ['Password', 'Existing session', 'Profile request', 'Client credentials']):
        row(title + ' p99 in ms', lambda v: f"{mean(x['lanes'][name]['p99_ms'] for x in v):,.2f}")

    start('Fixed request rate')
    for scenario, title in zip([MIXED, 'cc_paced_35rps_reused', 'cc_paced_35rps_fresh_tls',
                                'discovery_paced_120rps', 'jwks_paced_120rps_full', CONDITIONAL, INTROSPECT], [
            'Mixed traffic', 'Token, reused connection', 'Token, new connection',
            'Discovery', 'Public keys', 'Check for key changes', 'Token introspection']):
        row(f'**{title}**', value('per_second'), 'Not tested')
        row('p50 in ms', value('p50_ms'))
        row('p95 in ms', value('p95_ms'))
        row('p99 in ms', value('p99_ms'))
        if scenario == CONDITIONAL:
            row('HTTP 304 responses', lambda v: f"{sum(x['conditional']['not_modified_304'] for x in v):,}")
            row('Response bodies in MiB', lambda v: f"{sum(x['conditional']['body_bytes'] for x in v) / 2**20:.1f}")

    start('Continuous requests')
    for scenario, title in [('discovery_saturation_4w', 'Discovery'), ('jwks_saturation_4w', 'Public keys'),
                            ('cc_saturation_4w', 'Tokens with 4 workers'), ('cc_stress_12w', 'Tokens with 12 workers')]:
        row(f'**{title} per second**', value('per_second'))
        row('Low to high', span)
        row('p50 in ms', value('p50_ms'))
        row('p95 in ms', value('p95_ms'))
        row('p99 in ms', value('p99_ms'))
        row('HTTP 429 responses', lambda v: f"{sum(x['shed'] for x in v):,}")
    return ['\n'.join(section) for section in output]


def verify(page, records):
    header = next(line for line in page.splitlines() if line.startswith('| Feature |'))
    releases = [s.strip() for s in header.split('|')[2:-1]]
    for table in tables(records, releases):
        title = table.splitlines()[0]
        require(page.count(title) == 1 and title + page.split(title, 1)[1].split('\n\n', 1)[0] == table, title)
    require(sum(x['ops'] for x in records) == 2_999_829, 'successful operations')
    require(sum(x['errors'] for x in records) == 3 and sum(x['shed'] for x in records) == 204330, 'outcome totals')


if __name__ == '__main__':
    visits = [json.loads(line) for line in RESULTS.read_text().splitlines()]
    verify(PAGE.read_text(), visits)
    print(f'Checked {len(visits)} visits and four published tables.')
