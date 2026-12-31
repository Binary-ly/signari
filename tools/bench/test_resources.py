import copy
import unittest

import check_comparison
import check_signins
import test_comparison
import test_signins


def reading(seconds):
    group = dict(quota_us=20000, period_us=100000, cpus='0-1,4', limit_bytes=67108864,
                 cpu_us=2500, throttled_us=800, throttled_periods=2, sampled_max_bytes=11000000)
    return dict(samples=seconds+2, observed_us=seconds*1000000+200,
                application=group, database=dict(group, cpu_us=0, quota_us=15000))


def four_signins(versions):
    rows = []
    for spec in check_signins.four_plan():
        def phase(seconds):
            rate = (95, 98, 100, 102, 130)[spec['round'] - 1]
            ops = seconds * rate
            return dict(ops=ops, seconds=seconds, full_tls=ops if spec['mode'] == 'fresh' else 12,
                        per_second=rate, errors=0, shed=0, resources=reading(seconds),
                        completions=[rate * min(60, seconds - i) for i in range(0, seconds, 60)],
                        **{s: dict(p50_ms=10, p95_ms=20, p99_ms=30) for s in check_signins.SPANS})
        rows.append(dict(spec, version=versions['ABCD'.index(spec['target'])],
                         warmup=phase(spec['warmup_s']), measured=phase(spec['window_s'])))
    return rows


class FourSignins(unittest.TestCase):
    def setUp(self):
        self.versions = ('abcdef123456', '1.2.3', '2.3.4', 'v4.5.6')
        self.rows = four_signins(self.versions)

    def test_build_eight_summaries_without_pooling_transports(self):
        self.assertEqual(len(self.rows), 40)
        summaries = list(check_signins.summary(self.rows, self.versions, four=True))
        self.assertEqual(len(summaries), 8)
        for entry in summaries:
            self.assertEqual((entry['low'], entry['median_rate'], entry['high']), (95, 100, 130))
            self.assertEqual(entry['median_latency']['profile']['p99_ms'], 30)
            visits = entry['rounds']
            self.assertEqual([v['round'] for v in visits], [1, 2, 3, 4, 5])
            self.assertEqual({v['position'] for v in visits[:4]}, {1, 2, 3, 4})
            self.assertEqual(visits[-1]['order'], 'DCBA')
            self.assertEqual(visits[-1]['resources']['application']['cpu_us_per_success'],
                             2500 / visits[-1]['ops'])

    def test_require_whole_schedule_matching_resources_and_clean_signins(self):
        for rows in (self.rows[:-1], self.rows[::-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                check_signins.check(rows, self.versions, four=True)
        for change in (dict(round=True), dict(position=2), dict(order='DCBA'), dict(version='1.2.3'),
                       dict(workers=1), dict(mode='split'), dict(window_s=28), dict(secret='test')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_signins.check([dict(self.rows[0], **change)] + self.rows[1:], self.versions, four=True)
        for key in ('warmup', 'measured'):
            for field in ('missing', 'drift', 'shed', 'errors', 'full_tls'):
                rows = copy.deepcopy(self.rows)
                phase = rows[-1][key]
                if field == 'missing':
                    del phase['resources']
                elif field == 'drift':
                    phase['resources']['application']['limit_bytes'] += 1
                else:
                    phase[field] += 1
                with self.subTest(key=key, field=field), self.assertRaises(ValueError):
                    check_signins.check(rows, self.versions, four=True)


class ResourceTests(unittest.TestCase):
    def setUp(self):
        study = test_signins.PairedSignins()
        study.setUp()
        self.rows = study.rows
        self.versions = study.versions
        for row in self.rows:
            for key in ('warmup', 'measured'):
                phase = row[key]
                phase['resources'] = reading(phase['seconds'])

    def test_signins_keep_separate_phases_and_orders(self):
        visits = list(check_signins.summary(self.rows, self.versions, resources=True))
        self.assertEqual(len(visits), 24)
        for v in visits:
            for order in ('AB', 'BA'):
                work = v['by_order'][order]
                self.assertEqual(work['resources']['application']['cpu_us_per_success'], 25 / v['window_s'])
                self.assertEqual(work['warm_resources']['database']['cpu_us_per_success'], 0)
                self.assertEqual(work['resources']['database']['throttled_us'], 800)
        with self.assertRaises(ValueError):
            check_signins.check(self.rows, self.versions)

    def test_incomplete_or_unmatched_readings(self):
        for key in ('warmup', 'measured'):
            for change in (dict(samples=2), dict(samples=10**9), dict(observed_us=1),
                           dict(observed_us=10**11), dict(application=None), dict(path='private')):
                rows = copy.deepcopy(self.rows)
                rows[-1][key]['resources'].update(change)
                with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                    check_signins.check(rows, self.versions, resources=True)
            for change in (dict(cpu_us=True), dict(limit_bytes=0), dict(quota_us=10000),
                           dict(period_us=90000), dict(cpus='2-4'), dict(throttled_us=-1),
                           dict(sampled_max_bytes=0), dict(path='private')):
                rows = copy.deepcopy(self.rows)
                rows[-1][key]['resources']['database'].update(change)
                with self.subTest(key=key, change=change), self.assertRaises(ValueError):
                    check_signins.check(rows, self.versions, resources=True)

    def test_service_rounds_use_successful_operations(self):
        study = test_comparison.ComparisonTest()
        study.setUp()
        with self.assertRaises(ValueError):
            check_comparison.validate(study.records, study.versions, resources=True)
        for row in study.records:
            row['resources'] = reading(row['window_s'])
        rows = list(check_comparison.summary(study.records, study.versions, resources=True))
        self.assertEqual(len(rows), 15)
        for r in rows:
            windows = r['resources_by_round']
            self.assertEqual(len(windows), 5)
            self.assertEqual(windows[-1]['application']['cpu_us_per_success'], 2500 / 120)
            self.assertEqual(r['shed'], 10)
        for bad in (dict(cpu_us=0), dict(cpus='1-0'), dict(cpus='0-2,1'), dict(cpu_us=1<<64)):
            for row in study.records:
                row['resources']['application'].update(bad)
            with self.subTest(change=bad), self.assertRaises(ValueError):
                check_comparison.validate(study.records, study.versions, resources=True)
            for row in study.records:
                row['resources'] = reading(row['window_s'])
