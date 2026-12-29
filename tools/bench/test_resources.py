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
