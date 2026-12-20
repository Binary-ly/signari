import unittest

from check_comparison import summary, validate, PROVIDERS, WORKLOADS


class ComparisonTest(unittest.TestCase):
    def setUp(self):
        self.versions = [f'{i}.0.0' for i in range(5)]
        self.records = []
        for i, order in enumerate(('ABCDE', 'BCDEA', 'CDEAB', 'DEABC', 'EABCD')):
            for w in WORKLOADS:
                for j, p in enumerate(order):
                    self.records.append(dict(round=i+1, position=j+1, scenario=w, target=p,
                        version=self.versions[PROVIDERS.index(p)], signing='RS256/2048',
                        concurrency=4, warmup_s=2, window_s=5, ops=100+i*5, errors=0, shed=i,
                        seconds=5, per_second=20+i, p50_ms=.1, p95_ms=.4, p99_ms=.5, max_ms=2))

    def test_count_successes_and_report_throttling(self):
        rows = list(summary(self.records, self.versions))
        self.assertEqual(len(rows), 15)
        for r in rows:
            self.assertEqual((r['minimum'], r['median'], r['maximum'], r['shed']), (20, 22, 24, 10))

    def test_incomplete_or_unmatched(self):
        for change in (dict(version='latest'), dict(errors=1), dict(target='E'), dict(ops=10),
                       dict(position=3), dict(concurrency=True), dict(p99_ms=.3), dict(shed=-1),
                       dict(seconds=4, per_second=25), dict(per_second=float('nan')),
                       dict(first_error='private'), dict(signing='opaque')):
            bad = [dict(self.records[0], **change)] + self.records[1:]
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(bad, self.versions)
        for bad in (self.records[1:], self.records[::-1], self.records[:-1]+self.records[:1]):
            with self.assertRaises(ValueError):
                validate(bad, self.versions)
