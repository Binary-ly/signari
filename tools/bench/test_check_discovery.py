import unittest
from check_discovery import check


class DiscoveryEvidence(unittest.TestCase):
    def test_complete_and_incomplete_records(self):
        rows = [dict(round=i, target="https://localhost", concurrency=2, scenario="discovery",
                     discovery_check=dict(version="1.2.3", warmup="1s", window="2s"),
                     ops=20, seconds=2, per_second=10, errors=0, shed=0,
                     p50_ms=1, p95_ms=2, p99_ms=3, max_ms=4) for i in range(1, 6)]
        args = ("1.2.3", 2, "1s", "2s")
        self.assertEqual(check(rows, *args), (10, 10, 10))
        with self.assertRaises(ValueError):
            check(rows[:-1], *args)
        for key, value in (("errors", 1), ("shed", 1), ("round", 2), ("per_second", 11),
                           ("target", "https://other.test"), ("discovery_check", {}),
                           ("concurrency", 1), ("p99_ms", float("nan"))):
            with self.subTest(field=key), self.assertRaises(ValueError):
                check([dict(rows[0], **{key: value}), *rows[1:]], *args)
