import copy
import math
import unittest

from check_signins import SPANS, check, plan, summary


class PairedSignins(unittest.TestCase):
    def setUp(self):
        self.versions = ("abcdef123456", "1.2.3")
        self.rows = []
        for spec in plan():
            def phase(seconds):
                ops = seconds * 100
                tls = {"fresh": ops, "split": 2 * ops, "reused": 12}[spec["mode"]]
                bins = [6000] * (seconds // 60)
                if seconds % 60:
                    bins.append(seconds % 60 * 100)
                return dict(ops=ops, seconds=seconds, full_tls=tls, per_second=100,
                            errors=0, shed=0, completions=bins,
                            **{s: dict(p50_ms=20, p95_ms=40, p99_ms=70) for s in SPANS})
            self.rows.append(dict(spec, version=self.versions["AB".index(spec["target"])],
                                  warmup=phase(spec["warmup_s"]), measured=phase(spec["window_s"])))

    def test_both_directions_and_all_controls(self):
        self.assertEqual(len(self.rows), 48)
        groups = list(summary(self.rows, self.versions))
        self.assertEqual(len(groups), 24)
        for group in groups:
            self.assertEqual(set(group["by_order"]), {"AB", "BA"})
            self.assertEqual(group["mean_rate"], 100)
            self.assertEqual(group["by_order"]["BA"]["p99_ms"], 70)

    def test_partial_or_mismatched_studies_cannot_pass(self):
        for records in (self.rows[:-1], self.rows[::-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                check(records, self.versions)
        for change in (dict(version="main"), dict(target="B"), dict(workers=1),
                       dict(warmup_s=120), dict(password="private")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check([dict(self.rows[0], **change)] + self.rows[1:], self.versions)

    def test_bad_timing_counts_and_leaked_fields(self):
        for key in ("warmup", "measured"):
            for change in (dict(shed=1), dict(errors=1), dict(ops=True), dict(full_tls=0),
                           dict(seconds=0), dict(per_second=math.inf), dict(completions=[]),
                           dict(form=dict(p50_ms=1, p95_ms=1, p99_ms=99)), dict(secret="no")):
                rows = copy.deepcopy(self.rows)
                rows[0][key].update(change)
                with self.subTest(phase=key, change=change), self.assertRaises(ValueError):
                    check(rows, self.versions)

    def test_connections_are_checked_for_every_mode(self):
        for mode, multiplier in (("fresh", 2), ("split", 1), ("reused", 1)):
            rows = copy.deepcopy(self.rows)
            first = next(r for r in rows if r["mode"] == mode)["measured"]
            first["full_tls"] = multiplier * first["ops"]
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                check(rows, self.versions)
