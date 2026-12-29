import copy
from datetime import date, timedelta
import unittest
from unittest.mock import patch

import review
from check_visits import PAGE, RESULTS


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.page = PAGE.read_text(encoding="utf-8")
        cls.columns = review.evidence(cls.page)
        cls.pins = {key: (v, refs[0].revision) for key, (v, refs) in cls.columns.items()}
        cls.versions = {key: v for key, (v, _) in cls.pins.items()}
        cls.records = review.load_rows(RESULTS)

    def test_all_rows_and_source_changes(self):
        self.assertEqual(len(self.columns), 5)
        self.assertEqual(sum(len(refs) for _, refs in self.columns.values()), 90)
        def read(repo, rev, path):
            return [b"line"] * 50000
        self.assertEqual(review.check_sources(self.columns, self.pins, read), [])
        # The first feature changes in the new release. A shifted line is
        # grounds for a review, never a reason to publish a different claim.
        target = self.columns["B"][1][1]
        pins = dict(self.pins, B=("99.0.0", "c"*40))
        def changed(repo, rev, path):
            lines = read(repo, rev, path)
            if (repo, rev, path) == (target.repo, pins["B"][1], target.path):
                lines[target.first - 1] = b"changed"
            return lines
        findings = review.check_sources(self.columns, pins, changed)
        self.assertIn("Column B, feature 1 source changed or moved", findings)
        self.assertTrue(all(x.startswith("Column B") for x in findings))
        self.assertTrue(any("Repeat measurements" in item for item in findings))

    def test_missing_evidence_is_not_a_pass(self):
        def unavailable(*args):
            raise RuntimeError("request failed")
        findings = review.check_sources(self.columns, self.pins, unavailable)
        self.assertEqual(len(findings), 90)
        self.assertTrue(all("unavailable" in item for item in findings))

    def test_bad_path_or_pin(self):
        ref = self.columns["B"][1][1]
        for value in ("../outside", "/root/file", "a?ref=master", "bad#path"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                review.Source.parse(f"[test](https://github.com/test/project/blob/{ref.revision}/{value}#L1)")
        with self.assertRaisesRegex(ValueError, "revisions differ"):
            review.evidence(self.page.replace(ref.revision, "0"*40, 1))

    @patch("review.github")
    def test_release_tags(self, api):
        for prefix in ("version/", "v", ""):
            with self.subTest(prefix=prefix):
                api.side_effect = [
                    {"tag_name": prefix + "1.2.3", "draft": False, "prerelease": False},
                    {"object": {"type": "tag", "sha": "a"*40}},
                    {"object": {"type": "commit", "sha": "b"*40}},
                ]
                self.assertEqual(review.latest("o/r"), (prefix.removeprefix("version/") + "1.2.3", "b"*40))
                self.assertEqual(api.call_args_list[-1].args[0], "repos/o/r/git/tags/" + "a"*40)
        for tag in ("latest", "../v1.2.3", "v1.2.3-beta", "1.2.3?arg=1"):
            api.side_effect = [{"tag_name": tag, "draft": False, "prerelease": False}]
            with self.assertRaises(ValueError):
                review.latest("o/r")
        api.side_effect = [{"tag_name": "1.2.3", "draft": False, "prerelease": True}]
        with self.assertRaises(ValueError):
            review.latest("o/r")

    def test_unchanged_and_changed_winner(self):
        def diff(candidate):
            return review.compare_visits(self.records, self.versions, candidate, self.versions)
        self.assertEqual(diff(self.records), [])
        candidate = copy.deepcopy(self.records)
        for row in candidate:
            if row["case"] == "discovery_saturation_4w" and row["target"] == "B":
                row["ops"] *= 2
                row["per_second"] = round(row["ops"] / row["seconds"], 2)
        self.assertEqual(diff(candidate), ["discovery_saturation_4w (ABCDE) per_second changed from A to B."])
        for row in candidate:
            if row["case"] == "discovery_saturation_4w" and row["target"] == "B":
                row["shed"] = 1
        findings = diff(candidate)
        self.assertTrue(any("no clear lead" in item for item in findings))
        self.assertTrue(any("shed started" in item for item in findings))

    def test_order_and_comparable_hosts(self):
        pairs = review.validate(copy.deepcopy(self.records), self.versions)
        for column in "ABCD":
            for row in pairs[review.PASSWORD, column]:
                row["per_second"] = {"A": 125, "B": 135, "C": 7, "D": 8}[column]
                row["errors"] = row["shed"] = 0
        self.assertEqual(review.leader(pairs, review.PASSWORD, "AB", "per_second"), "B")
        self.assertEqual(review.leader(pairs, review.PASSWORD, "CD", "per_second"), "D")
        pairs[review.PASSWORD, "A"][0]["per_second"] = 150
        self.assertEqual(review.leader(pairs, review.PASSWORD, "AB", "per_second"), "no clear lead")

    def test_stale_or_invalid_measurements(self):
        now = date(2026, 12, 29)
        self.assertFalse(review.age_warning(now-timedelta(days=89), now))
        self.assertTrue(review.age_warning(now-timedelta(days=90), now))
        with self.assertRaises(ValueError):
            review.age_warning(now+timedelta(days=1), now)
        with self.assertRaisesRegex(ValueError, "release"):
            review.compare_visits(self.records, self.versions, self.records, dict(self.versions, C="99.0.0"))
        with self.assertRaisesRegex(ValueError, "missing visits"):
            review.compare_visits(self.records, self.versions, self.records[1:], self.versions)
