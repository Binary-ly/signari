import copy
import json
from pathlib import Path
import tempfile
from datetime import date, timedelta
import unittest
from unittest.mock import patch

import review
import check_comparison
from test_resources import four_signins, reading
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

    def service_study(self):
        rows = []
        for i in range(5):
            order = review.COLUMNS[i:] + review.COLUMNS[:i]
            for case, workers, warm, duration in check_comparison.SERVICES:
                for position, column in enumerate(order, 1):
                    rate = 200 if column == 'B' else 100
                    rows.append(dict(round=i+1, position=position, scenario=case, target=column,
                                     version=self.versions[column], concurrency=workers, signing="RS256/2048",
                                     warmup_s=warm, window_s=duration, seconds=duration,
                                     ops=duration*rate, per_second=rate, errors=0, shed=0,
                                     p50_ms=1, p95_ms=2, p99_ms=3, max_ms=10,
                                     checks=dict(method="each-response-v1", warmup_ops=1000,
                                                 warmup_shed=0, warmup_errors=0),
                                     resources=reading(duration)))
        return rows

    def test_service_review_checks_the_current_pins_and_disjoint_ranges(self):
        rows = self.service_study()
        pins = review.release_pins(self.pins)

        def findings():
            return review.compare_services(self.records, self.versions, rows, self.pins, pins)
        self.assertIn("discovery_saturation_4w (ABCDE) per_second changed from A to B.", findings())
        self.assertFalse(any("password" in note for note in findings()))
        second = next(row for row in rows if row["scenario"] == "discovery" and row["target"] == "B")
        second["checks"]["warmup_shed"] = 3
        second["shed"] = 1
        notes = findings()
        self.assertIn("discovery_saturation_4w (B) had 3 warm-up refusals.", notes)
        self.assertIn("discovery_saturation_4w (ABCDE) per_second changed from A to no clear lead.", notes)
        second["resources"]["application"]["quota_us"] += 1
        with self.assertRaisesRegex(ValueError, "limits"):
            findings()
        second["resources"] = reading(second["window_s"])
        rows[-1]["version"] = "0.0.1"
        with self.assertRaisesRegex(ValueError, "release"):
            findings()
        pins["B"]["commit"] = "a"*40
        with self.assertRaisesRegex(ValueError, "commit changed"):
            findings()
        with self.assertRaisesRegex(ValueError, "five revisions"):
            review.release_pins({"A": self.pins["A"]})

    def test_signin_review_keeps_original_pairs_and_requires_current_revisions(self):
        rows = four_signins([self.versions[c] for c in "ABCD"])
        pins = review.release_pins(self.pins)

        def findings():
            return review.compare_signins(self.records, self.versions, rows, self.pins, pins)

        notes = findings()
        self.assertTrue(notes)
        self.assertTrue(all(any(group in note for group in ("(AB)", "(CD)", "(C)")) for note in notes))
        self.assertFalse(any("saturation" in note for note in notes))
        rows[-1]["measured"]["shed"] += 1
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            findings()
        rows[-1]["measured"]["shed"] = 0
        pins["C"]["commit"] = "a"*40
        with self.assertRaisesRegex(ValueError, "commit changed"):
            findings()

    def test_service_review_round_trip_and_protected_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            report, pins, data = (Path(folder) / s for s in ("report", "pins", "rows"))
            data.write_text("".join(json.dumps(row)+"\n" for row in self.service_study()), encoding="utf-8")
            def run(*args):
                versions = [self.pins[c] for c in "BCDE"]
                with patch("sys.argv", ["review", "--report", str(report), *map(str, args)]), \
                     patch("review.latest", side_effect=versions), \
                     patch("review.engine_revision", return_value=self.pins["A"][1]), \
                     patch("review.check_sources", return_value=[]):
                    return review.main()
            self.assertIn(run("--save-pins", pins), (0, 10))
            self.assertEqual(json.loads(pins.read_text()), review.release_pins(self.pins))
            with self.assertRaises(FileExistsError):
                run("--save-pins", pins)
            self.assertEqual(run("--service-study", data, "--pins", pins), 10)
            body = report.read_text()
            self.assertIn("Password sign-ins were not measured again", body)
            self.assertIn("changed from A to B", body)
            rows = four_signins([self.versions[c] for c in "ABCD"])
            data.write_text("".join(json.dumps(row)+"\n" for row in rows), encoding="utf-8")
            self.assertEqual(run("--sign-in-study", data, "--pins", pins), 10)
            body = report.read_text()
            self.assertIn("original pairs AB and CD", body)
            self.assertNotIn("discovery_saturation", body)
