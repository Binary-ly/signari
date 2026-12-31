import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import quarterly
import review
import test_review
from test_resources import four_signins


class QuarterlyTests(unittest.TestCase):
    def setUp(self):
        base = test_review.ReviewTests
        base.setUpClass()
        self.pins = review.release_pins(base.pins)
        self.start = datetime(2027, 1, 1, 1, tzinfo=timezone.utc)
        self.end = self.start.replace(hour=6)
        self.services = base().service_study()
        self.signins = four_signins([base.versions[c] for c in "ABCD"])
        self.study = dict(schema="quarterly-v1", pins=self.pins, services=self.services, signins=self.signins,
                          started_utc="2027-01-01T01:00:00Z", finished_utc="2027-01-01T06:00:00Z")

    def test_reject_mixed_limits_and_invalid_dates(self):
        quarterly.validate(self.study, self.end)
        for change in [
            {"finished_utc": "2027-01-01T01:00:00Z"},
            {"finished_utc": "2027-01-01T05:35:49Z"},
            {"finished_utc": "2027-01-01T06:00:01Z"},
            {"started_utc": "2026-12-31T23:00:00Z"},
            {"schema": "other"}, {"signins": []}, {"services": self.services[::-1]},
            {"pins": dict(self.pins, A=dict(self.pins["A"], commit="0"*40))},
        ]:
            with self.subTest(key=list(change)), self.assertRaises(ValueError):
                quarterly.validate(dict(self.study, **change), self.end)
        for month, day in ((4, 1), (12, 31)):
            with self.assertRaises(ValueError):
                quarterly.validate(self.study, self.end.replace(month=month, day=day))
        for visit in self.signins:
            for phase in ("warmup", "measured"):
                visit[phase]["resources"]["application"]["quota_us"] += 1
        with self.assertRaisesRegex(ValueError, "limits"):
            quarterly.validate(self.study, self.end)

    def test_no_ambiguous_or_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "study"
            source.write_text('{"a":{"b": 0, "b": 1}}')
            with self.assertRaises(ValueError):
                quarterly.read_json(source)
            source.write_text("{}" + " " * (2 << 20))
            with self.assertRaises(ValueError):
                quarterly.read_json(source)
            link = Path(folder) / "alias"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                quarterly.read_json(link)

    def lab(self, lab):
        (lab / "pins.json").write_text(json.dumps(self.pins))
        (lab / "lab.pem").write_text("test certificate")
        (lab / "groups").write_text("".join(f"{c} lab/{c} lab/db{c}\n" for c in "ABCDE"))
        for columns, name in (("ABCDE", "services"), ("ABCD", "signins")):
            configs = [dict(version=self.pins[c]["version"], issuer=f"https://{c.lower()}.test",
                            client="test", secret="private-example") for c in columns]
            if name == "signins":
                for cfg in configs:
                    cfg["password"] = "synthetic"
            path = lab / (name + ".json")
            path.write_text(json.dumps(configs))
            path.chmod(0o600)

    def test_both_preflights_before_timing_and_no_credentials_in_output(self):
        steps = []

        def driver(cmd, *, input, env, timeout, check, stdout, **kwargs):
            steps.append((cmd[1], "-check" in cmd))
            self.assertNotIn("private-example", " ".join(map(str, cmd)))
            self.assertNotIn("GH_TOKEN", env)
            self.assertTrue(check)
            self.assertGreater(timeout, 0)
            group_count = len(Path(cmd[cmd.index("-cgroups") + 1]).read_text().splitlines())
            self.assertEqual(len(json.loads(input)), group_count)
            self.assertEqual(cmd[cmd.index("-port") + 1], "8443")
            if cmd[1] == "compare":
                self.assertIn("-services", cmd)
                self.assertEqual(group_count, 5)
                data = self.services
            else:
                self.assertIn("-four", cmd)
                self.assertEqual(group_count, 4)
                data = self.signins
            if "-check" not in cmd:
                for row in data:
                    stdout.write(json.dumps(row).encode() + b"\n")

        with tempfile.TemporaryDirectory() as folder:
            lab = Path(folder)
            self.lab(lab)
            out = lab / "run"
            with patch("quarterly.subprocess.run", side_effect=driver), \
                 patch("quarterly.utc_now", side_effect=[self.start, self.end]):
                quarterly.run(lab, out)
            self.assertEqual(steps, [("compare", True), ("signins", True), ("compare", False), ("signins", False)])
            result = (out / "quarterly.json").read_text()
            self.assertEqual(json.loads(result), self.study)
            self.assertNotIn("private-example", result)
            self.assertNotIn("synthetic", result)
            self.assertEqual(out.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                quarterly.run(lab, out)

    def test_failed_preflight_bad_inputs_or_bad_service_rows_stop_the_run(self):
        with tempfile.TemporaryDirectory() as folder:
            lab = Path(folder)
            self.lab(lab)
            with patch("quarterly.subprocess.run") as driver:
                driver.side_effect = [None, subprocess.CalledProcessError(1, "bench")]
                with self.assertRaises(subprocess.CalledProcessError):
                    quarterly.run(lab, lab / "preflight")
                self.assertEqual(driver.call_count, 2)
                self.assertFalse((lab / "preflight/quarterly.json").exists())
                driver.reset_mock()
                driver.side_effect = None
                with self.assertRaises(ValueError):
                    quarterly.run(lab, lab / "empty")
                self.assertEqual(driver.call_count, 3)
                self.assertFalse((lab / "empty/quarterly.json").exists())
                driver.reset_mock()
                path = lab / "signins.json"
                data = json.loads(path.read_text())
                for key, value in (("version", "99.0.0"), ("issuer", "https://a.test/other"), ("SECRET", "other")):
                    changed = copy.deepcopy(data)
                    changed[0][key] = value
                    path.write_text(json.dumps(changed))
                    with self.subTest(key=key), self.assertRaises(ValueError):
                        quarterly.run(lab, lab / key)
                path.write_text(json.dumps(data))
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    quarterly.run(lab, lab / "permissions")
                driver.assert_not_called()

    def test_cli_rejects_a_bad_fixture_without_disclosing_it(self):
        with tempfile.TemporaryDirectory() as folder:
            lab = Path(folder)
            self.lab(lab)
            (lab / "signins.json").write_text('{"password":"private-example"}')
            proc = subprocess.run([sys.executable, "-B", quarterly.__file__, "--run",
                                   "--lab", lab, "--output", lab / "failed"],
                                  capture_output=True, text=True, timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("lab inputs", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("private-example", proc.stderr + proc.stdout)
            self.assertFalse((lab / "failed/quarterly.json").exists())
