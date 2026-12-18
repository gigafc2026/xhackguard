"""The baseline must suppress accepted findings and nothing else."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core import baseline  # noqa: E402
from core.baseline import BaselineError  # noqa: E402
from core.poc_api import PocFinding, PocReport, PocResult, Status  # noqa: E402
from core.plugin_api import Severity  # noqa: E402
from poc.exporters import gating_findings  # noqa: E402


def finding(title, url="/x", plugin="poc.test", sev=Severity.HIGH):
    return PocFinding(title=title, url=url, plugin_id=plugin,
                      severity=sev, status=Status.CONFIRMED)


class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "baseline.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_file_is_an_empty_baseline(self):
        self.assertEqual(baseline.load(self.path), set())

    def test_round_trip_is_sorted_and_stable(self):
        baseline.save(self.path, {"b", "a", "a"}, "/target")
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["fingerprints"], ["a", "b"])
        self.assertEqual(data["target"], "/target")
        self.assertEqual(baseline.load(self.path), {"a", "b"})

    def test_corrupt_json_is_reported(self):
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(BaselineError):
            baseline.load(self.path)

    def test_unknown_version_is_reported(self):
        self.path.write_text(json.dumps({"version": 99, "fingerprints": []}),
                             encoding="utf-8")
        with self.assertRaises(BaselineError):
            baseline.load(self.path)

    def test_missing_list_is_reported(self):
        self.path.write_text(json.dumps({"version": baseline.VERSION}),
                             encoding="utf-8")
        with self.assertRaises(BaselineError):
            baseline.load(self.path)


class SelectionTests(unittest.TestCase):
    def test_new_only_drops_known_fingerprints(self):
        known_finding = finding("known")
        new_finding = finding("new", url="/y")
        known = {known_finding.fingerprint()}
        kept = baseline.new_only([known_finding, new_finding], known)
        self.assertEqual([f.title for f in kept], ["new"])

    def test_merge_adds_without_dropping(self):
        merged = baseline.merge({"keep"}, [finding("a"), finding("b")])
        self.assertIn("keep", merged)
        self.assertEqual(len(merged), 3)

    def test_stale_reports_entries_no_longer_seen(self):
        live = finding("live")
        known = {live.fingerprint(), "gone"}
        self.assertEqual(baseline.stale(known, [live]), {"gone"})


class GatingTests(unittest.TestCase):
    def _report(self):
        report = PocReport(target="/x")
        report.results.append(PocResult(
            plugin_id="poc.test", plugin_name="test",
            findings=[finding("old"), finding("fresh", url="/y")]))
        return report

    def test_gate_sees_both_before_filtering(self):
        self.assertEqual(len(gating_findings(self._report(), "high")), 2)

    def test_baseline_suppresses_the_known_one(self):
        report = self._report()
        known = {f.fingerprint() for f in report.findings if f.title == "old"}
        fresh = [f for f in gating_findings(report, "high")
                 if f.fingerprint() not in known]
        self.assertEqual([f.title for f in fresh], ["fresh"])

    def test_low_severity_never_gates(self):
        report = PocReport(target="/x")
        report.results.append(PocResult(
            plugin_id="poc.test", plugin_name="test",
            findings=[finding("low", sev=Severity.LOW)]))
        self.assertEqual(gating_findings(report, "high"), [])


if __name__ == "__main__":
    unittest.main()
