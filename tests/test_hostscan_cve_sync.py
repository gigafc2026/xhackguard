"""Online feed sync, stale-cache fallback and CLI tests for stage 2 CVE matching."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan.cve.matcher import CveEngine  # noqa: E402
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    ServiceInfo,
)
from tests.hostscan_cve_support import (  # noqa: E402
    FeedHTTPServer,
    prepare_cache,
)
from tests.hostscan_support import RawTCPServer  # noqa: E402

DAY = 86400.0


def boom_fetcher(url, headers):
    raise AssertionError(f"unexpected network call to {url}")


def ssh_service(version="9.6p1") -> ServiceInfo:
    return ServiceInfo(
        name="ssh", product="OpenSSH", version=version,
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="SSH banner read", evidence=f"SSH-2.0-OpenSSH_{version}")


def nginx_service(version="1.31.8") -> ServiceInfo:
    return ServiceInfo(
        name="http", product="nginx", version=version,
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="HTTP Server header",
        details={"server_header": f"nginx/{version}"})


class EngineSyncTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.cache_dir = self.tmp / "cache"

    def test_online_sync_nginx_then_offline_reuse(self):
        service = nginx_service("1.31.8")
        with FeedHTTPServer() as server:
            engine = CveEngine(
                self.cache_dir, offline=False, max_age_hours=24.0,
                sources=server.sources(), now=2000.0, nvd_min_interval=0)
            assessment = engine.assess_service(service)
            self.assertTrue(assessment.checked)
            self.assertEqual(
                [match.cve_id for match in assessment.matches],
                ["CVE-2026-123633", "CVE-2026-99999"])
            self.assertEqual(assessment.reason,
                             "2 CVE match(es) for nginx 1.31.8")
            agreed, vendor_only = assessment.matches
            self.assertEqual(agreed.confidence, CONFIDENCE_HIGH)
            self.assertEqual(agreed.match_sources,
                             ["nvd", "vendor_advisory"])
            self.assertIn("NVD and vendor advisory agree",
                          agreed.confidence_reasons)
            self.assertIsNotNone(agreed.kev)
            self.assertEqual(agreed.kev["date_added"], "2026-12-05")
            self.assertAlmostEqual(agreed.epss["score"], 0.42, places=6)
            self.assertEqual(agreed.vendor_advisories[0]["source"],
                             "nginx.org")
            self.assertEqual(agreed.vendor_advisories[0]["title"],
                             "Use-after-free in HTTP/2")
            self.assertEqual(vendor_only.match_sources,
                             ["vendor_advisory"])
            self.assertIsNone(vendor_only.kev)
            self.assertIsNone(vendor_only.epss)

            paths = [item["path"] for item in server.requests]
            self.assertEqual(sorted(paths),
                             ["epss", "kev", "nvd", "vendor/nginx"])
            nvd_request = server.requests_for("nvd")[0]
            self.assertEqual(
                nvd_request["query"]["virtualMatchString"][0],
                "cpe:2.3:a:f5:nginx")
            self.assertIn("xhackguard-hostscan",
                          nvd_request["headers"].get("user-agent", ""))
            epss_request = server.requests_for("epss")[0]
            self.assertEqual(
                epss_request["query"]["cve"][0],
                "CVE-2026-123633,CVE-2026-99999")
            self.assertEqual(engine.feed_status["nvd:f5:nginx"]["status"],
                             "fetched")
            self.assertEqual(engine.feed_status["vendor:nginx"]["status"],
                             "fetched")
            self.assertEqual(engine.feed_status["kev"]["status"], "fetched")
            self.assertEqual(engine.feed_status["epss"]["status"], "fetched")
            self.assertEqual(engine.warnings, [])

        for name in ("nvd_f5_nginx.json", "vendor_nginx.json", "kev.json",
                     "epss.json"):
            self.assertTrue((self.cache_dir / name).is_file(), name)
        # The server is closed here: an offline engine must reuse the cache.
        offline = CveEngine(self.cache_dir, offline=True, now=2010.0,
                            fetcher=boom_fetcher, nvd_min_interval=0)
        again = offline.assess_service(service)
        self.assertEqual([match.cve_id for match in again.matches],
                         ["CVE-2026-123633", "CVE-2026-99999"])
        self.assertEqual(again.matches[0].kev["date_added"], "2026-12-05")
        self.assertAlmostEqual(again.matches[0].epss["score"], 0.42,
                               places=6)
        self.assertEqual(offline.feed_status["nvd:f5:nginx"]["status"],
                         "cache")
        self.assertEqual(offline.feed_status["vendor:nginx"]["status"],
                         "cache")
        self.assertEqual(offline.feed_status["kev"]["status"], "cache")
        # CVE-2026-99999 has no EPSS row, so the cache is reported as
        # partially stale in offline mode, but the known score stays attached.
        self.assertEqual(offline.feed_status["epss"]["status"],
                         "stale_cache")
        self.assertIn("missing EPSS scores",
                      offline.feed_status["epss"]["error"])
        self.assertIsNone(again.matches[1].epss)

    def test_failed_refresh_uses_stale_cache_and_warns(self):
        prepare_cache(self.cache_dir, now=1000.0)
        with FeedHTTPServer(fail_paths={"nvd", "kev"}) as server:
            engine = CveEngine(
                self.cache_dir, offline=False, max_age_hours=24.0,
                sources=server.sources(), now=1000.0 + 2 * DAY,
                nvd_min_interval=0)
            assessment = engine.assess_service(ssh_service("9.6p1"))
            self.assertEqual([match.cve_id for match in assessment.matches],
                             ["CVE-2024-6387"])
            match = assessment.matches[0]
            self.assertIsNotNone(match.kev)
            self.assertAlmostEqual(match.epss["score"], 0.97443, places=6)
            self.assertEqual(engine.feed_status["nvd:openbsd:openssh"]["status"],
                             "stale_cache")
            self.assertIn("HTTP 500",
                          engine.feed_status["nvd:openbsd:openssh"]["error"])
            self.assertEqual(engine.feed_status["kev"]["status"],
                             "stale_cache")
            self.assertEqual(engine.feed_status["epss"]["status"], "fetched")
            warnings = " ".join(engine.warnings)
            self.assertIn("NVD update failed", warnings)
            self.assertIn("CISA KEV update failed", warnings)
            self.assertIn("using cached data", warnings)
            self.assertEqual(len(server.requests_for("nvd")), 1)
            self.assertEqual(len(server.requests_for("kev")), 1)
            self.assertEqual(len(server.requests_for("epss")), 1)

    def test_failed_refresh_without_cache_reports_error(self):
        with FeedHTTPServer(fail_paths={"nvd"}) as server:
            engine = CveEngine(
                self.cache_dir, offline=False, sources=server.sources(),
                now=1000.0, nvd_min_interval=0)
            assessment = engine.assess_service(ssh_service("9.6p1"))
            self.assertFalse(assessment.checked)
            self.assertEqual(assessment.matches, [])
            self.assertIn("no CVE feed data available", assessment.reason)
            self.assertEqual(engine.feed_status["nvd:openbsd:openssh"]["status"],
                             "error")
            self.assertIn("HTTP 500",
                          engine.feed_status["nvd:openbsd:openssh"]["error"])
            self.assertTrue(any("NVD data unavailable" in warning
                                for warning in engine.warnings))
            self.assertFalse(self.cache_dir.exists())


class HostScanCveCliTests(unittest.TestCase):
    def test_cli_offline_cve_matching_writes_reports(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
        server = RawTCPServer(lambda conn: conn.sendall(banner))
        self.addCleanup(server.close)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache_dir = tmp_path / "cve-cache"
            prepare_cache(cache_dir, now=time.time())
            out = tmp_path / "scan"
            json_path = tmp_path / "out.json"
            md_path = tmp_path / "out.md"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan", "127.0.0.1",
                    "--hostscan-ports", str(server.port),
                    "--hostscan-rate", "50",
                    "--hostscan-timeout", "1",
                    "--hostscan-workers", "2",
                    "--hostscan-out", str(out),
                    "--hostscan-json", str(json_path),
                    "--hostscan-md", str(md_path),
                    "--hostscan-cve",
                    "--hostscan-cve-offline",
                    "--hostscan-cve-cache", str(cache_dir),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            data = json.loads(
                (out / "host-report.json").read_text(encoding="utf-8"))
            md = (out / "host-report.md").read_text(encoding="utf-8")
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            printed = stdout.getvalue()
        self.assertEqual(data["format"], "hostscan-report/1")
        # CVE feeds are local: still only connect + banner probe to the target.
        self.assertEqual(data["totals"]["connections"], 2)
        summary = data["cve"]
        self.assertTrue(summary["offline"])
        self.assertEqual(summary["totals"]["services_seen"], 1)
        self.assertEqual(summary["totals"]["services_checked"], 1)
        self.assertEqual(summary["totals"]["matched_cves"], 1)
        self.assertEqual(summary["totals"]["unique_cves"], 1)
        self.assertEqual(summary["totals"]["kev"], 1)
        self.assertEqual(summary["totals"]["epss"], 1)
        self.assertEqual(summary["totals"]["by_confidence"],
                         {"high": 1, "medium": 0, "low": 0})
        self.assertEqual(summary["feeds"]["nvd:openbsd:openssh"]["status"],
                         "cache")
        self.assertEqual(summary["feeds"]["kev"]["status"], "cache")
        self.assertEqual(summary["feeds"]["epss"]["status"], "cache")
        port_entry = data["hosts"][0]["ports"][0]
        service = port_entry["service"]
        self.assertEqual(service["version"], "9.6p1")
        self.assertEqual(service["confidence"], "high")
        cve = port_entry["cve"]
        self.assertTrue(cve["checked"])
        self.assertEqual(cve["product"], "openbsd:openssh")
        self.assertEqual(cve["sources"], ["nvd", "cisa_kev", "epss"])
        self.assertEqual(len(cve["matches"]), 1)
        match = cve["matches"][0]
        self.assertEqual(match["cve_id"], "CVE-2024-6387")
        self.assertEqual(match["confidence"], "high")
        self.assertEqual(match["cvss_score"], 8.1)
        self.assertEqual(match["match_sources"], ["nvd"])
        self.assertEqual(match["kev"]["date_added"], "2024-07-04")
        self.assertAlmostEqual(match["epss"]["score"], 0.97443, places=6)
        self.assertEqual(match["vendor_advisories"][0]["url"],
                         "https://www.openbsd.org/errata74.html")
        self.assertIn("not proof of exploitability",
                      " ".join(data["notes"]))
        self.assertIn("## CVE matches", md)
        self.assertIn(
            "##### CVE-2024-6387 - confidence high - CISA KEV / "
            "EPSS 0.974 / CVSS 8.1 HIGH", md)
        self.assertIn(
            "- Vendor advisory: [openbsd.org](https://www.openbsd.org/errata74.html)",
            md)
        self.assertIn("not proof of exploitability", md)
        self.assertIn("CVE    : enabled", printed)
        self.assertIn("offline=yes", printed)
        self.assertIn("CVE-2024-6387  confidence=high", printed)
        self.assertIn("KEV", printed)
        self.assertIn("EPSS 0.974", printed)
        self.assertIn("CVSS 8.1", printed)
        self.assertIn("Artifacts ->", printed)

    def test_bad_cve_max_age_is_rejected(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main([
                "--hostscan", "127.0.0.1", "--hostscan-ports", "80",
                "--hostscan-cve", "--hostscan-cve-max-age", "0",
            ])
        self.assertEqual(code, 2)
        self.assertIn("--hostscan-cve-max-age", stderr.getvalue())

    def test_cve_flag_without_target_requires_target(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main(["--hostscan-cve"])
        self.assertEqual(code, 2)
        self.assertIn("--hostscan TARGET is required", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
