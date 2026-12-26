"""Online feed sync, stale-cache fallback and CLI tests for stage 2 CVE matching."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan.cve.cache import CveCache  # noqa: E402
from hostscan.cve.feeds import DEFAULT_EPSS_API  # noqa: E402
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
        epss_doc = json.loads(
            (self.cache_dir / "epss.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(epss_doc["entries"]), ["CVE-2026-123633"])
        self.assertEqual(sorted(epss_doc["checked"]),
                         ["CVE-2026-123633", "CVE-2026-99999"])
        self.assertEqual(epss_doc["checked"]["CVE-2026-99999"], 2000.0)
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
        # CVE-2026-99999 has no EPSS row. The cache remembers that it was
        # checked, so offline reuse is fresh rather than stale.
        self.assertEqual(offline.feed_status["epss"]["status"], "cache")
        self.assertEqual(offline.feed_status["epss"]["error"], "")
        self.assertIsNone(again.matches[1].epss)

    def test_missing_epss_row_is_not_requested_again_per_service(self):
        with FeedHTTPServer() as server:
            engine = CveEngine(
                self.cache_dir, offline=False, max_age_hours=24.0,
                sources=server.sources(), now=3000.0, nvd_min_interval=0)
            first = engine.assess_service(nginx_service("1.31.8"))
            self.assertEqual([match.cve_id for match in first.matches],
                             ["CVE-2026-123633", "CVE-2026-99999"])
            self.assertEqual(len(server.requests_for("epss")), 1)
            self.assertEqual(
                server.requests_for("epss")[0]["query"]["cve"][0],
                "CVE-2026-123633,CVE-2026-99999")
            self.assertIsNone(first.matches[1].epss)
            # A second service matches only CVE-2026-99999, which has no
            # EPSS row. The remembered check prevents another API call.
            second = engine.assess_service(nginx_service("1.30.8"))
            self.assertEqual([match.cve_id for match in second.matches],
                             ["CVE-2026-99999"])
            self.assertIsNone(second.matches[0].epss)
            self.assertEqual(len(server.requests_for("epss")), 1)
            self.assertEqual(engine.feed_status["epss"]["status"], "cache")
        epss_doc = json.loads(
            (self.cache_dir / "epss.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(epss_doc["entries"]), ["CVE-2026-123633"])
        self.assertEqual(sorted(epss_doc["checked"]),
                         ["CVE-2026-123633", "CVE-2026-99999"])
        self.assertEqual(epss_doc["checked"]["CVE-2026-99999"], 3000.0)
        offline = CveEngine(self.cache_dir, offline=True, now=3010.0,
                            fetcher=boom_fetcher, nvd_min_interval=0)
        again = offline.assess_service(nginx_service("1.31.8"))
        self.assertEqual(offline.feed_status["epss"]["status"], "cache")
        self.assertEqual(offline.feed_status["epss"]["error"], "")
        self.assertIsNone(again.matches[1].epss)

    def test_epss_checked_marker_is_persisted_and_expires(self):
        calls = []

        def fetcher(url, headers):
            calls.append(url)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            ids = query.get("cve", [""])[0].split(",")
            data = []
            if "CVE-2099-0001" in ids:
                data.append({"cve": "CVE-2099-0001", "epss": "0.5",
                             "percentile": "0.9", "date": "2026-01-01"})
            return json.dumps({"data": data}).encode("utf-8")

        clock = {"now": 1000.0}
        engine = CveEngine(
            self.cache_dir, offline=False, now=lambda: clock["now"],
            fetcher=fetcher, nvd_min_interval=0)
        doc = engine.ensure_epss(["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(sorted(doc["entries"]), ["CVE-2099-0001"])
        self.assertEqual(doc["entries"]["CVE-2099-0001"]["score"], 0.5)
        self.assertEqual(sorted(doc["checked"]),
                         ["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(doc["checked"]["CVE-2099-0002"], 1000.0)
        self.assertEqual(engine.feed_status["epss"]["status"], "fetched")
        self.assertEqual(engine.feed_status["epss"]["count"], 1)

        # The same engine and a new engine instance reuse the marker.
        engine.ensure_epss(["CVE-2099-0002"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(engine.feed_status["epss"]["status"], "cache")
        clock["now"] = 1010.0
        second = CveEngine(
            self.cache_dir, offline=False, now=lambda: clock["now"],
            fetcher=fetcher, nvd_min_interval=0)
        second.ensure_epss(["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(second.feed_status["epss"]["status"], "cache")

        # After max age both the score and the "checked, absent" marker expire.
        clock["now"] = 1000.0 + 2 * DAY
        doc = second.ensure_epss(["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(len(calls), 2)
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(calls[1]).query)
        self.assertEqual(query["cve"][0],
                         "CVE-2099-0001,CVE-2099-0002")
        self.assertEqual(doc["checked"]["CVE-2099-0002"], clock["now"])
        self.assertEqual(doc["entries"]["CVE-2099-0001"]["fetched_at"],
                         clock["now"])
        self.assertEqual(second.feed_status["epss"]["status"], "fetched")
        second.ensure_epss(["CVE-2099-0002"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(second.feed_status["epss"]["status"], "cache")

    def test_legacy_epss_cache_without_checked_markers_loads(self):
        cache_dir = self.tmp / "legacy-cache"
        cache = CveCache(cache_dir)
        cache.write_epss({
            "source": "first_epss", "source_url": DEFAULT_EPSS_API,
            "fetched_at": 1000.0,
            "entries": {
                "CVE-2099-0001": {
                    "score": 0.5, "percentile": 0.9,
                    "date": "2026-01-01", "fetched_at": 1000.0,
                },
            },
        })
        engine = CveEngine(cache_dir, offline=True, now=1010.0,
                           fetcher=boom_fetcher, nvd_min_interval=0)
        doc = engine.ensure_epss(["CVE-2099-0001"])
        self.assertEqual(engine.feed_status["epss"]["status"], "cache")
        self.assertEqual(doc["checked"], {})
        doc = engine.ensure_epss(["CVE-2099-0002"])
        self.assertEqual(engine.feed_status["epss"]["status"], "stale_cache")
        self.assertIn("no fresh EPSS check for 1 CVE(s)",
                      engine.feed_status["epss"]["error"])
        self.assertEqual(sorted(doc["entries"]), ["CVE-2099-0001"])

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

        # Jalur Masuk (entry paths) arrives in the same artifacts.
        entry_paths = data["entry_paths"]
        self.assertEqual(len(entry_paths), 1)
        self.assertEqual(
            data["entry_summary"]["totals"],
            {"paths": 1, "findings": 1, "kev": 1,
             "by_confidence": {"high": 1, "medium": 0, "low": 0}})
        card = entry_paths[0]
        self.assertEqual(card["rank"], 1)
        self.assertEqual(card["host"], "127.0.0.1")
        self.assertEqual(card["port"], server.port)
        self.assertEqual(card["service"], "ssh OpenSSH 9.6p1")
        self.assertEqual(card["confidence"], "high")
        self.assertEqual(card["visible"]["endpoint"],
                         f"127.0.0.1:{server.port}/tcp")
        finding = card["findings"][0]
        self.assertEqual(finding["cve_id"], "CVE-2024-6387")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(
            list(finding.keys())[:8],
            ["cve_id", "confidence", "confidence_reasons", "entry_point",
             "conditions", "impact", "safe_evidence", "remediation"])
        self.assertEqual(finding["entry_point"]["status"], "candidate")
        self.assertEqual(finding["entry_point"]["target"],
                         f"ssh://127.0.0.1:{server.port}")
        statuses = {item["status"] for item in finding["conditions"]}
        self.assertEqual(statuses, {"observed", "unknown", "not_applicable"})
        evidence = {item["label"]: item
                    for item in finding["safe_evidence"]}
        self.assertIn("No exploit payload",
                      evidence["Not performed"]["value"])
        self.assertIn("CISA KEV", evidence)
        self.assertEqual(evidence["Vendor advisory (openbsd.org)"]["url"],
                         "https://www.openbsd.org/errata74.html")
        self.assertIn("not tested for exploitation",
                      finding["impact"]["note"])
        self.assertTrue(finding["remediation"]["permanent"][0].startswith(
            "CISA KEV required action: Apply mitigations per vendor"))
        self.assertTrue(any(
            "Upgrade or patch OpenSSH 9.6p1" in item
            for item in finding["remediation"]["permanent"]))
        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            f"### Jalur Masuk 1: 127.0.0.1 - {server.port}/tcp "
            "ssh OpenSSH 9.6p1 [confidence: high]", md)
        section = md[md.index("## Jalur Masuk"):]
        self.assertIn("#### 1. Visible from the internet", section)
        steps = [
            "##### 2. Entry point",
            "##### 3. Conditions for success",
            "##### 4. Impact",
            "##### 5. Safe evidence",
            "##### 6. Remediation",
        ]
        step_positions = [section.index(step) for step in steps]
        self.assertEqual(step_positions, sorted(step_positions))
        self.assertIn("**observed**:", section)
        self.assertIn("**unknown**:", section)
        self.assertIn("**not applicable**:", section)
        self.assertIn("**Permanent fix**", section)
        self.assertIn("**Temporary mitigation**", section)
        self.assertIn("**Verify after fix**", section)
        self.assertIn("Not performed", section)
        self.assertIn("No exploit payload", section)
        self.assertIn(
            "[https://www.openbsd.org/errata74.html]"
            "(https://www.openbsd.org/errata74.html)", section)
        self.assertIn(
            "Jalur Masuk: paths=1  findings=1  high=1 medium=0 low=0  KEV=1",
            printed)
        self.assertIn("top=CVE-2024-6387", printed)
        self.assertIn("Artifacts ->", printed)

    def test_cli_sarif_and_fail_on_kev_threshold(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
        server = RawTCPServer(lambda conn: conn.sendall(banner))
        self.addCleanup(server.close)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache_dir = tmp_path / "cve-cache"
            prepare_cache(cache_dir, now=time.time())
            out = tmp_path / "scan"
            sarif_path = tmp_path / "reports" / "scan.sarif"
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
                    "--hostscan-sarif", str(sarif_path),
                    "--hostscan-fail-on", "kev",
                    "--hostscan-cve", "--hostscan-cve-offline",
                    "--hostscan-cve-cache", str(cache_dir),
                ])
            self.assertEqual(code, 1, stderr.getvalue())
            printed = stdout.getvalue()
            self.assertIn(f"SARIF     -> {sarif_path}", printed)
            self.assertIn(
                "FAIL      : fail-on=kev matched 1 finding(s)", printed)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            run = sarif["runs"][0]
            self.assertEqual(len(run["results"]), 1)
            result = run["results"][0]
            self.assertEqual(result["ruleId"], "CVE-2024-6387")
            self.assertEqual(result["level"], "error")
            props = result["properties"]
            self.assertTrue(props["kev"])
            self.assertEqual(props["confidence"], "high")
            self.assertEqual(props["cvss_score"], 8.1)
            self.assertEqual(props["cwes"], ["CWE-362", "CWE-364"])
            self.assertAlmostEqual(props["epss_score"], 0.97443,
                                   places=5)
            rule = run["tool"]["driver"]["rules"][0]
            self.assertEqual(rule["id"], "CVE-2024-6387")
            self.assertEqual(rule["properties"]["security-severity"],
                             "8.1")
            self.assertIn("kev", rule["properties"]["tags"])
            self.assertIn("CISA KEV required action",
                          rule["help"]["text"])
            self.assertIn("Upgrade or patch OpenSSH 9.6p1",
                          rule["help"]["text"])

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
                    "--hostscan-out", str(tmp_path / "scan2"),
                    "--hostscan-fail-on", "critical",
                    "--hostscan-cve", "--hostscan-cve-offline",
                    "--hostscan-cve-cache", str(cache_dir),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(
                "PASS      : fail-on=critical; no finding at or above "
                "threshold", stdout.getvalue())

    def test_cli_offline_missing_cache_prints_feed_warning(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
        server = RawTCPServer(lambda conn: conn.sendall(banner))
        self.addCleanup(server.close)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_cache = tmp_path / "empty-cache"
            out = tmp_path / "scan"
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
                    "--hostscan-cve", "--hostscan-cve-offline",
                    "--hostscan-cve-cache", str(empty_cache),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            data = json.loads(
                (out / "host-report.json").read_text(encoding="utf-8"))
            md = (out / "host-report.md").read_text(encoding="utf-8")
            printed = stdout.getvalue()
            self.assertFalse(empty_cache.exists())
        self.assertIn(
            "warning: NVD data unavailable for openbsd:openssh", printed)
        self.assertIn(
            "offline and no cached NVD data for openbsd:openssh", printed)
        self.assertTrue(data["cve"]["warnings"])
        self.assertEqual(data["cve"]["totals"]["services_checked"], 0)
        self.assertIn("**Feed warnings**", md)
        self.assertIn("offline and no cached NVD data for openbsd:openssh", md)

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
