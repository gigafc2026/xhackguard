"""Host scanner tests: scope, pacing, scanner, report and CLI (no internet)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan import HOST_SCAN_VERSION  # noqa: E402
from hostscan import report as report_writer  # noqa: E402
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.ratelimit import RateLimiter  # noqa: E402
from hostscan.probes import detect_service, role_for_port  # noqa: E402
from hostscan.scanner import (  # noqa: E402
    DEFAULT_PORTS,
    HostScanner,
    PortSpecError,
    _probe_port,
    parse_ports,
)
from hostscan.scope import (  # noqa: E402
    HostScope,
    HostScopeError,
    MAX_HOSTS_LIMIT,
    ResolvedHost,
    ScopeViolation,
    expand_target,
)
from tests.hostscan_support import (  # noqa: E402
    RawTCPServer,
    tls_context,
    tls_http_handler,
)


def dead_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def listening_socket():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    return sock, sock.getsockname()[1]


def fake_resolver(mapping):
    def resolve(host):
        value = mapping.get(host)
        if value is None:
            raise socket.gaierror(f"cannot resolve {host}")
        return list(value)

    return resolve


class HostScopeTests(unittest.TestCase):
    def test_parse_ip_cidr_hostname_and_wildcard(self):
        scope = HostScope.parse([
            "# allowed targets",
            "203.0.113.10",
            "198.51.100.0/24",
            "vps.example.com",
            "*.example.org",
        ])
        self.assertTrue(scope.allows("203.0.113.10", ["203.0.113.10"]))
        self.assertTrue(scope.allows("198.51.100.7", ["198.51.100.7"]))
        self.assertTrue(scope.allows("vps.example.com", ["192.0.2.1"]))
        self.assertTrue(scope.allows("api.example.org", ["192.0.2.2"]))
        self.assertFalse(scope.allows("other.example.net", ["192.0.2.3"]))
        self.assertIn("4 allow", scope.describe())

    def test_deny_wins_over_allow(self):
        scope = HostScope.parse([
            "*.example.com",
            "!admin.example.com",
            "203.0.113.0/24",
            "!203.0.113.5",
        ])
        self.assertTrue(scope.allows("www.example.com", []))
        self.assertFalse(scope.allows("admin.example.com", []))
        self.assertTrue(scope.allows("203.0.113.6", ["203.0.113.6"]))
        self.assertFalse(scope.allows("203.0.113.5", ["203.0.113.5"]))

    def test_ipv6_rule(self):
        scope = HostScope.parse(["2001:db8::/32", "!2001:db8::1"])
        self.assertTrue(scope.allows("2001:db8::2", ["2001:db8::2"]))
        self.assertFalse(scope.allows("2001:db8::1", ["2001:db8::1"]))
        self.assertFalse(scope.allows("2001:db9::1", ["2001:db9::1"]))

    def test_bad_rule_reports_line_number(self):
        with self.assertRaises(HostScopeError) as ctx:
            HostScope.parse(["203.0.113.1", "http://example.com/path"], source="scope.txt")
        self.assertIn("scope.txt:2", str(ctx.exception))

    def test_empty_scope_file_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.txt"
            path.write_text("# only a comment\n\n", encoding="utf-8")
            with self.assertRaises(HostScopeError):
                HostScope.from_file(path)

    def test_missing_scope_file(self):
        with self.assertRaises(HostScopeError):
            HostScope.from_file("/nonexistent/scope.txt")

    def test_scope_file_is_authoritative(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.txt"
            path.write_text("203.0.113.0/24\n", encoding="utf-8")
            scope = HostScope.from_file(path)
        with self.assertRaises(ScopeViolation):
            expand_target("198.51.100.1", scope)
        # The target host is not implicitly allowed; the resolved IP must match.
        with self.assertRaises(ScopeViolation):
            expand_target("vps.example.com", scope,
                          resolver=fake_resolver({"vps.example.com": ["192.0.2.9"]}))
        ok = expand_target("vps.example.com", scope,
                           resolver=fake_resolver({"vps.example.com": ["203.0.113.9"]}))
        self.assertEqual([host.ip for host in ok.hosts], ["203.0.113.9"])

    def test_ip_target_expansion(self):
        scope = HostScope.for_target("203.0.113.10")
        expansion = expand_target("203.0.113.10", scope)
        self.assertEqual(len(expansion.hosts), 1)
        self.assertEqual(expansion.hosts[0].host, "203.0.113.10")
        self.assertEqual(expansion.hosts[0].ip, "203.0.113.10")

    def test_cidr_expansion_excludes_network_and_broadcast(self):
        scope = HostScope.for_target("203.0.113.0/30")
        expansion = expand_target("203.0.113.0/30", scope)
        self.assertEqual([host.ip for host in expansion.hosts],
                         ["203.0.113.1", "203.0.113.2"])
        self.assertEqual(expansion.skipped, [])

    def test_cidr_max_hosts_guard(self):
        scope = HostScope.for_target("198.51.100.0/24")
        with self.assertRaises(HostScopeError):
            expand_target("198.51.100.0/24", scope, max_hosts=10)
        with self.assertRaises(HostScopeError):
            expand_target("198.51.100.0/24", scope, max_hosts=MAX_HOSTS_LIMIT + 1)
        expansion = expand_target("198.51.100.0/24", scope, max_hosts=254)
        self.assertEqual(len(expansion.hosts), 254)

    def test_cidr_skips_denied_addresses(self):
        scope = HostScope.parse(["203.0.113.0/30", "!203.0.113.1"])
        expansion = expand_target("203.0.113.0/30", scope)
        self.assertEqual([host.ip for host in expansion.hosts], ["203.0.113.2"])
        self.assertEqual(expansion.skipped, ["203.0.113.1"])

    def test_hostname_expansion_uses_resolver_and_scope(self):
        scope = HostScope.parse(["203.0.113.10", "!203.0.113.11"])
        expansion = expand_target(
            "vps.example.com", scope,
            resolver=fake_resolver({"vps.example.com": ["203.0.113.11", "203.0.113.10"]}))
        self.assertEqual([host.ip for host in expansion.hosts], ["203.0.113.10"])
        self.assertEqual(expansion.skipped, ["203.0.113.11"])
        self.assertEqual(expansion.hosts[0].host, "vps.example.com")

    def test_wildcard_host_scope_with_multiple_ips(self):
        scope = HostScope.parse(["*.example.com"])
        expansion = expand_target(
            "vps.example.com", scope,
            resolver=fake_resolver({"vps.example.com": ["203.0.113.10", "203.0.113.11"]}))
        self.assertEqual(len(expansion.hosts), 2)

    def test_resolve_failure_and_empty_resolution(self):
        scope = HostScope.parse(["*.example.com"])
        with self.assertRaises(HostScopeError):
            expand_target("vps.example.com", scope, resolver=fake_resolver({}))
        with self.assertRaises(HostScopeError):
            expand_target("vps.example.com", scope,
                          resolver=fake_resolver({"vps.example.com": []}))

    def test_invalid_targets(self):
        scope = HostScope.parse(["*"])
        for target in ("", "https://example.com", "example.com:443",
                       "a.example.com,b.example.com", "*.example.com",
                       "bad host", "bad/host"):
            with self.assertRaises(HostScopeError):
                expand_target(target, scope)


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class RateLimiterTests(unittest.TestCase):
    def test_spaces_connections_by_rate(self):
        clock = FakeClock()
        limiter = RateLimiter(2.0, clock=clock, sleep=clock.sleep)
        waits = [limiter.acquire() for _ in range(3)]
        self.assertEqual(waits, [0.0, 0.5, 0.5])
        self.assertEqual(limiter.count, 3)
        self.assertAlmostEqual(limiter.waited, 1.0)

    def test_jitter_adds_to_spacing(self):
        clock = FakeClock()
        limiter = RateLimiter(4.0, jitter=0.25, clock=clock,
                              sleep=clock.sleep, rand=lambda: 0.25)
        waits = [limiter.acquire() for _ in range(2)]
        self.assertEqual(waits, [0.0, 0.5])

    def test_zero_rate_has_no_wait(self):
        clock = FakeClock()
        limiter = RateLimiter(0.0, clock=clock, sleep=clock.sleep)
        self.assertEqual(limiter.acquire(), 0.0)
        self.assertEqual(limiter.acquire(), 0.0)
        self.assertEqual(clock.sleeps, [])
        self.assertEqual(limiter.count, 2)


class PortSpecTests(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_ports("443,22,80,80"), [22, 80, 443])
        self.assertEqual(parse_ports("8000-8002, 22"), [22, 8000, 8001, 8002])

    def test_bad_specs(self):
        for spec in ("", "  ", "0", "70000", "90-80", "abc", "1-",
                     "1-3-5", ",80", "80, ", "1-5000"):
            with self.assertRaises(PortSpecError):
                parse_ports(spec)


class ScannerTests(unittest.TestCase):
    def test_default_ports_include_smtp_submission_and_docker(self):
        self.assertEqual(len(DEFAULT_PORTS), len(set(DEFAULT_PORTS)))
        self.assertEqual(list(DEFAULT_PORTS), sorted(DEFAULT_PORTS))
        self.assertIn(587, DEFAULT_PORTS)
        self.assertIn(2375, DEFAULT_PORTS)
        self.assertEqual(role_for_port(587), "smtp")
        self.assertEqual(role_for_port(2375), "docker")

    def test_scan_finds_open_port_and_counts_closed(self):
        sock, port = listening_socket()
        self.addCleanup(sock.close)
        closed = dead_port()
        scanner = HostScanner(ports=[port, closed], rate=0.0, timeout=0.5,
                              workers=2, probe=False)
        hosts = [ResolvedHost(target="127.0.0.1", host="127.0.0.1",
                              ip="127.0.0.1")]
        results = scanner.scan(hosts)
        self.assertEqual(len(results), 1)
        host = results[0]
        self.assertEqual([item.port for item in host.ports], [port])
        self.assertEqual(host.closed, 1)
        self.assertEqual(host.filtered, 0)
        self.assertEqual(scanner.limiter.count, 2)

    def test_open_port_gets_service_and_callback(self):
        sock, port = listening_socket()
        self.addCleanup(sock.close)
        calls = []
        opened = []

        def detector(ip, port_number, hostname="", timeout=0.0, limiter=None):
            calls.append((ip, port_number, hostname))
            return ServiceInfo(name="http", product="nginx", version="1.24.0",
                               confidence=CONFIDENCE_HIGH,
                               version_confidence=CONFIDENCE_HIGH,
                               reason="test detector")

        def on_open(host, port_result):
            opened.append((host.ip, port_result.port,
                           port_result.service.confidence))

        scanner = HostScanner(ports=[port], rate=0.0, timeout=0.5, workers=1,
                              detector=detector, on_open=on_open)
        results = scanner.scan([ResolvedHost(target="vps.example.com",
                                              host="vps.example.com",
                                              ip="127.0.0.1")])
        host = results[0]
        self.assertEqual(len(host.ports), 1)
        self.assertEqual(host.ports[0].service.version, "1.24.0")
        self.assertEqual(calls, [("127.0.0.1", port, "vps.example.com")])
        self.assertEqual(opened, [("127.0.0.1", port, CONFIDENCE_HIGH)])

    def test_detector_error_keeps_open_port(self):
        sock, port = listening_socket()
        self.addCleanup(sock.close)

        def detector(*args, **kwargs):
            raise RuntimeError("boom")

        scanner = HostScanner(ports=[port], rate=0.0, timeout=0.5, workers=1,
                              detector=detector)
        results = scanner.scan([ResolvedHost(target="127.0.0.1",
                                              host="127.0.0.1",
                                              ip="127.0.0.1")])
        service = results[0].ports[0].service
        self.assertEqual(service.name, "unknown")
        self.assertEqual(service.confidence, CONFIDENCE_LOW)
        self.assertIn("boom", service.reason)

    def test_probe_port_classification(self):
        sock, port = listening_socket()
        self.addCleanup(sock.close)
        self.assertEqual(_probe_port("127.0.0.1", port, 0.5, None)[0], "open")
        self.assertEqual(_probe_port("127.0.0.1", dead_port(), 0.5, None)[0],
                         "closed")
        with mock.patch("hostscan.scanner.socket.create_connection",
                        side_effect=socket.timeout("timed out")):
            state, error = _probe_port("127.0.0.1", 80, 0.5, None)
        self.assertEqual(state, "filtered")
        self.assertEqual(error, "timeout")


class ReportTests(unittest.TestCase):
    def _report(self):
        ssh = ServiceInfo(
            name="ssh", product="OpenSSH", version="9.6p1",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason="SSH banner read", evidence="SSH-2.0-OpenSSH_9.6p1")
        rdp = ServiceInfo(
            name="rdp", product="RDP", version="CredSSP (NLA)",
            confidence=CONFIDENCE_MEDIUM, version_confidence=CONFIDENCE_MEDIUM,
            reason="RDP negotiation response", evidence="X.224 Connection Confirm",
            details={"selected_protocol": "CredSSP (NLA)"})
        mysql = ServiceInfo(
            name="mysql", confidence=CONFIDENCE_LOW,
            reason="standard-port hint 'mysql' only")
        host = HostResult(
            target="vps.example.com", host="vps.example.com",
            ip="203.0.113.10", closed=10, filtered=2,
            ports=[
                PortResult(ip="203.0.113.10", port=22, service=ssh),
                PortResult(ip="203.0.113.10", port=3389, service=rdp),
                PortResult(ip="203.0.113.10", port=3306, service=mysql),
            ])
        empty = HostResult(target="203.0.113.11", host="203.0.113.11",
                           ip="203.0.113.11", closed=2)
        return HostScanReport(
            target="203.0.113.0/30", scope_summary="1 allow / 0 deny",
            scope_rules=["203.0.113.0/30"], ports=[22, 3389, 3306],
            rate=10.0, timeout=2.0, workers=8, max_hosts=256,
            connections=17, started_at=100.0, finished_at=102.5,
            hosts=[host, empty], skipped_hosts=[],
            notes=["Read-only stage 1."],
        )

    def test_json_report_contains_confidence_totals(self):
        report = self._report()
        payload = report.to_dict()
        self.assertEqual(payload["format"], "hostscan-report/1")
        self.assertEqual(payload["totals"]["hosts"], 2)
        self.assertEqual(payload["totals"]["hosts_with_open_ports"], 1)
        self.assertEqual(payload["totals"]["ports_scanned"], 17)
        self.assertEqual(payload["totals"]["open_ports"], 3)
        self.assertEqual(payload["totals"]["confidence"],
                         {"high": 1, "medium": 1, "low": 1})
        first = payload["hosts"][0]["ports"][0]["service"]
        self.assertEqual(first["label"], "ssh OpenSSH 9.6p1")
        self.assertEqual(first["confidence"], "high")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "host-report.json"
            report_writer.write_json(report, path)
            loaded = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(loaded["totals"]["confidence"]["medium"], 1)
        self.assertEqual(loaded["hosts"][0]["ports"][1]["service"]["version"],
                         "CredSSP (NLA)")

    def test_markdown_report_shows_confidence_and_evidence(self):
        report = self._report()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "host-report.md"
            report_writer.write_markdown(report, path)
            text = path.read_text(encoding="utf-8")
        self.assertIn("# XHackGuard host scan report", text)
        self.assertIn("### vps.example.com (203.0.113.10)", text)
        self.assertIn("| 22/tcp | ssh | OpenSSH 9.6p1 | **high** | high |", text)
        self.assertIn("**medium**", text)
        self.assertIn("**low**", text)
        self.assertIn("standard-port hint 'mysql' only", text)
        self.assertIn("SSH-2.0-OpenSSH_9.6p1", text)
        self.assertIn("selected_protocol: CredSSP (NLA)", text)
        self.assertIn("No open TCP ports found", text)
        self.assertIn("Read-only stage 1.", text)


class HostScanSarifTests(unittest.TestCase):
    def _payload(self):
        return {
            "tool": "XHackGuard Host Scan",
            "format": "hostscan-report/1",
            "target": "vps.example.com",
            "generated_at": "2026-12-26T10:00:00Z",
            "entry_paths": [
                {
                    "id": "vps.example.com:443/tcp", "rank": 1,
                    "host": "vps.example.com", "ip": "203.0.113.10",
                    "port": 443, "protocol": "tcp",
                    "service": "https nginx 1.31.8", "confidence": "high",
                    "findings": [{
                        "cve_id": "CVE-2099-0001", "confidence": "high",
                        "rank": 1,
                        "entry_point": {
                            "status": "candidate",
                            "label": "NGINX on port 443",
                            "target": "https://vps.example.com:443/",
                            "advisory_focus": "Use-after-free",
                            "summary": "Candidate entry.",
                            "note": "Not confirmed by exploitation.",
                        },
                        "impact": {
                            "summary": ("A remote flaw allows an attacker to "
                                        "read data."),
                            "cvss_score": 9.8, "cvss_severity": "CRITICAL",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "cvss_version": "3.1", "cwes": ["CWE-416"],
                            "kev": {"date_added": "2026-12-05",
                                    "required_action": "Apply mitigations"},
                            "epss": {"score": 0.42}, "basis": [],
                            "note": "Not tested for exploitation.",
                        },
                        "remediation": {
                            "permanent": ["Upgrade nginx 1.31.8"],
                            "mitigation": ["Limit access"],
                            "verify": ["Re-scan the host"],
                            "note": "Verify backports before acting.",
                        },
                    }],
                },
                {
                    "id": "vps.example.com:21/tcp", "rank": 2,
                    "host": "vps.example.com", "ip": "203.0.113.10",
                    "port": 21, "protocol": "tcp",
                    "service": "ftp", "confidence": "low",
                    "findings": [{
                        "kind": "exposure",
                        "title": "Exposed FTP service", "rule": "ftp",
                        "confidence": "low", "rank": 1,
                        "entry_point": {
                            "status": "candidate",
                            "label": "FTP on port 21",
                            "target": "ftp://vps.example.com:21",
                            "summary": "Candidate entry.",
                            "note": "Not confirmed by login.",
                        },
                        "impact": {
                            "summary": ("Exposed FTP expands the attack "
                                        "surface."),
                            "cvss_score": None, "cvss_severity": "",
                            "cwes": [], "kev": None, "epss": None,
                            "basis": [], "note": "Exposure only.",
                        },
                        "remediation": {
                            "permanent": ["Disable FTP"],
                            "mitigation": ["Block port 21"],
                            "verify": ["Confirm FTP is closed"],
                            "note": "No CVE is matched.",
                        },
                    }],
                },
            ],
        }

    def test_sarif_document_contains_rules_results_and_locations(self):
        sarif = report_writer.build_sarif(self._payload())
        self.assertEqual(sarif["$schema"],
                         "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "XHackGuard Host Scan")
        self.assertEqual(driver["version"], HOST_SCAN_VERSION)
        self.assertEqual(driver["informationUri"],
                         "https://github.com/gigafc2026/xhackguard")
        self.assertEqual([rule["id"] for rule in driver["rules"]],
                         ["CVE-2099-0001", "hostscan:exposure:ftp"])
        self.assertEqual([item["ruleId"] for item in run["results"]],
                         ["CVE-2099-0001", "hostscan:exposure:ftp"])
        self.assertEqual([item["level"] for item in run["results"]],
                         ["error", "note"])

        cve = run["results"][0]
        self.assertIn("CVE-2099-0001", cve["message"]["text"])
        self.assertIn("vps.example.com:443/tcp", cve["message"]["text"])
        self.assertIn("https nginx 1.31.8", cve["message"]["text"])
        self.assertIn("A remote flaw allows", cve["message"]["text"])
        location = cve["locations"][0]
        self.assertEqual(
            location["physicalLocation"]["artifactLocation"]["uri"],
            "hostscan://vps.example.com/443/tcp")
        self.assertEqual(location["logicalLocations"][0]["name"],
                         "vps.example.com:443/tcp")
        self.assertEqual(location["logicalLocations"][0]["kind"],
                         "resource")
        fingerprint = cve["partialFingerprints"][
            "xhackguard/hostscan/v1"]
        self.assertTrue(fingerprint)
        self.assertNotEqual(
            fingerprint,
            run["results"][1]["partialFingerprints"][
                "xhackguard/hostscan/v1"])
        props = cve["properties"]
        self.assertEqual(props["kind"], "cve")
        self.assertEqual(props["cve_id"], "CVE-2099-0001")
        self.assertEqual(props["confidence"], "high")
        self.assertEqual(props["cvss_score"], 9.8)
        self.assertEqual(props["cvss_severity"], "CRITICAL")
        self.assertEqual(props["cwes"], ["CWE-416"])
        self.assertTrue(props["kev"])
        self.assertAlmostEqual(props["epss_score"], 0.42)
        self.assertEqual(props["host"], "vps.example.com")
        self.assertEqual(props["ip"], "203.0.113.10")
        self.assertEqual(props["port"], 443)
        self.assertEqual(props["target"], "https://vps.example.com:443/")

        exposure = run["results"][1]
        self.assertEqual(exposure["level"], "note")
        self.assertIn("Exposed FTP service", exposure["message"]["text"])
        self.assertEqual(exposure["properties"]["kind"], "exposure")
        self.assertFalse(exposure["properties"]["kev"])
        self.assertEqual(
            exposure["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"],
            "hostscan://vps.example.com/21/tcp")

        cve_rule = driver["rules"][0]
        self.assertEqual(cve_rule["defaultConfiguration"]["level"],
                         "error")
        self.assertEqual(cve_rule["properties"]["security-severity"],
                         "9.8")
        self.assertEqual(cve_rule["properties"]["tags"],
                         ["hostscan", "cve", "CWE-416", "kev"])
        self.assertIn("Permanent fix:", cve_rule["help"]["text"])
        self.assertIn("- Upgrade nginx 1.31.8", cve_rule["help"]["text"])
        self.assertIn("Verify backports before acting.",
                      cve_rule["help"]["text"])
        self.assertIn("Not confirmed by exploitation.",
                      cve_rule["help"]["text"])
        exposure_rule = driver["rules"][1]
        self.assertEqual(
            exposure_rule["defaultConfiguration"]["level"], "note")
        self.assertNotIn("security-severity", exposure_rule["properties"])
        self.assertIn("Disable FTP", exposure_rule["help"]["markdown"])
        self.assertEqual(run["invocations"][0]["endTimeUtc"],
                         "2026-12-26T10:00:00Z")
        self.assertEqual(run["properties"], {
            "target": "vps.example.com", "total_findings": 2,
        })

    def test_sarif_derives_severity_from_cvss_and_handles_ipv6(self):
        payload = self._payload()
        payload["entry_paths"] = [{
            "rank": 1, "host": "2001:db8::1", "ip": "2001:db8::1",
            "port": 22, "protocol": "tcp", "service": "ssh OpenSSH 9.6p1",
            "confidence": "high",
            "findings": [{
                "cve_id": "CVE-2099-0002", "confidence": "high",
                "rank": 1,
                "impact": {"summary": "Remote flaw.", "cvss_score": 8.1,
                           "cwes": [], "kev": None},
                "remediation": {"permanent": ["Patch OpenSSH"]},
            }],
        }]
        sarif = report_writer.build_sarif(payload)
        run = sarif["runs"][0]
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["ruleId"], "CVE-2099-0002")
        self.assertIn("[2001:db8::1]:22/tcp", result["message"]["text"])
        self.assertEqual(
            result["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"],
            "hostscan://[2001:db8::1]/22/tcp")
        rule = run["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["properties"]["security-severity"], "8.1")
        self.assertEqual(rule["defaultConfiguration"]["level"], "error")

        empty = report_writer.build_sarif({
            "target": "vps.example.com", "entry_paths": [],
        })
        empty_run = empty["runs"][0]
        self.assertEqual(empty_run["results"], [])
        self.assertEqual(empty_run["tool"]["driver"]["rules"], [])

    def test_render_and_write_sarif(self):
        payload = self._payload()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "scan.sarif"
            report_writer.write_sarif(payload, target)
            text = target.read_text(encoding="utf-8")
        self.assertEqual(text, report_writer.render_sarif(payload))
        self.assertTrue(text.endswith("\n"))
        self.assertEqual(json.loads(text), report_writer.build_sarif(payload))

    def test_fail_on_thresholds(self):
        payload = self._payload()
        none = report_writer.evaluate_fail_on(payload, "")
        self.assertEqual(none, {
            "threshold": "", "exceeded": False, "hits": 0,
            "total_findings": 2,
        })
        for level in ("kev", "critical", "high", "medium", "low"):
            with self.subTest(level=level):
                result = report_writer.evaluate_fail_on(payload, level)
                self.assertTrue(result["exceeded"])
                self.assertEqual(result["hits"], 1)
        any_hit = report_writer.evaluate_fail_on(payload, "any")
        self.assertTrue(any_hit["exceeded"])
        self.assertEqual(any_hit["hits"], 2)

        exposure_only = copy.deepcopy(payload)
        del exposure_only["entry_paths"][0]
        any_exposure = report_writer.evaluate_fail_on(
            exposure_only, "any")
        self.assertTrue(any_exposure["exceeded"])
        self.assertEqual(any_exposure["hits"], 1)
        for level in ("kev", "critical", "high", "medium", "low"):
            with self.subTest(exposure_level=level):
                result = report_writer.evaluate_fail_on(
                    exposure_only, level)
                self.assertFalse(result["exceeded"])
                self.assertEqual(result["hits"], 0)

        medium = copy.deepcopy(payload)
        impact = medium["entry_paths"][0]["findings"][0]["impact"]
        impact["cvss_score"] = 5.5
        impact["cvss_severity"] = "MEDIUM"
        impact["kev"] = None
        for level in ("medium", "low", "any"):
            self.assertTrue(
                report_writer.evaluate_fail_on(medium, level)["exceeded"])
        for level in ("kev", "critical", "high"):
            self.assertFalse(
                report_writer.evaluate_fail_on(medium, level)["exceeded"])
        with self.assertRaises(ValueError):
            report_writer.evaluate_fail_on(payload, "bogus")


class HostScanCliTests(unittest.TestCase):
    def test_end_to_end_ssh_banner_writes_reports(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
        server = RawTCPServer(lambda conn: conn.sendall(banner))
        self.addCleanup(server.close)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            json_path = Path(tmp) / "out.json"
            md_path = Path(tmp) / "out.md"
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
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            data = json.loads((out / "host-report.json").read_text(encoding="utf-8"))
            md = (out / "host-report.md").read_text(encoding="utf-8")
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
        self.assertEqual(data["target"], "127.0.0.1")
        self.assertEqual(data["totals"]["open_ports"], 1)
        self.assertEqual(data["totals"]["confidence"]["high"], 1)
        # One connect check plus one banner probe, both paced by the limiter.
        self.assertEqual(data["totals"]["connections"], 2)
        port_entry = data["hosts"][0]["ports"][0]
        self.assertEqual(port_entry["port"], server.port)
        service = port_entry["service"]
        self.assertEqual(service["name"], "ssh")
        self.assertEqual(service["product"], "OpenSSH")
        self.assertEqual(service["version"], "9.6p1")
        self.assertEqual(service["confidence"], "high")
        self.assertEqual(service["version_confidence"], "high")
        self.assertEqual(service["details"]["comment"], "Ubuntu-3ubuntu13.5")
        self.assertIn("# XHackGuard host scan report", md)
        self.assertIn("OpenSSH 9.6p1", md)
        self.assertIn("high", md)
        self.assertIn("Artifacts ->", stdout.getvalue())
        self.assertIn("open  127.0.0.1:", stdout.getvalue())

    def test_scope_violation_exits_before_any_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.txt"
            scope_file.write_text("203.0.113.0/24\n", encoding="utf-8")
            out = Path(tmp) / "scan"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan", "127.0.0.1",
                    "--hostscan-scope", str(scope_file),
                    "--hostscan-ports", "80",
                    "--hostscan-out", str(out),
                ])
            self.assertEqual(code, 2)
            self.assertIn("out of scope", stderr.getvalue())
            self.assertFalse(out.exists())

    def test_cli_sarif_and_fail_threshold_for_exposure_finding(self):
        def fake_scan(_scanner, hosts):
            results = []
            for entry in hosts:
                result = HostResult(target=entry.target, host=entry.host,
                                    ip=entry.ip)
                result.ports.append(PortResult(
                    ip=entry.ip, port=445, service=ServiceInfo(
                        name="smb", version="SMB 2.1",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence=CONFIDENCE_HIGH,
                        reason=("SMB2 NEGOTIATE response read (dialect "
                                "SMB 2.1); signing disabled"),
                        evidence=("SMB2 NEGOTIATE response: dialect 0x0210 "
                                  "(SMB 2.1), security mode 0x0000"),
                        details={"smb_dialect": "SMB 2.1",
                                 "smb_signing_enabled": False,
                                 "smb_signing_required": False})))
                results.append(result)
            return results

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out = tmp_path / "scan"
            sarif_path = tmp_path / "reports" / "scan.sarif"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "445",
                        "--hostscan-out", str(out),
                        "--hostscan-sarif", str(sarif_path),
                        "--hostscan-fail-on", "any",
                    ])
            self.assertEqual(code, 1, stderr.getvalue())
            printed = stdout.getvalue()
            self.assertIn(f"SARIF     -> {sarif_path}", printed)
            self.assertIn(
                "FAIL      : fail-on=any matched 1 finding(s)", printed)
            self.assertTrue(sarif_path.is_file())
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            run = sarif["runs"][0]
            self.assertEqual(len(run["results"]), 1)
            result = run["results"][0]
            self.assertEqual(result["ruleId"], "hostscan:exposure:smb")
            self.assertEqual(result["level"], "warning")
            self.assertEqual(result["properties"]["kind"], "exposure")
            self.assertIn("Exposed SMB file sharing",
                          result["message"]["text"])
            self.assertEqual(run["properties"]["target"], "127.0.0.1")

            pass_sarif = tmp_path / "reports" / "pass.sarif"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "445",
                        "--hostscan-out", str(tmp_path / "scan2"),
                        "--hostscan-sarif", str(pass_sarif),
                        "--hostscan-fail-on", "high",
                    ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(
                "PASS      : fail-on=high; no finding at or above threshold",
                stdout.getvalue())
            self.assertTrue(pass_sarif.is_file())

    def test_cli_tls_checks_appear_in_reports_and_entry_paths(self):
        response = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        server = RawTCPServer(tls_http_handler(tls_context(), response))
        self.addCleanup(server.close)

        def https_detector(ip, port, hostname="", timeout=2.0, limiter=None):
            return detect_service(ip, port, hostname=hostname, timeout=timeout,
                                  limiter=limiter, role="https")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.scanner.detect_service",
                            new=https_detector):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", str(server.port),
                        "--hostscan-rate", "50",
                        "--hostscan-timeout", "1.5",
                        "--hostscan-workers", "1",
                        "--hostscan-out", str(out),
                        "--hostscan-fail-on", "any",
                    ])
            self.assertEqual(code, 1, stderr.getvalue())
            data = json.loads(
                (out / "host-report.json").read_text(encoding="utf-8"))
            md = (out / "host-report.md").read_text(encoding="utf-8")
            printed = stdout.getvalue()
        self.assertIn("FAIL      : fail-on=any matched 3 finding(s)", printed)
        self.assertIn("top=HTTP version disclosed", printed)
        self.assertIn("TLS certificate: subject=CN=localhost", printed)
        self.assertIn("TLS check self-signed: issue", printed)
        self.assertIn("HTTP check header-hsts: issue", printed)
        self.assertIn("Version fingerprint: Server: nginx 1.24.0", printed)
        service = data["hosts"][0]["ports"][0]["service"]
        self.assertEqual(service["name"], "https")
        tls = service["tls"]
        self.assertTrue(tls["certificate"]["self_signed"])
        self.assertFalse(tls["certificate"]["expired"])
        self.assertTrue(tls["certificate"]["hostname_matches"])
        self.assertEqual(tls["weak_protocols"], [])
        self.assertEqual({item["rule"] for item in tls["issues"]},
                         {"tls-self-signed"})
        http_audit = service["details"]["http"]
        self.assertEqual(http_audit["scheme"], "https")
        self.assertEqual({item["rule"] for item in http_audit["issues"]},
                         {"http-missing-security-headers",
                          "http-version-disclosure"})
        card = data["entry_paths"][0]
        self.assertEqual(
            {finding["rule"] for finding in card["findings"]},
            {"tls-self-signed", "http-missing-security-headers",
             "http-version-disclosure"})
        self.assertEqual(card["findings"][0]["rule"],
                         "http-version-disclosure")
        self.assertEqual(card["findings"][0]["kind"], "exposure")
        self.assertEqual(data["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 3})
        self.assertIn("TLS certificate:", md)
        self.assertIn("TLS check self-signed: **issue**", md)
        self.assertIn("HTTP check header-hsts: **issue**", md)
        self.assertIn(
            "#### Self-signed TLS certificate - finding confidence: high", md)
        self.assertIn(
            "#### Missing HTTP security headers - finding confidence: high",
            md)
        self.assertIn(
            "#### HTTP version disclosed - finding confidence: high", md)

    def test_hostscan_option_without_target_is_an_error(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = main.main(["--hostscan-scope", "scope.txt"])
        self.assertEqual(code, 2)
        self.assertIn("--hostscan TARGET is required", stderr.getvalue())

    def test_bad_ports_and_rate_are_rejected(self):
        cases = [
            (["--hostscan", "127.0.0.1", "--hostscan-ports", "70000"],
             "ports error"),
            (["--hostscan", "127.0.0.1", "--hostscan-ports", "90-80"],
             "ports error"),
            (["--hostscan", "127.0.0.1", "--hostscan-rate", "0"],
             "--hostscan-rate"),
            (["--hostscan", "127.0.0.1", "--hostscan-jitter", "99"],
             "--hostscan-jitter"),
            (["--hostscan", "127.0.0.1", "--hostscan-timeout", "0"],
             "--hostscan-timeout"),
            (["--hostscan", "127.0.0.1", "--hostscan-workers", "99"],
             "--hostscan-workers"),
            (["--hostscan", "127.0.0.1", "--hostscan-max-hosts", "99999"],
             "--hostscan-max-hosts"),
            (["--hostscan", "127.0.0.1", "--hostscan-fail-on", "bogus"],
             "--hostscan-fail-on"),
        ]
        for argv, needle in cases:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with self.subTest(argv=argv):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main(argv)
                self.assertEqual(code, 2)
                self.assertIn(needle, stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
