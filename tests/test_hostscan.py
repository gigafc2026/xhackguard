"""Host scanner tests: scope, pacing, scanner, report and CLI (no internet)."""

from __future__ import annotations

import contextlib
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
from hostscan.probes import role_for_port  # noqa: E402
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
from tests.hostscan_support import RawTCPServer  # noqa: E402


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
