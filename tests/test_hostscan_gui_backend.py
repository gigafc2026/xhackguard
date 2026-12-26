"""Headless tests for the Host Scan / Host Diff GUI backend helpers."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan.diff import (  # noqa: E402
    DIFF_FORMAT,
    DiffError,
    render_html,
    render_markdown,
)
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CveAssessment,
    CveMatch,
    HostResult,
    PortResult,
    ServiceInfo,
)
from hostscan.scanner import DEFAULT_PORTS, HostScanner  # noqa: E402
from hostscan.scope import ResolvedHost  # noqa: E402
from hostscan.gui_backend import (  # noqa: E402
    HostScanInputError,
    build_entry_rows,
    build_port_rows,
    diff_rows,
    diff_summary_text,
    entry_summary_text,
    format_diff_text,
    format_entry_card,
    format_port_detail,
    format_scan_text,
    parse_scan_request,
    resolve_out_dir,
    run_host_diff,
    run_host_scan,
    scan_summary_text,
)


def _smb_service():
    return ServiceInfo(
        name="smb", version="SMB 2.1", confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason="SMB2 NEGOTIATE response read (dialect SMB 2.1); signing disabled",
        evidence="SMB2 NEGOTIATE response: dialect 0x0210 (SMB 2.1), security mode 0x0000",
        details={"smb_dialect": "SMB 2.1", "smb_signing_enabled": False,
                 "smb_signing_required": False})


def _ftp_service():
    return ServiceInfo(
        name="ftp", confidence=CONFIDENCE_LOW, version_confidence="none",
        reason="port 21/tcp open; banner read, but the service is not recognised by stage 1",
        evidence="220 (vsFTPd 3.5.3)")


def _mysql_service():
    return ServiceInfo(
        name="mysql", product="MySQL", version="8.0.36",
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="MySQL greeting banner read",
        evidence="J\x00\x00\x00\x0a8.0.36\x00")


def _tls_service():
    return ServiceInfo(
        name="https", product="nginx", version="1.24.0",
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="TLS handshake succeeded (TLSv1.3); HTTP Server header: nginx/1.24.0",
        evidence="TLS: TLSv1.3 / TLS_AES_256_GCM_SHA384\nHTTP/1.1 200 OK",
        tls={
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "alpn": "h2",
            "certificate": {
                "subject": "CN=localhost",
                "issuer": "CN=localhost",
                "subject_cn": "localhost",
                "issuer_cn": "localhost",
                "serial": "24015CAF3913AA05",
                "sha256": "ab" * 32,
                "not_before": "2020-01-01T00:00:00Z",
                "not_after": "2021-01-01T00:00:00Z",
                "san_dns": ["localhost"],
                "san_ip": ["127.0.0.1"],
                "self_signed": True,
                "expired": True,
                "days_until_expiry": -100,
                "hostname": "127.0.0.1",
                "hostname_matches": True,
            },
            "weak_protocols": ["TLSv1.1"],
            "checks": [
                {"id": "expired", "status": "issue",
                 "detail": "Certificate expired at 2021-01-01T00:00:00Z."},
                {"id": "self-signed", "status": "issue",
                 "detail": "Certificate is self-signed."},
                {"id": "hostname", "status": "ok",
                 "detail": "Certificate names match 127.0.0.1."},
                {"id": "weak-protocol", "status": "issue",
                 "detail": "Server accepted weak TLS protocol(s): TLSv1.1."},
            ],
            "issues": [
                {"rule": "tls-expired",
                 "title": "TLS certificate expired",
                 "detail": "Certificate expired at 2021-01-01T00:00:00Z.",
                 "confidence": CONFIDENCE_HIGH,
                 "check": "expired"},
                {"rule": "tls-self-signed",
                 "title": "Self-signed TLS certificate",
                 "detail": "Certificate subject and issuer are both "
                           "CN=localhost; it is self-signed.",
                 "confidence": CONFIDENCE_HIGH,
                 "check": "self-signed"},
                {"rule": "tls-weak-protocol",
                 "title": "Weak TLS protocol supported",
                 "detail": "Server accepted weak TLS protocol(s): TLSv1.1.",
                 "confidence": CONFIDENCE_HIGH,
                 "check": "weak-protocol"},
            ],
        },
        details={"server_header": "nginx/1.24.0"})


def _cve_match(cve_id):
    return CveMatch(
        cve_id=cve_id,
        description="A remote flaw allows an attacker to affect the service.",
        confidence=CONFIDENCE_HIGH,
        confidence_reasons=["feed range match"],
        cvss_score=7.5,
        cvss_severity="HIGH",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cvss_version="3.1",
        cwes=["CWE-400"],
        match_sources=["nvd"],
        matched_entry={
            "kind": "range", "version": "*", "wildcard": False,
            "conditional": False,
            "bounds": {"version_start_including": "8.0.0",
                       "version_end_excluding": "8.1.0"},
        },
        vendor_advisories=[], references=[],
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    )


def _fake_scan_for(ports):
    """Patch target for HostScanner.scan, keyed by port number."""
    def fake_scan(scanner_self, hosts):
        results = []
        for entry in hosts:
            result = HostResult(target=entry.target, host=entry.host,
                                ip=entry.ip)
            for port, service in ports.items():
                result.ports.append(PortResult(
                    ip=entry.ip, port=port, service=service))
            result.ports.sort(key=lambda item: item.port)
            results.append(result)
        return results
    return fake_scan


class FakeCveEngine:
    instances = []

    def __init__(self, cache_dir, offline=False, max_age_hours=24.0):
        self.cache_dir = cache_dir
        self.offline = offline
        self.max_age_hours = max_age_hours
        self.__class__.instances.append(self)

    def assess_service(self, service):
        if service.name == "mysql":
            return CveAssessment(
                checked=True, product="mysql:mysql",
                display_product="MySQL", version=service.version,
                matches=[_cve_match("CVE-2099-0001")])
        return CveAssessment(
            checked=True, product=service.name,
            display_product=service.name, version=service.version,
            matches=[])

    def summary(self, assessments):
        total = sum(len(item.matches) for item in assessments)
        return {
            "enabled": True,
            "totals": {
                "services_seen": len(assessments),
                "services_checked": len(assessments),
                "matched_cves": total,
                "unique_cves": 1 if total else 0,
                "kev": 0,
                "epss": 0,
                "by_confidence": {"high": total, "medium": 0, "low": 0},
            },
            "warnings": [],
        }


def _minimal_report(ports, target="vps.example.com"):
    return {
        "tool": "XHackGuard Host Scan",
        "format": "hostscan-report/1",
        "target": target,
        "generated_at": "2026-12-20T10:00:00Z",
        "hosts": [{
            "target": target, "host": target, "ip": "203.0.113.10",
            "ports": ports,
        }],
    }


def _port_entry(port, service=None):
    data = {"port": port, "protocol": "tcp", "state": "open",
            "service": service}
    return data


def _service_dict(name, product, version, confidence="high"):
    software = " ".join(part for part in (product, version) if part)
    label = " ".join(part for part in (name, software) if part)
    return {
        "name": name, "product": product, "version": version,
        "confidence": confidence, "version_confidence": confidence,
        "software": software, "label": label,
    }


class ParseScanRequestTests(unittest.TestCase):
    def test_defaults_and_common_ports(self):
        request = parse_scan_request(target=" 127.0.0.1 ")
        self.assertEqual(request.target, "127.0.0.1")
        self.assertEqual(request.ports, list(DEFAULT_PORTS))
        self.assertIn(445, request.ports)
        self.assertIn(587, request.ports)
        self.assertIn(2375, request.ports)
        self.assertEqual(request.json_path, "")
        self.assertEqual(request.md_path, "")
        self.assertEqual(request.sarif_path, "")
        self.assertEqual(request.fail_on, "")
        self.assertEqual(request.rate, 10.0)
        self.assertEqual(request.jitter, 0.0)
        self.assertEqual(request.timeout, 2.0)
        self.assertEqual(request.workers, 8)
        self.assertEqual(request.max_hosts, 256)
        self.assertFalse(request.cve_enabled)
        self.assertFalse(request.cve_offline)
        self.assertEqual(request.cve_cache, "cve_cache")

    def test_custom_values_and_offline_implies_cve(self):
        request = parse_scan_request(
            target="vps.example.com", scope_file="scope.txt",
            ports_spec="21, 445, 8000-8001", rate="5", jitter="0.5",
            timeout="1.5", workers="4", max_hosts="10", out_dir="out",
            json_path="reports/custom.json", md_path="reports/custom.md",
            sarif_path="reports/custom.sarif", fail_on=" HIGH ",
            cve_enabled=False, cve_offline=True, cve_cache="my_cache",
            cve_max_age="12", base_dir="/tmp/project")
        self.assertEqual(request.ports, [21, 445, 8000, 8001])
        self.assertEqual(request.json_path, "reports/custom.json")
        self.assertEqual(request.md_path, "reports/custom.md")
        self.assertEqual(request.sarif_path, "reports/custom.sarif")
        self.assertEqual(request.fail_on, "high")
        self.assertEqual(request.rate, 5.0)
        self.assertEqual(request.jitter, 0.5)
        self.assertEqual(request.timeout, 1.5)
        self.assertEqual(request.workers, 4)
        self.assertEqual(request.max_hosts, 10)
        self.assertTrue(request.cve_enabled)
        self.assertTrue(request.cve_offline)
        self.assertEqual(request.cve_max_age_hours, 12.0)
        self.assertEqual(request.base_dir, Path("/tmp/project"))
        none = parse_scan_request(target="127.0.0.1", fail_on="none")
        self.assertEqual(none.fail_on, "")
        any_hit = parse_scan_request(target="127.0.0.1", fail_on="ANY")
        self.assertEqual(any_hit.fail_on, "any")

    def test_validation_errors(self):
        with self.assertRaises(HostScanInputError) as ctx:
            parse_scan_request(target="  ")
        self.assertIn("target", str(ctx.exception).lower())
        with self.assertRaises(HostScanInputError) as ctx:
            parse_scan_request(target="127.0.0.1", ports_spec="80,bad")
        self.assertIn("Ports", str(ctx.exception))
        with self.assertRaises(HostScanInputError) as ctx:
            parse_scan_request(target="127.0.0.1", rate="0")
        self.assertIn("Rate", str(ctx.exception))
        with self.assertRaises(HostScanInputError) as ctx:
            parse_scan_request(target="127.0.0.1", workers="2.5")
        self.assertIn("Workers must be an integer", str(ctx.exception))
        with self.assertRaises(HostScanInputError) as ctx:
            parse_scan_request(target="127.0.0.1", workers="99")
        self.assertIn("Workers must be between", str(ctx.exception))

    def test_validation_errors_carry_field_for_frontends(self):
        cases = (
            ({"target": ""}, "target"),
            ({"target": "127.0.0.1", "ports_spec": "0"}, "ports"),
            ({"target": "127.0.0.1", "rate": "0"}, "rate"),
            ({"target": "127.0.0.1", "jitter": "9"}, "jitter"),
            ({"target": "127.0.0.1", "timeout": "0"}, "timeout"),
            ({"target": "127.0.0.1", "workers": "0"}, "workers"),
            ({"target": "127.0.0.1", "max_hosts": "0"}, "max_hosts"),
            ({"target": "127.0.0.1", "cve_max_age": "0"}, "cve_max_age"),
            ({"target": "127.0.0.1", "fail_on": "bogus"}, "fail_on"),
        )
        for kwargs, field in cases:
            with self.subTest(field=field):
                with self.assertRaises(HostScanInputError) as ctx:
                    parse_scan_request(**kwargs)
                self.assertEqual(ctx.exception.field, field)
                self.assertTrue(ctx.exception.detail)

    def test_resolve_out_dir(self):
        base = Path("/tmp/project")
        self.assertEqual(
            resolve_out_dir("out", base, "vps.example.com"),
            base / "out")
        self.assertEqual(
            resolve_out_dir("", base, "vps.example.com", now=100.0),
            base / "host_out" / "vps.example.com-100")
        self.assertEqual(
            resolve_out_dir("", base, "https://bad target!", now=100.0),
            base / "host_out" / "https___bad_target-100")


class ScannerCancelTests(unittest.TestCase):
    def test_cancel_event_prevents_connections(self):
        event = threading.Event()
        event.set()
        scanner = HostScanner(ports=[80, 443], cancel_event=event)
        results = scanner.scan([ResolvedHost(
            target="127.0.0.1", host="127.0.0.1", ip="127.0.0.1")])
        self.assertTrue(scanner.cancelled)
        self.assertEqual(results[0].ports, [])
        self.assertEqual(results[0].closed, 0)
        self.assertEqual(results[0].filtered, 0)
        self.assertEqual(scanner.limiter.count, 0)

    def test_cancel_method_sets_flag(self):
        scanner = HostScanner(ports=[80])
        self.assertFalse(scanner.cancelled)
        scanner.cancel()
        self.assertTrue(scanner.cancelled)


class HostScanBackendTests(unittest.TestCase):
    def test_scan_without_cve_builds_exposure_cards_and_reports(self):
        fake_scan = _fake_scan_for({445: _smb_service(),
                                    21: _ftp_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="21,445",
                out_dir="scan1", cve_enabled=False, base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            out_dir = Path(tmp) / "scan1"
            self.assertEqual(result.out_dir, out_dir)
            self.assertTrue((out_dir / "host-report.json").is_file())
            self.assertTrue((out_dir / "host-report.md").is_file())
            payload = json.loads(
                (out_dir / "host-report.json").read_text(encoding="utf-8"))
            md = (out_dir / "host-report.md").read_text(encoding="utf-8")
        self.assertFalse(result.cancelled)
        self.assertEqual(result.payload, payload)
        self.assertNotIn("cve", payload)
        self.assertEqual(len(payload["entry_paths"]), 2)
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 2})
        self.assertNotIn("cve_id", payload["entry_paths"][0]["findings"][0])
        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            "#### Exposed SMB file sharing - finding confidence: high "
            "(rank 1)", md)
        self.assertIn(
            "#### Exposed FTP service - finding confidence: low (rank 1)",
            md)
        self.assertNotIn("## CVE matches", md)
        self.assertTrue(any("Target: 127.0.0.1" in line for line in logs))
        self.assertTrue(any("Open ports: 2" in line for line in logs))
        self.assertTrue(any("exposure=2" in line for line in logs))
        self.assertTrue(any(str(out_dir) in line for line in logs))

        rows = build_port_rows(payload)
        self.assertEqual([row["port"] for row in rows], [21, 445])
        by_port = {row["port"]: row for row in rows}
        self.assertEqual(by_port[445]["service"], "smb SMB 2.1")
        self.assertEqual(by_port[445]["confidence"], CONFIDENCE_HIGH)
        self.assertEqual(by_port[445]["cves"], "-")
        self.assertEqual(by_port[445]["entry"],
                         "Exposed SMB file sharing [high]")
        self.assertEqual(by_port[21]["confidence"], CONFIDENCE_LOW)
        self.assertEqual(by_port[21]["entry"], "Exposed FTP service [low]")

        entry_rows = build_entry_rows(payload)
        self.assertEqual([row["rank"] for row in entry_rows], [1, 2])
        self.assertEqual([row["top"] for row in entry_rows],
                         ["Exposed SMB file sharing", "Exposed FTP service"])
        self.assertEqual([row["findings"] for row in entry_rows], [1, 1])
        self.assertFalse(any(row["kev"] for row in entry_rows))

        smb_row = by_port[445]
        detail = format_port_detail(
            smb_row["host_entry"], smb_row["port_entry"], smb_row["path"])
        self.assertIn("127.0.0.1 (127.0.0.1) - 445/tcp open", detail)
        self.assertIn("Service: smb SMB 2.1", detail)
        self.assertIn("Service confidence: high", detail)
        self.assertIn("smb_dialect=SMB 2.1", detail)
        self.assertIn("smb_signing_enabled=False", detail)
        self.assertIn("CVE matching: not enabled", detail)
        self.assertIn("Jalur Masuk: card #1  [high]  top=Exposed SMB file "
                      "sharing", detail)

        card_text = format_entry_card(entry_rows[0]["path"])
        self.assertIn("Jalur Masuk #1: 127.0.0.1", card_text)
        self.assertIn("1. Visible from the internet", card_text)
        self.assertIn("2. Entry point", card_text)
        self.assertIn("Target: smb://127.0.0.1:445", card_text)
        self.assertIn("3. Conditions for success", card_text)
        self.assertIn("[observed] Protocol evidence reports SMB dialect: "
                      "SMB 2.1.", card_text)
        self.assertIn("[not applicable] A CVE match is not required",
                      card_text)
        self.assertIn("4. Impact", card_text)
        self.assertIn("5. Safe evidence", card_text)
        self.assertIn("No exploit payload", card_text)
        self.assertIn("6. Remediation", card_text)
        self.assertIn("Exposed SMB file sharing - finding confidence: high "
                      "(rank 1)", card_text)
        self.assertNotIn("CVSS:", card_text)
        ftp_text = format_entry_card(entry_rows[1]["path"])
        self.assertIn("Exposed FTP service - finding confidence: low "
                      "(rank 1)", ftp_text)
        self.assertIn("Jalur Masuk #2: 127.0.0.1", ftp_text)
        self.assertIn("Target: ftp://127.0.0.1:21", ftp_text)
        self.assertIn(
            "[observed] The open port matches a standard FTP port or hint, "
            "but the service identity is low confidence.", ftp_text)

        summary_text = entry_summary_text(
            payload["entry_summary"], len(payload["entry_paths"]))
        self.assertIn("paths=2", summary_text)
        self.assertIn("exposure=2", summary_text)
        self.assertIn("(CVE 0)", summary_text)
        status = scan_summary_text(payload)
        self.assertIn("Hosts: 1", status)
        self.assertIn("Open ports: 2", status)
        self.assertIn("CVE matching: off", status)
        self.assertIn("Jalur Masuk: 2 card(s) (CVE 0, exposure 2)", status)
        text = format_scan_text(payload, out_dir=out_dir)
        self.assertIn("Host scan: 127.0.0.1", text)
        self.assertIn("CVE: not enabled", text)
        self.assertIn("445/tcp  smb SMB 2.1  [confidence: high]", text)
        self.assertIn(f"Artifacts: {out_dir}", text)

    def test_tls_checks_appear_in_gui_reports_logs_and_text(self):
        fake_scan = _fake_scan_for({443: _tls_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="443", out_dir="scan-tls",
                cve_enabled=False, base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            out_dir = Path(tmp) / "scan-tls"
            payload = json.loads(
                (out_dir / "host-report.json").read_text(encoding="utf-8"))
            md = (out_dir / "host-report.md").read_text(encoding="utf-8")
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 3})
        tls = payload["hosts"][0]["ports"][0]["service"]["tls"]
        self.assertTrue(tls["certificate"]["expired"])
        self.assertEqual(tls["weak_protocols"], ["TLSv1.1"])
        card = payload["entry_paths"][0]
        self.assertEqual(
            {finding["rule"] for finding in card["findings"]},
            {"tls-expired", "tls-self-signed", "tls-weak-protocol"})
        self.assertIn("- TLS certificate: subject=CN=localhost", md)
        self.assertIn("- TLS check expired: **issue**", md)
        self.assertIn("## Jalur Masuk", md)
        self.assertTrue(any("exposure=3" in line for line in logs))
        self.assertTrue(any("findings=3" in line for line in logs))

        rows = build_port_rows(payload)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["port"], 443)
        detail = format_port_detail(
            rows[0]["host_entry"], rows[0]["port_entry"], rows[0]["path"])
        self.assertIn("TLS: TLSv1.3 / TLS_AES_256_GCM_SHA384 / h2", detail)
        self.assertIn("TLS certificate: subject=CN=localhost", detail)
        self.assertIn("Weak TLS protocols: TLSv1.1", detail)
        self.assertIn("TLS check expired: issue - Certificate expired at "
                      "2021-01-01T00:00:00Z.", detail)
        self.assertIn("TLS check weak-protocol: issue - Server accepted weak "
                      "TLS protocol(s): TLSv1.1.", detail)

        entry_rows = build_entry_rows(payload)
        self.assertEqual(len(entry_rows), 1)
        self.assertEqual(entry_rows[0]["top"],
                         "Self-signed TLS certificate")
        card_text = format_entry_card(entry_rows[0]["path"])
        self.assertIn("  TLS certificate: subject=CN=localhost", card_text)
        self.assertIn("  TLS check expired: issue - Certificate expired",
                      card_text)
        self.assertIn("TLS certificate expired - finding confidence: high",
                      card_text)
        self.assertIn("Self-signed TLS certificate - finding confidence: high",
                      card_text)
        self.assertIn("Weak TLS protocol supported - finding confidence: high",
                      card_text)
        summary_text = scan_summary_text(payload)
        self.assertIn("exposure 3", summary_text)
        text = format_scan_text(payload, out_dir=out_dir)
        self.assertIn("      TLS issues: TLS certificate expired; Self-signed "
                      "TLS certificate; Weak TLS protocol supported", text)

    def test_scan_with_unique_cve_cards_and_exposure_fallback(self):
        fake_scan = _fake_scan_for({445: _smb_service(),
                                    3306: _mysql_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            FakeCveEngine.instances = []
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445,3306",
                out_dir="scan-cve", cve_enabled=True,
                cve_cache="cache", cve_max_age="6", base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan), \
                    mock.patch("hostscan.cve.matcher.CveEngine",
                               FakeCveEngine):
                result = run_host_scan(request, on_log=logs.append)
            payload = result.payload
            out_dir = Path(tmp) / "scan-cve"
            self.assertTrue((out_dir / "host-report.json").is_file())
            self.assertTrue((out_dir / "host-report.md").is_file())
        engine = FakeCveEngine.instances[0]
        self.assertEqual(engine.cache_dir, str(Path(tmp) / "cache"))
        self.assertTrue(engine.offline is False)
        self.assertEqual(engine.max_age_hours, 6.0)
        self.assertIn("cve", payload)
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 1, "exposure": 1})
        paths = {path["port"]: path for path in payload["entry_paths"]}
        mysql_finding = paths[3306]["findings"][0]
        self.assertEqual(mysql_finding["cve_id"], "CVE-2099-0001")
        self.assertNotEqual(mysql_finding.get("kind"), "exposure")
        self.assertEqual(len(paths[3306]["findings"]), 1)
        smb_finding = paths[445]["findings"][0]
        self.assertEqual(smb_finding["kind"], "exposure")
        self.assertEqual(smb_finding["title"], "Exposed SMB file sharing")

        rows = {row["port"]: row for row in build_port_rows(payload)}
        self.assertEqual(rows[3306]["cves"], "1")
        self.assertEqual(rows[3306]["entry"], "CVE-2099-0001 [high]")
        self.assertEqual(rows[445]["cves"], "0")
        self.assertEqual(rows[445]["entry"], "Exposed SMB file sharing [high]")
        mysql_detail = format_port_detail(
            rows[3306]["host_entry"], rows[3306]["port_entry"],
            rows[3306]["path"])
        self.assertIn("CVE matching: 1 match(es) [MySQL 8.0.36]", mysql_detail)
        self.assertIn("CVE-2099-0001  confidence=high  CVSS 7.5 HIGH",
                      mysql_detail)
        self.assertIn("Jalur Masuk: card #", mysql_detail)
        cve_card = format_entry_card(rows[3306]["path"])
        self.assertIn("CVE-2099-0001 - finding confidence: high", cve_card)
        self.assertIn("CVSS: 7.5 HIGH (v3.1)", cve_card)
        self.assertIn("CWE: CWE-400", cve_card)
        self.assertIn("6. Remediation", cve_card)
        self.assertIn("CVE matches: 1 (1 unique)", scan_summary_text(payload))
        self.assertIn("Jalur Masuk: 2 card(s) (CVE 1, exposure 1)",
                      scan_summary_text(payload))
        self.assertIn("CVE: checked=2/2  matches=1 (1 unique)",
                      format_scan_text(payload))
        self.assertTrue(any("CVE: checked=2/2" in line for line in logs))

    def test_offline_missing_cache_logs_clear_feed_warnings(self):
        nginx = ServiceInfo(
            name="http", product="nginx", version="1.24.0",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_HIGH,
            reason="HTTP Server header",
            details={"server_header": "nginx/1.24.0"})
        fake_scan = _fake_scan_for({8000: nginx})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="8000", out_dir="miss",
                cve_enabled=True, cve_offline=True, cve_cache="empty-cache",
                base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            out = Path(tmp) / "miss"
            md = (out / "host-report.md").read_text(encoding="utf-8")
            self.assertFalse((Path(tmp) / "empty-cache").exists())
        warnings = "\n".join(
            line for line in logs if line.startswith("warning:"))
        self.assertIn("NVD data unavailable for f5:nginx", warnings)
        self.assertIn("offline and no cached NVD data for f5:nginx",
                      warnings)
        self.assertIn("Vendor advisory data unavailable for nginx", warnings)
        self.assertIn("offline and no cached vendor advisory data (nginx)",
                      warnings)
        self.assertTrue(result.payload["cve"]["warnings"])
        self.assertEqual(result.payload["cve"]["totals"]["services_checked"], 0)
        self.assertIn("**Feed warnings**", md)
        self.assertIn("offline and no cached NVD data for f5:nginx", md)

    def test_cancelled_scan_keeps_partial_results(self):
        def fake_scan(scanner_self, hosts):
            entry = hosts[0]
            result = HostResult(target=entry.target, host=entry.host,
                                ip=entry.ip)
            result.ports.append(PortResult(
                ip=entry.ip, port=445, service=_smb_service()))
            scanner_self.cancel()
            return [result]

        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="21,445",
                out_dir="stopped", base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request)
            self.assertTrue(result.cancelled)
            self.assertTrue(
                (Path(tmp) / "stopped" / "host-report.json").is_file())
        self.assertIn("STOPPED: partial results",
                      scan_summary_text(result.payload, cancelled=True))
        self.assertIn("[STOPPED: partial results]",
                      format_scan_text(result.payload, cancelled=True))

    def test_scan_input_errors(self):
        request = parse_scan_request(target="127.0.0.1", ports_spec="80",
                                     scope_file="missing.txt",
                                     base_dir="/tmp")
        with self.assertRaises(HostScanInputError) as ctx:
            run_host_scan(request)
        self.assertIn("Scope", str(ctx.exception))

    def test_scan_writes_custom_json_and_md_paths(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445", out_dir="scan1",
                json_path="copies/custom.json", md_path="copies/custom.md",
                base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            folder = Path(tmp)
            json_copy = folder / "copies" / "custom.json"
            md_copy = folder / "copies" / "custom.md"
            self.assertEqual(result.json_path, json_copy)
            self.assertEqual(result.md_path, md_copy)
            self.assertTrue(json_copy.is_file())
            self.assertTrue(md_copy.is_file())
            self.assertEqual(
                json.loads(json_copy.read_text(encoding="utf-8")),
                result.payload)
            self.assertEqual(md_copy.read_text(encoding="utf-8"),
                             (folder / "scan1" / "host-report.md")
                             .read_text(encoding="utf-8"))
        self.assertIn(f"JSON: {json_copy}", logs)
        self.assertIn(f"MD: {md_copy}", logs)

    def test_scan_custom_report_write_error_uses_output_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a folder", encoding="utf-8")
            for field, name in (("json_path", "custom.json"),
                                ("md_path", "custom.md"),
                                ("sarif_path", "custom.sarif")):
                with self.subTest(field=field):
                    request = parse_scan_request(
                        target="127.0.0.1", ports_spec="445",
                        out_dir=f"scan-{field}",
                        base_dir=tmp, **{field: f"blocker/{name}"})
                    with mock.patch.object(
                            HostScanner, "scan",
                            new=_fake_scan_for({445: _smb_service()})):
                        with self.assertRaises(HostScanInputError) as ctx:
                            run_host_scan(request)
                    self.assertEqual(ctx.exception.field, "output")
                    self.assertIn("Cannot write reports",
                                  str(ctx.exception))

    def test_scan_sarif_and_fail_on_threshold(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445", out_dir="scan1",
                sarif_path="reports/scan.sarif", fail_on="any",
                base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            sarif_file = Path(tmp) / "reports" / "scan.sarif"
            self.assertEqual(result.sarif_path, sarif_file)
            self.assertEqual(result.fail_on, "any")
            self.assertTrue(result.threshold_exceeded)
            self.assertEqual(result.threshold_hits, 1)
            self.assertTrue(sarif_file.is_file())
            data = json.loads(sarif_file.read_text(encoding="utf-8"))
            run = data["runs"][0]
            self.assertEqual(len(run["results"]), 1)
            self.assertEqual(run["results"][0]["ruleId"],
                             "hostscan:exposure:smb")
            self.assertIn(f"SARIF: {sarif_file}", logs)
            self.assertIn("FAIL: fail-on=any matched 1 finding(s)", logs)

            pass_logs = []
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445", out_dir="scan2",
                fail_on="high", base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=pass_logs.append)
            self.assertEqual(result.fail_on, "high")
            self.assertFalse(result.threshold_exceeded)
            self.assertEqual(result.threshold_hits, 0)
            self.assertIsNone(result.sarif_path)
            self.assertIn(
                "PASS: fail-on=high; no finding at or above threshold",
                pass_logs)


class HostDiffBackendTests(unittest.TestCase):
    def _write(self, folder: Path, name: str, ports) -> Path:
        path = folder / name
        path.write_text(json.dumps(_minimal_report(ports)),
                        encoding="utf-8")
        return path

    def test_diff_without_and_with_output_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = self._write(folder, "old.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
            ])
            new = self._write(folder, "new.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
                _port_entry(3389, _service_dict("rdp", "RDP", "TLS")),
            ])
            plain = run_host_diff(str(old), str(new))
            self.assertIsNone(plain.out_dir)
            self.assertEqual(plain.data["format"], DIFF_FORMAT)
            self.assertEqual(plain.data["summary"]["ports"]["added"], 1)
            self.assertEqual(plain.data["summary"]["ports"]["unchanged"], 1)
            self.assertEqual(plain.data["summary"]["services"]["added"], 1)
            rows = diff_rows(plain.data)
            self.assertEqual(len(rows), 2)
            self.assertEqual(
                [(row["area"], row["status"]) for row in rows],
                [("Ports", "added"), ("Services", "added")])
            text = format_diff_text(plain.data)
            self.assertIn("Host scan diff", text)
            self.assertIn("Ports: +1 -0 ~0 unchanged=1", text)
            self.assertIn("Services: +1 -0 ~0 unchanged=1", text)
            self.assertIn("+ [added] 203.0.113.10:3389/tcp", text)
            self.assertIn("vps.example.com", text)
            summary = diff_summary_text(plain.data)
            self.assertIn("CVE: +0 -0 ~0 unchanged=0", summary)

            saved = run_host_diff(str(old), str(new), out_dir="diff-out",
                                  base_dir=tmp)
            self.assertEqual(saved.out_dir, folder / "diff-out")
            self.assertIsNone(saved.html_path)
            self.assertTrue((folder / "diff-out" / "host-diff.json").is_file())
            self.assertTrue((folder / "diff-out" / "host-diff.md").is_file())
            diff_html = folder / "diff-out" / "host-diff.html"
            self.assertTrue(diff_html.is_file())
            written = json.loads(
                (folder / "diff-out" / "host-diff.json").read_text(
                    encoding="utf-8"))
            self.assertEqual(written["format"], DIFF_FORMAT)
            document = diff_html.read_text(encoding="utf-8")
            self.assertEqual(document, render_html(saved.data))
            self.assertIn("Host Scan Diff: vps.example.com", document)
            self.assertNotIn("<script", document.lower())

    def test_diff_writes_custom_json_and_md_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = self._write(folder, "old.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
            ])
            new = self._write(folder, "new.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
                _port_entry(3389, _service_dict("rdp", "RDP", "TLS")),
            ])
            result = run_host_diff(
                str(old), str(new),
                json_path="copies/diff.json", md_path="copies/diff.md",
                base_dir=tmp)
            json_copy = folder / "copies" / "diff.json"
            md_copy = folder / "copies" / "diff.md"
            self.assertIsNone(result.out_dir)
            self.assertEqual(result.json_path, json_copy)
            self.assertEqual(result.md_path, md_copy)
            self.assertTrue(json_copy.is_file())
            self.assertTrue(md_copy.is_file())
            self.assertEqual(
                json.loads(json_copy.read_text(encoding="utf-8")),
                result.data)
            self.assertEqual(md_copy.read_text(encoding="utf-8"),
                             render_markdown(result.data))
            self.assertIn("# XHackGuard host scan diff",
                          md_copy.read_text(encoding="utf-8"))

    def test_diff_writes_custom_html_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = self._write(folder, "old.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
            ])
            new = self._write(folder, "new.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
                _port_entry(3389, _service_dict("rdp", "RDP", "TLS")),
            ])
            result = run_host_diff(
                str(old), str(new), html_path="copies/diff.html",
                base_dir=tmp)
            html_copy = folder / "copies" / "diff.html"
            self.assertIsNone(result.out_dir)
            self.assertIsNone(result.json_path)
            self.assertIsNone(result.md_path)
            self.assertEqual(result.html_path, html_copy)
            self.assertTrue(html_copy.is_file())
            self.assertEqual(html_copy.read_text(encoding="utf-8"),
                             render_html(result.data))
            self.assertIn("Host Scan Diff: vps.example.com",
                          html_copy.read_text(encoding="utf-8"))
            self.assertIn("203.0.113.10:3389/tcp",
                          html_copy.read_text(encoding="utf-8"))

    def test_diff_custom_report_write_error_uses_output_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = self._write(folder, "old.json", [])
            blocker = folder / "blocker"
            blocker.write_text("not a folder", encoding="utf-8")
            for field, name in (("md_path", "diff.md"),
                                ("html_path", "diff.html")):
                with self.subTest(field=field):
                    with self.assertRaises(HostScanInputError) as ctx:
                        run_host_diff(
                            str(old), str(old),
                            **{field: f"blocker/{name}"}, base_dir=tmp)
                    self.assertEqual(ctx.exception.field, "output")
                    self.assertIn("Cannot write diff reports",
                                  str(ctx.exception))

    def test_diff_no_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = self._write(folder, "old.json", [
                _port_entry(445, _service_dict("smb", "", "SMB 2.1")),
            ])
            result = run_host_diff(str(old), str(old))
        self.assertEqual(diff_rows(result.data), [])
        self.assertIn("No differences between the two reports.",
                      format_diff_text(result.data))

    def test_diff_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            valid = self._write(folder, "old.json", [])
            bad = folder / "bad.json"
            bad.write_text(json.dumps({"format": "wrong"}), encoding="utf-8")
            with self.assertRaises(HostScanInputError):
                run_host_diff("", str(valid))
            with self.assertRaises(DiffError):
                run_host_diff(str(folder / "missing.json"), str(valid))
            with self.assertRaises(DiffError):
                run_host_diff(str(valid), str(bad))


if __name__ == "__main__":
    unittest.main()
