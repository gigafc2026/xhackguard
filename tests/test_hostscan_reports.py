"""Tests for the standalone HTML report and CSV inventory export."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan.gui_backend import (  # noqa: E402
    HostScanInputError,
    parse_scan_request,
    run_host_scan,
)
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.report import (  # noqa: E402
    INVENTORY_COLUMNS,
    inventory_rows,
    render_csv,
    render_html,
    write_csv,
    write_html,
)
from hostscan.scanner import HostScanner  # noqa: E402


def _smb_service():
    return ServiceInfo(
        name="smb", version="SMB 2.1", confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason="SMB2 NEGOTIATE response read (dialect SMB 2.1); signing disabled",
        evidence="SMB2 NEGOTIATE response: dialect 0x0210 (SMB 2.1), "
                 "security mode 0x0000",
        details={"smb_dialect": "SMB 2.1", "smb_signing_enabled": False,
                 "smb_signing_required": False})


def _fake_scan_for(services):
    def fake_scan(scanner_self, hosts):
        results = []
        for entry in hosts:
            result = HostResult(target=entry.target, host=entry.host,
                                ip=entry.ip)
            for port, service in services.items():
                result.ports.append(PortResult(
                    ip=entry.ip, port=port, service=service))
            result.ports.sort(key=lambda item: item.port)
            results.append(result)
        return results
    return fake_scan


def _sample_payload():
    cve_match = {
        "cve_id": "CVE-2099-0001",
        "description": "A remote flaw allows an attacker to affect the service.",
        "confidence": "high",
        "confidence_reasons": ["feed range match"],
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_version": "3.1",
        "cwes": ["CWE-400"],
        "match_sources": ["nvd"],
        "kev": {"date_added": "2026-01-01", "due_date": "2026-02-01",
                "ransomware": False},
        "epss": {"score": 0.42, "percentile": 0.9},
    }
    http_audit = {
        "scheme": "https",
        "status": 200,
        "title": '<script>alert(1)</script> & "Shop"',
        "redirect_location": "",
        "https_redirect": False,
        "security_headers": {
            "present": [],
            "missing": ["strict-transport-security"],
        },
        "cookies": [{
            "name": "session", "secure": False, "httponly": False,
            "samesite": "",
            "missing": ["Secure", "HttpOnly", "SameSite"],
        }],
        "fingerprints": [{
            "source": "Server", "product": "nginx", "version": "1.24.0",
            "raw": "nginx/1.24.0",
        }],
        "checks": [
            {"id": "title", "label": "Page title", "status": "ok",
             "detail": "Page title found."},
            {"id": "header-hsts", "label": "HSTS", "status": "issue",
             "detail": "HSTS header is missing."},
            {"id": "cookies", "label": "Cookie attributes", "status": "issue",
             "detail": "Cookie attributes missing: session is missing "
                       "Secure, HttpOnly, SameSite."},
        ],
        "issues": [
            {"rule": "http-missing-security-headers",
             "title": "Missing HTTP security headers",
             "detail": "Missing security headers: strict-transport-security.",
             "confidence": "high", "check": "security-headers"},
            {"rule": "http-cookie-insecure",
             "title": "Cookie missing security attributes",
             "detail": "Cookie attributes missing: session is missing "
                       "Secure, HttpOnly, SameSite.",
             "confidence": "high", "check": "cookies"},
        ],
    }
    tls = {
        "version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "alpn": "h2",
        "certificate": {
            "subject": "CN=vps.example.com",
            "issuer": "CN=vps.example.com",
            "not_after": "2126-01-01T00:00:00Z",
            "self_signed": True,
            "expired": False,
            "hostname": "vps.example.com",
            "hostname_matches": True,
        },
        "weak_protocols": [],
        "checks": [
            {"id": "expired", "label": "Certificate expiry", "status": "ok",
             "detail": "Certificate is valid."},
            {"id": "self-signed", "label": "Self-signed certificate",
             "status": "issue",
             "detail": "Certificate subject and issuer are both "
                       "CN=vps.example.com; it is self-signed."},
        ],
        "issues": [
            {"rule": "tls-self-signed", "title": "Self-signed TLS certificate",
             "detail": "Certificate subject and issuer are both "
                       "CN=vps.example.com; it is self-signed.",
             "confidence": "high", "check": "self-signed"},
        ],
    }
    cve_finding = {
        "cve_id": "CVE-2099-0001",
        "rank": 1,
        "confidence": "high",
        "confidence_reasons": ["feed range match"],
        "entry_point": {
            "status": "candidate",
            "label": "HTTPS on port 443",
            "target": "https://vps.example.com:443/",
            "advisory_focus": "Remote flaw",
            "summary": "Candidate entry at https://vps.example.com:443/.",
            "note": "Not confirmed by exploitation.",
        },
        "conditions": [
            {"status": "observed", "text": "nginx answered on 203.0.113.10:443/tcp."},
            {"status": "unknown", "text": "Attacker reachable from the Internet."},
        ],
        "impact": {
            "summary": "Remote flaw impact.",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "cwes": ["CWE-400"],
            "kev": {"date_added": "2026-01-01",
                    "due_date": "2026-02-01", "ransomware": False},
            "epss": {"score": 0.42, "percentile": 0.9},
            "basis": ["NVD CPE range match"],
            "note": "Not proof of exploitability.",
        },
        "safe_evidence": [
            {"kind": "banner", "label": "Banner",
             "value": "Server: nginx/1.24.0"},
            {"kind": "link", "label": "NVD",
             "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"},
        ],
        "remediation": {
            "permanent": ["Upgrade nginx."],
            "mitigation": ["Restrict access."],
            "verify": ["Re-scan the host."],
            "sources": ["https://nginx.org/en/security_advisories.html"],
            "note": "Vendor advisory.",
        },
    }
    smb_finding = {
        "title": "Exposed SMB file sharing",
        "rule": "smb",
        "rank": 1,
        "confidence": "high",
        "confidence_reasons": ["Exposure rule for SMB."],
        "entry_point": {
            "status": "candidate",
            "label": "SMB on port 445",
            "target": "smb://vps.example.com:445",
            "summary": "Candidate entry at smb://vps.example.com:445.",
            "note": "Inferred from observed exposure.",
        },
        "conditions": [
            {"status": "observed", "text": "SMB answered on 203.0.113.10:445/tcp."},
        ],
        "impact": {
            "summary": "Exposed SMB file sharing can leak files.",
            "basis": ["Exposure rule: SMB"],
        },
        "safe_evidence": [
            {"kind": "exposure", "label": "Reachable",
             "value": "203.0.113.10:445/tcp open"},
        ],
        "remediation": {
            "permanent": ["Disable SMB on internet-facing interfaces."],
            "mitigation": ["Block SMB ports from untrusted networks."],
            "verify": ["Re-scan and confirm SMB is closed."],
            "sources": [],
        },
    }
    path_https = {
        "id": "203.0.113.10:443/tcp",
        "rank": 1,
        "host": "vps.example.com",
        "ip": "203.0.113.10",
        "port": 443,
        "protocol": "tcp",
        "service": "https nginx 1.24.0",
        "confidence": "high",
        "visible": {
            "summary": "https nginx was reachable at 203.0.113.10:443/tcp.",
            "endpoint": "203.0.113.10:443/tcp",
            "service_name": "https",
            "product": "nginx",
            "version": "1.24.0",
            "service_confidence": "high",
            "version_confidence": "high",
            "reason": "TLS handshake succeeded; page title: <script>alert(1)</script>",
            "banner": "HTTP/1.1 200 OK | Server: nginx/1.24.0",
            "tls": tls,
            "http": http_audit,
            "observed_at": "2026-12-26T00:00:00Z",
        },
        "findings": [cve_finding],
    }
    path_smb = {
        "id": "203.0.113.10:445/tcp",
        "rank": 2,
        "host": "vps.example.com",
        "ip": "203.0.113.10",
        "port": 445,
        "protocol": "tcp",
        "service": "smb SMB 2.1",
        "confidence": "high",
        "visible": {
            "summary": "smb was reachable at 203.0.113.10:445/tcp.",
            "endpoint": "203.0.113.10:445/tcp",
            "service_name": "smb",
            "product": "",
            "version": "SMB 2.1",
            "service_confidence": "high",
            "version_confidence": "high",
            "reason": "SMB2 NEGOTIATE response read.",
            "banner": "SMB2 NEGOTIATE response",
            "tls": {},
            "observed_at": "2026-12-26T00:00:00Z",
        },
        "findings": [smb_finding],
    }
    host = {
        "target": "vps.example.com",
        "host": "vps.example.com",
        "ip": "203.0.113.10",
        "counts": {"open": 3, "closed": 10, "filtered": 2},
        "ports": [
            {
                "port": 443, "protocol": "tcp", "state": "open",
                "service": {
                    "name": "https", "product": "nginx", "version": "1.24.0",
                    "confidence": "high", "version_confidence": "high",
                    "label": "https nginx 1.24.0",
                    "reason": "TLS handshake succeeded; page title: "
                              "<script>alert(1)</script>",
                    "evidence": "HTTP/1.1 200 OK\nServer: nginx/1.24.0",
                    "tls": tls,
                    "details": {"http": http_audit,
                                "server_header": "nginx/1.24.0"},
                },
                "cve": {
                    "checked": True, "product": "f5:nginx",
                    "display_product": "nginx", "version": "1.24.0",
                    "reason": "1 match", "matches": [cve_match],
                },
            },
            {
                "port": 445, "protocol": "tcp", "state": "open",
                "service": {
                    "name": "smb", "product": "", "version": "SMB 2.1",
                    "confidence": "high", "version_confidence": "high",
                    "label": "smb SMB 2.1",
                    "reason": "SMB2 NEGOTIATE response read.",
                    "evidence": "SMB2 NEGOTIATE response",
                    "tls": {}, "details": {"smb_dialect": "SMB 2.1"},
                },
            },
            {
                "port": 8080, "protocol": "tcp", "state": "open",
                "service": {
                    "name": "http", "product": "=evil", "version": "1.0",
                    "confidence": "medium", "version_confidence": "high",
                    "label": "http =evil 1.0",
                    "reason": "HTTP 1.1 response read (status 301)",
                    "evidence": "HTTP/1.1 301 Moved Permanently",
                    "tls": {},
                    "details": {"http": {
                        "scheme": "http", "status": 301, "title": "Redirect",
                        "redirect_location": "https://vps.example.com/",
                        "https_redirect": True,
                        "security_headers": {"present": [], "missing": []},
                        "cookies": [], "fingerprints": [],
                        "checks": [], "issues": [],
                    }},
                },
            },
        ],
        "errors": ["445/tcp: timeout"],
    }
    empty_host = {
        "target": "vps.example.com",
        "host": "other.example.com",
        "ip": "203.0.113.11",
        "counts": {"open": 0, "closed": 1, "filtered": 0},
        "ports": [],
        "errors": [],
    }
    return {
        "tool": "XHackGuard Host Scan",
        "format": "hostscan-report/1",
        "target": "vps.example.com",
        "generated_at": "2026-12-26T00:00:00Z",
        "duration": 1.25,
        "scope": {
            "summary": "1 allow / 0 deny rule(s) from <target only> -> 1 host(s)",
            "rules": ["target vps.example.com"],
        },
        "settings": {
            "ports": [443, 445, 8080], "rate": 10.0, "jitter": 0.0,
            "timeout": 2.0, "workers": 8, "max_hosts": 256,
        },
        "totals": {
            "hosts": 2, "hosts_with_open_ports": 1, "ports_scanned": 16,
            "connections": 16, "open_ports": 3,
            "confidence": {"high": 2, "medium": 1, "low": 0},
        },
        "hosts": [host, empty_host],
        "skipped_hosts": ["192.0.2.9"],
        "notes": ["External view only.", "Note with <tag> & special"],
        "cve": {
            "enabled": True, "offline": False, "cache_dir": "cve_cache",
            "max_age_hours": 24.0,
            "totals": {
                "services_seen": 3, "services_checked": 1,
                "services_with_matches": 1, "matched_cves": 1,
                "unique_cves": 1,
                "by_confidence": {"high": 1, "medium": 0, "low": 0},
                "kev": 1, "epss": 1, "suppressed_by_vendor": 0,
            },
            "feeds": {"nvd": {
                "status": "cached", "count": 100,
                "fetched_at": "2026-12-25T00:00:00Z", "error": "",
            }},
            "warnings": ["Sample warning"],
        },
        "entry_paths": [path_https, path_smb],
        "entry_summary": {
            "enabled": True,
            "note": "Jalur Masuk summarize attacker-view steps.",
            "totals": {
                "paths": 2, "findings": 2, "kev": 1,
                "by_confidence": {"high": 2, "medium": 0, "low": 0},
            },
            "by_kind": {"cve": 1, "exposure": 1},
        },
        "baseline": {
            "enabled": True,
            "note": "Accepted findings.",
            "sources": [{"type": "exceptions", "path": "exceptions.txt",
                         "entries": 2}],
            "entries": 2,
            "accepted_count": 1,
            "accepted": [{
                "endpoint": "203.0.113.10:445/tcp",
                "host": "vps.example.com", "ip": "203.0.113.10",
                "port": 445, "protocol": "tcp",
                "service": "smb SMB 2.1", "kind": "exposure",
                "rule": "smb", "cve_id": "",
                "title": "Exposed SMB file sharing", "confidence": "high",
                "entry_path_rank": 1, "reason": "Accepted by owner",
                "source": "exceptions", "source_file": "exceptions.txt",
            }],
            "unmatched_count": 1,
            "unmatched": [{
                "rule": "rdp", "host": "*", "port": 3389,
                "reason": "no match", "source": "exceptions",
                "source_file": "exceptions.txt",
            }],
        },
    }


class HtmlReportTests(unittest.TestCase):
    def test_render_html_is_standalone_and_complete(self):
        payload = _sample_payload()
        document = render_html(payload)
        self.assertTrue(document.startswith("<!DOCTYPE html>"))
        self.assertIn('<meta charset="utf-8">', document)
        self.assertNotIn("stylesheet", document.lower())
        self.assertNotIn("<script", document.lower())
        self.assertNotIn("src=", document.lower())
        self.assertIn("alert(1)", document)
        self.assertNotIn("<script>alert(1)</script>", document)
        self.assertIn(
            "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Shop&quot;",
            document)
        self.assertIn("Host Scan: vps.example.com", document)
        self.assertIn("Generated 2026-12-26T00:00:00Z", document)
        self.assertIn("duration 1.25s", document)
        self.assertIn("Note with &lt;tag&gt; &amp; special", document)
        self.assertIn("1 allow / 0 deny rule(s) from &lt;target only&gt;", document)
        self.assertIn("<h2>Summary</h2>", document)
        self.assertIn("Jalur Masuk findings", document)
        self.assertIn("Accepted findings", document)
        self.assertIn("other.example.com (203.0.113.11)", document)
        self.assertIn(
            "No open TCP ports found in the scanned set.", document)
        self.assertIn("445/tcp: timeout", document)
        self.assertIn("443/tcp", document)
        self.assertIn("https nginx 1.24.0", document)
        self.assertIn("TLS certificate:", document)
        self.assertIn("Certificate subject and issuer are both", document)
        self.assertIn("TLS check", document)
        self.assertIn("HTTP: HTTPS 200; title:", document)
        self.assertIn("Version fingerprint: Server: nginx 1.24.0", document)
        self.assertIn(
            "Cookies: session (missing Secure, HttpOnly, SameSite)", document)
        self.assertIn("HSTS header is missing.", document)
        self.assertIn("<h2>CVE matches</h2>", document)
        self.assertIn("CVE-2099-0001", document)
        self.assertIn("CISA KEV", document)
        self.assertIn("Sample warning", document)
        self.assertIn("<h2>Jalur Masuk</h2>", document)
        self.assertIn("Jalur Masuk 1: vps.example.com", document)
        self.assertIn("Jalur Masuk 2: vps.example.com", document)
        self.assertIn("Entry point", document)
        self.assertIn("Conditions for success", document)
        self.assertIn("Safe evidence", document)
        self.assertIn("Remediation", document)
        self.assertIn("Upgrade nginx.", document)
        self.assertIn("Disable SMB on internet-facing interfaces.", document)
        self.assertIn(
            "https://nvd.nist.gov/vuln/detail/CVE-2099-0001", document)
        self.assertIn("<h2>Baseline and exclusions</h2>", document)
        self.assertIn("Accepted by owner", document)
        self.assertIn("Unmatched entries", document)
        self.assertIn("rdp", document)
        self.assertIn("<h2>Notes</h2>", document)
        self.assertIn("External view only.", document)
        self.assertNotIn("#### ", document)
        self.assertIn("</html>", document)

    def test_write_html_creates_parents_and_accepts_report(self):
        payload = _sample_payload()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "report.html"
            write_html(payload, path)
            self.assertEqual(path.read_text(encoding="utf-8"),
                             render_html(payload))
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        host.ports = [PortResult(
            ip="203.0.113.10", port=445, service=_smb_service())]
        report = HostScanReport(
            target="vps.example.com", hosts=[host],
            started_at=90.0, finished_at=100.0)
        document = render_html(report.to_dict())
        self.assertIn("Host Scan: vps.example.com", document)
        self.assertIn("smb SMB 2.1", document)


class CsvInventoryTests(unittest.TestCase):
    def test_inventory_rows_and_render_csv(self):
        payload = _sample_payload()
        rows = inventory_rows(payload)
        self.assertEqual(len(rows), 3)
        text = render_csv(payload)
        self.assertTrue(text.startswith(",".join(INVENTORY_COLUMNS) + "\n"))
        parsed = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(list(parsed[0]), list(INVENTORY_COLUMNS))
        self.assertEqual(len(parsed), 3)
        https = parsed[0]
        self.assertEqual(https["host"], "vps.example.com")
        self.assertEqual(https["ip"], "203.0.113.10")
        self.assertEqual(https["port"], "443")
        self.assertEqual(https["protocol"], "tcp")
        self.assertEqual(https["state"], "open")
        self.assertEqual(https["service"], "https nginx 1.24.0")
        self.assertEqual(https["product"], "nginx")
        self.assertEqual(https["version"], "1.24.0")
        self.assertEqual(https["confidence"], "high")
        self.assertEqual(https["version_confidence"], "high")
        self.assertEqual(https["tls"], "yes")
        self.assertEqual(https["tls_version"], "TLSv1.3")
        self.assertEqual(https["tls_certificate_subject"],
                         "CN=vps.example.com")
        self.assertEqual(https["tls_certificate_issuer"],
                         "CN=vps.example.com")
        self.assertEqual(https["tls_certificate_not_after"],
                         "2126-01-01T00:00:00Z")
        self.assertEqual(https["tls_certificate_expired"], "no")
        self.assertEqual(https["tls_issues"], "tls-self-signed")
        self.assertEqual(https["http_status"], "200")
        self.assertEqual(https["http_title"],
                         '<script>alert(1)</script> & "Shop"')
        self.assertEqual(https["http_https_redirect"], "n/a")
        self.assertEqual(https["http_missing_security_headers"],
                         "strict-transport-security")
        self.assertEqual(
            https["http_cookies"],
            "session (missing Secure, HttpOnly, SameSite)")
        self.assertEqual(https["http_fingerprints"],
                         "Server: nginx 1.24.0")
        self.assertEqual(
            https["http_issues"],
            "http-missing-security-headers; http-cookie-insecure")
        self.assertEqual(https["cve_count"], "1")
        self.assertEqual(https["cve_ids"], "CVE-2099-0001")
        self.assertEqual(https["entry_path_rank"], "1")
        self.assertEqual(https["entry_path_confidence"], "high")
        self.assertEqual(https["top_finding"], "CVE-2099-0001")

        smb = parsed[1]
        self.assertEqual(smb["port"], "445")
        self.assertEqual(smb["service"], "smb SMB 2.1")
        self.assertEqual(smb["tls"], "no")
        self.assertEqual(smb["tls_certificate_subject"], "")
        self.assertEqual(smb["http_status"], "")
        self.assertEqual(smb["http_https_redirect"], "")
        self.assertEqual(smb["cve_count"], "0")
        self.assertEqual(smb["entry_path_rank"], "2")
        self.assertEqual(smb["top_finding"], "Exposed SMB file sharing")

        http_redirect = parsed[2]
        self.assertEqual(http_redirect["port"], "8080")
        self.assertEqual(http_redirect["product"], "'=evil")
        self.assertEqual(http_redirect["http_status"], "301")
        self.assertEqual(http_redirect["http_title"], "Redirect")
        self.assertEqual(http_redirect["http_https_redirect"], "yes")
        self.assertEqual(http_redirect["entry_path_rank"], "")
        self.assertEqual(http_redirect["top_finding"], "")

    def test_render_csv_empty_and_write_csv(self):
        self.assertEqual(render_csv({"hosts": []}),
                         ",".join(INVENTORY_COLUMNS) + "\n")
        payload = _sample_payload()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "inventory.csv"
            write_csv(payload, path)
            self.assertEqual(path.read_text(encoding="utf-8"),
                             render_csv(payload))
        parsed = list(csv.DictReader(io.StringIO(render_csv(payload))))
        self.assertEqual(len(parsed), 3)

    def test_custom_column_commas_and_quotes_are_escaped(self):
        payload = _sample_payload()
        payload["hosts"][0]["ports"][1]["service"]["reason"] = (
            'Reason, with "quotes"')
        text = render_csv(payload)
        parsed = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(len(parsed), 3)
        self.assertNotIn('Reason, with "quotes"', text.split("\n")[1])


class ReportsBackendTests(unittest.TestCase):
    def test_gui_backend_writes_html_and_csv_and_custom_copy(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445", out_dir="scan1",
                html_path="copies/custom.html",
                csv_path="copies/custom.csv", base_dir=tmp)
            self.assertEqual(request.html_path, "copies/custom.html")
            self.assertEqual(request.csv_path, "copies/custom.csv")
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            folder = Path(tmp)
            default_html = folder / "scan1" / "host-report.html"
            default_csv = folder / "scan1" / "host-inventory.csv"
            html_copy = folder / "copies" / "custom.html"
            csv_copy = folder / "copies" / "custom.csv"
            self.assertEqual(result.html_path, html_copy)
            self.assertEqual(result.csv_path, csv_copy)
            for path in (default_html, default_csv, html_copy, csv_copy):
                self.assertTrue(path.is_file(), path)
            self.assertEqual(html_copy.read_text(encoding="utf-8"),
                             default_html.read_text(encoding="utf-8"))
            self.assertEqual(csv_copy.read_text(encoding="utf-8"),
                             default_csv.read_text(encoding="utf-8"))
            document = html_copy.read_text(encoding="utf-8")
            self.assertIn("Host Scan: 127.0.0.1", document)
            self.assertIn("Exposed SMB file sharing", document)
            rows = list(csv.DictReader(
                io.StringIO(csv_copy.read_text(encoding="utf-8"))))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["port"], "445")
            self.assertEqual(rows[0]["service"], "smb SMB 2.1")
            self.assertEqual(rows[0]["top_finding"],
                             "Exposed SMB file sharing")
            self.assertEqual(rows[0]["entry_path_rank"], "1")
        self.assertIn(f"HTML: {html_copy}", logs)
        self.assertIn(f"CSV: {csv_copy}", logs)

    def test_gui_backend_html_csv_write_error_uses_output_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a folder", encoding="utf-8")
            for field, name in (("html_path", "custom.html"),
                                ("csv_path", "custom.csv")):
                with self.subTest(field=field):
                    request = parse_scan_request(
                        target="127.0.0.1", ports_spec="445",
                        out_dir=f"scan-{field}", base_dir=tmp,
                        **{field: f"blocker/{name}"})
                    with mock.patch.object(
                            HostScanner, "scan",
                            new=_fake_scan_for({445: _smb_service()})):
                        with self.assertRaises(HostScanInputError) as ctx:
                            run_host_scan(request)
                    self.assertEqual(ctx.exception.field, "output")
                    self.assertIn("Cannot write reports",
                                  str(ctx.exception))

    def test_cli_writes_html_and_csv_and_custom_paths(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            custom_html = Path(tmp) / "reports" / "custom.html"
            custom_csv = Path(tmp) / "reports" / "custom.csv"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "445",
                        "--hostscan-out", str(out),
                        "--hostscan-html", str(custom_html),
                        "--hostscan-csv", str(custom_csv),
                    ])
            self.assertEqual(code, 0, stderr.getvalue())
            printed = stdout.getvalue()
            self.assertIn(f"HTML      -> {custom_html}", printed)
            self.assertIn(f"CSV       -> {custom_csv}", printed)
            default_html = out / "host-report.html"
            default_csv = out / "host-inventory.csv"
            for path in (default_html, default_csv, custom_html, custom_csv):
                self.assertTrue(path.is_file(), path)
            self.assertEqual(custom_html.read_text(encoding="utf-8"),
                             default_html.read_text(encoding="utf-8"))
            self.assertEqual(custom_csv.read_text(encoding="utf-8"),
                             default_csv.read_text(encoding="utf-8"))
            document = custom_html.read_text(encoding="utf-8")
            self.assertIn("Host Scan: 127.0.0.1", document)
            self.assertIn("Exposed SMB file sharing", document)
            rows = list(csv.DictReader(
                io.StringIO(custom_csv.read_text(encoding="utf-8"))))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["host"], "127.0.0.1")
            self.assertEqual(rows[0]["port"], "445")
            self.assertEqual(rows[0]["top_finding"],
                             "Exposed SMB file sharing")

    def test_cli_diff_rejects_html_and_csv_flags(self):
        for flag, name in (("--hostscan-html", "out.html"),
                           ("--hostscan-csv", "out.csv")):
            with self.subTest(flag=flag):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan-diff", "old.json", "new.json",
                        flag, name,
                    ])
                self.assertEqual(code, 2)
                self.assertIn(f"{flag} is only for --hostscan",
                              stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
