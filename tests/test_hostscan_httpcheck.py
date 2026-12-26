"""Tests for passive HTTP/HTTPS checks in Host Scan probes and reports."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan import httpcheck, probes  # noqa: E402
from hostscan.cli import _print_entry_summary  # noqa: E402
from hostscan.entrypath import build_entry_paths, summarize_entry_paths  # noqa: E402
from hostscan.gui_backend import (  # noqa: E402
    format_entry_card,
    format_port_detail,
    format_scan_text,
)
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.report import write_markdown  # noqa: E402
from tests.hostscan_support import (  # noqa: E402
    RawTCPServer,
    http_handler,
    tls_context,
    tls_http_handler,
)

OBSERVED_AT = 100.0


def _obs(raw: bytes):
    obs = probes.parse_http_response(raw)
    assert obs is not None
    return obs


def _audit(raw: bytes, body: bytes = b"", *, scheme: str = "http"):
    return httpcheck.inspect_http_response(
        _obs(raw), body, scheme=scheme)


def _evidence_by_label(finding):
    return {
        str(item.get("label")): item
        for item in finding.get("safe_evidence") or []
        if isinstance(item, dict)
    }


PLAIN_HTML = b"<html><head><title>Demo Site</title></head><body>ok</body></html>"
PLAIN_HEAD = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: nginx/1.24.0\r\n"
    b"X-Powered-By: PHP/8.2.1\r\n"
    b"Set-Cookie: session=abc; Path=/\r\n"
    b"Set-Cookie: prefs=1; Secure; HttpOnly; SameSite=Lax\r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: " + str(len(PLAIN_HTML)).encode("ascii") + b"\r\n"
    b"Connection: close\r\n\r\n"
)
PLAIN_RESPONSE = PLAIN_HEAD + PLAIN_HTML

SECURE_HEADERS = (
    b"Strict-Transport-Security: max-age=31536000\r\n"
    b"Content-Security-Policy: default-src 'self'\r\n"
    b"X-Content-Type-Options: nosniff\r\n"
    b"X-Frame-Options: DENY\r\n"
    b"Referrer-Policy: strict-origin-when-cross-origin\r\n"
)


class HttpcheckParsingTests(unittest.TestCase):
    def test_parse_html_title(self):
        self.assertEqual(
            httpcheck.parse_html_title(
                b"<html><head><title>  Example &amp; Demo\n Site </title>"
                b"</head></html>"),
            "Example & Demo Site")
        self.assertEqual(
            httpcheck.parse_html_title(b"<TITLE>Upper</TITLE>"), "Upper")
        self.assertEqual(
            httpcheck.parse_html_title(b"<html><body>no title</body>"),
            "")
        self.assertEqual(
            httpcheck.parse_html_title(b"<title>Line</title>", limit=4),
            "Line")

    def test_parse_cookie_attributes(self):
        secure = httpcheck.parse_cookie(
            "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertTrue(secure["secure"])
        self.assertTrue(secure["httponly"])
        self.assertEqual(secure["samesite"], "Lax")
        self.assertEqual(secure["missing"], [])
        insecure = httpcheck.parse_cookie("tracker=xyz; Path=/")
        self.assertEqual(insecure["name"], "tracker")
        self.assertFalse(insecure["secure"])
        self.assertFalse(insecure["httponly"])
        self.assertEqual(insecure["missing"],
                         ["Secure", "HttpOnly", "SameSite"])
        summary = httpcheck.cookie_summary([secure, insecure])
        self.assertEqual(
            summary,
            "session (Secure, HttpOnly, SameSite); "
            "tracker (missing Secure, HttpOnly, SameSite)")

    def test_fingerprint_http_headers_and_meta_generator(self):
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Server: Apache/2.4.57 (Ubuntu)\r\n"
            b"X-Powered-By: PHP/8.2.1\r\n"
            b"X-AspNet-Version: 4.0.30319\r\n"
            b"X-AspNetMvc-Version: 5.2\r\n\r\n"
            b'<html><head><meta name="generator" '
            b'content="WordPress 6.4.2"></head></html>')
        obs = _obs(raw)
        self.assertEqual(
            [value for value in obs.set_cookies], [])
        pairs = {
            (item["source"], item["product"], item["version"])
            for item in httpcheck.fingerprint_http(obs, raw)
        }
        self.assertIn(("Server", "Apache", "2.4.57"), pairs)
        self.assertIn(("X-Powered-By", "PHP", "8.2.1"), pairs)
        self.assertIn(("X-AspNet-Version", "ASP.NET", "4.0.30319"), pairs)
        self.assertIn(("X-AspNetMvc-Version", "ASP.NET MVC", "5.2"), pairs)
        self.assertIn(("meta generator", "WordPress", "6.4.2"), pairs)
        summary = httpcheck.fingerprint_summary(
            httpcheck.fingerprint_http(obs, raw))
        self.assertIn("Server: Apache 2.4.57", summary)
        self.assertIn("X-Powered-By: PHP 8.2.1", summary)
        self.assertIn("meta generator: WordPress 6.4.2", summary)

    def test_inspect_http_plain_no_redirect(self):
        audit = _audit(PLAIN_RESPONSE, PLAIN_HTML, scheme="http")
        self.assertEqual(audit["scheme"], "http")
        self.assertEqual(audit["status"], 200)
        self.assertEqual(audit["title"], "Demo Site")
        self.assertFalse(audit["https_redirect"])
        self.assertEqual(audit["redirect_location"], "")
        rules = {item["rule"] for item in audit["issues"]}
        self.assertEqual(rules, {
            "http-no-https-redirect",
            "http-missing-security-headers",
            "http-cookie-insecure",
            "http-version-disclosure",
        })
        security = audit["security_headers"]
        self.assertEqual(security["missing"], [
            "content-security-policy", "x-content-type-options",
            "x-frame-options", "referrer-policy"])
        self.assertEqual(security["present"], [])
        self.assertEqual(
            [cookie["name"] for cookie in audit["cookies"]],
            ["session", "prefs"])
        self.assertEqual(audit["cookies"][0]["missing"],
                         ["Secure", "HttpOnly", "SameSite"])
        self.assertEqual(audit["cookies"][1]["missing"], [])
        checks = {check["id"]: check for check in audit["checks"]}
        self.assertEqual(checks["title"]["status"], "ok")
        self.assertIn("Demo Site", checks["title"]["detail"])
        self.assertEqual(checks["https-redirect"]["status"], "issue")
        self.assertEqual(checks["header-hsts"]["status"], "not_applicable")
        self.assertEqual(checks["header-csp"]["status"], "issue")
        self.assertEqual(checks["cookies"]["status"], "issue")
        self.assertEqual(checks["version-fingerprint"]["status"], "issue")
        for issue in audit["issues"]:
            self.assertEqual(issue["confidence"], CONFIDENCE_HIGH)
        json.dumps(audit)

    def test_inspect_http_https_redirect_with_secure_settings(self):
        raw = (
            b"HTTP/1.1 301 Moved Permanently\r\n"
            b"Location: https://secure.example.com/\r\n"
            + SECURE_HEADERS
            + b"Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax\r\n"
            b"Set-Cookie: theme=dark; Secure; HttpOnly; SameSite=Strict\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        audit = _audit(raw, scheme="http")
        self.assertTrue(audit["https_redirect"])
        self.assertEqual(audit["redirect_location"],
                         "https://secure.example.com/")
        self.assertEqual(audit["issues"], [])
        self.assertEqual(audit["security_headers"]["missing"], [])
        self.assertEqual(
            [cookie["name"] for cookie in audit["cookies"]],
            ["session", "theme"])
        checks = {check["id"]: check for check in audit["checks"]}
        self.assertEqual(checks["https-redirect"]["status"], "ok")
        self.assertIn("redirects to HTTPS", checks["https-redirect"]["detail"])

    def test_inspect_http_redirect_to_plain_http_is_reported(self):
        raw = (b"HTTP/1.1 302 Found\r\nLocation: http://example.com/login\r\n"
               b"Content-Length: 0\r\n\r\n")
        audit = _audit(raw, scheme="http")
        self.assertFalse(audit["https_redirect"])
        self.assertEqual(audit["redirect_location"],
                         "http://example.com/login")
        rules = {item["rule"] for item in audit["issues"]}
        self.assertIn("http-no-https-redirect", rules)
        checks = {check["id"]: check for check in audit["checks"]}
        self.assertIn("not HTTPS", checks["https-redirect"]["detail"])

    def test_inspect_http_https_missing_hsts_and_insecure_cookie(self):
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Security-Policy: default-src 'self'\r\n"
            b"X-Content-Type-Options: nosniff\r\n"
            b"X-Frame-Options: DENY\r\n"
            b"Referrer-Policy: no-referrer\r\n"
            b"Set-Cookie: session=abc; Path=/\r\n"
            b"Content-Length: 0\r\n\r\n")
        body = b"<html><head><title>Secure App</title></head></html>"
        audit = _audit(raw, body, scheme="https")
        self.assertEqual(audit["title"], "Secure App")
        self.assertFalse(audit["https_redirect"])
        self.assertEqual(audit["security_headers"]["missing"],
                         ["strict-transport-security"])
        rules = {item["rule"] for item in audit["issues"]}
        self.assertEqual(rules, {
            "http-missing-security-headers",
            "http-cookie-insecure",
        })
        checks = {check["id"]: check for check in audit["checks"]}
        self.assertNotIn("https-redirect", checks)
        self.assertEqual(checks["header-hsts"]["status"], "issue")

    def test_inspect_product_without_version_is_not_version_disclosure(self):
        raw = (b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
               b"Content-Length: 0\r\n\r\n")
        audit = _audit(raw, b"<title>App</title>", scheme="https")
        rules = {item["rule"] for item in audit["issues"]}
        self.assertNotIn("http-version-disclosure", rules)
        checks = {check["id"]: check for check in audit["checks"]}
        self.assertEqual(checks["version-fingerprint"]["status"], "ok")
        self.assertIn("without a version",
                      checks["version-fingerprint"]["detail"])
        fp = audit["fingerprints"]
        self.assertEqual(fp[0]["product"], "nginx")
        self.assertEqual(fp[0]["version"], "")

    def test_check_summary_format(self):
        check = {"id": "header-csp", "status": "issue",
                 "detail": "Content-Security-Policy header is missing."}
        self.assertEqual(
            httpcheck.check_summary(check),
            "header-csp: issue - Content-Security-Policy header is missing.")


class HttpProbeTests(unittest.TestCase):
    def test_probe_http_get_root_captures_title_headers_and_cookies(self):
        requests = []
        with RawTCPServer(http_handler(PLAIN_RESPONSE, requests)) as server:
            info = probes.probe_http(
                "127.0.0.1", server.port, hostname="vps.example.com",
                timeout=1.0)
        self.assertTrue(requests[0].startswith(b"GET / HTTP/1.0\r\n"))
        self.assertIn(b"Host: vps.example.com\r\n", requests[0])
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "nginx")
        self.assertEqual(info.version, "1.24.0")
        self.assertIn("page title: Demo Site", info.reason)
        self.assertIn("Title: Demo Site", info.evidence)
        audit = info.details["http"]
        self.assertEqual(audit["scheme"], "http")
        self.assertEqual(audit["title"], "Demo Site")
        self.assertFalse(audit["https_redirect"])
        self.assertEqual(audit["cookies"][0]["missing"],
                         ["Secure", "HttpOnly", "SameSite"])
        self.assertIn("PHP",
                      {item["product"] for item in audit["fingerprints"]})
        rules = {item["rule"] for item in audit["issues"]}
        self.assertEqual(rules, {
            "http-no-https-redirect",
            "http-missing-security-headers",
            "http-cookie-insecure",
            "http-version-disclosure",
        })
        json.dumps(info.to_dict())

    def test_probe_http_detects_https_redirect(self):
        response = (
            b"HTTP/1.1 301 Moved Permanently\r\n"
            b"Location: https://vps.example.com/\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response)) as server:
            info = probes.probe_http(
                "127.0.0.1", server.port, hostname="vps.example.com",
                timeout=1.0)
        audit = info.details["http"]
        self.assertTrue(audit["https_redirect"])
        self.assertEqual(audit["redirect_location"],
                         "https://vps.example.com/")
        self.assertIn("HTTP redirects to HTTPS", info.reason)
        self.assertNotIn(
            "http-no-https-redirect",
            {item["rule"] for item in audit["issues"]})

    def test_probe_tls_get_root_audits_https_response(self):
        ctx = tls_context()
        response = (
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
            + SECURE_HEADERS
            + b"Content-Length: " + str(len(PLAIN_HTML)).encode("ascii")
            + b"\r\nConnection: close\r\n\r\n" + PLAIN_HTML)
        requests = []
        with RawTCPServer(tls_http_handler(ctx, response, requests)) as server:
            info = probes.probe_tls(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertTrue(requests[0].startswith(b"GET / HTTP/1.0\r\n"))
        self.assertEqual(info.name, "https")
        audit = info.details["http"]
        self.assertEqual(audit["scheme"], "https")
        self.assertEqual(audit["title"], "Demo Site")
        self.assertEqual(audit["security_headers"]["missing"], [])
        rules = {item["rule"] for item in audit["issues"]}
        self.assertEqual(rules, {"http-version-disclosure"})

    def test_probe_tls_https_missing_hsts_is_a_finding(self):
        ctx = tls_context()
        response = (
            b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(tls_http_handler(ctx, response)) as server:
            info = probes.probe_tls(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        audit = info.details["http"]
        rules = {item["rule"] for item in audit["issues"]}
        self.assertEqual(rules, {"http-missing-security-headers"})
        self.assertEqual(audit["security_headers"]["missing"],
                         ["strict-transport-security",
                          "content-security-policy",
                          "x-content-type-options",
                          "x-frame-options",
                          "referrer-policy"])


class HttpEntryPathTests(unittest.TestCase):
    def _service(self, audit, *, name="http"):
        return ServiceInfo(
            name=name, product="nginx", version="1.24.0",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason=("HTTP 1.1 response read (status 200); Server header: "
                    "nginx/1.24.0; page title: Demo Site"),
            evidence="HTTP/1.1 200 OK\nServer: nginx/1.24.0\nTitle: Demo Site",
            details={"server_header": "nginx/1.24.0", "http": audit},
        )

    def _host(self, service, port=80):
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        host.ports = [PortResult(
            ip="203.0.113.10", port=port, service=service)]
        return host

    def test_http_issues_build_entry_path_findings_and_report(self):
        audit = _audit(PLAIN_RESPONSE, PLAIN_HTML, scheme="http")
        host = self._host(self._service(audit))
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)

        self.assertEqual(len(paths), 1)
        card = paths[0]
        self.assertEqual(card["service"], "http nginx 1.24.0")
        self.assertEqual(card["visible"]["http"]["title"], "Demo Site")
        self.assertEqual(card["visible"]["http"]["scheme"], "http")
        findings = card["findings"]
        self.assertEqual(len(findings), 4)
        by_rule = {finding["rule"]: finding for finding in findings}
        self.assertEqual(set(by_rule), {
            "http-no-https-redirect",
            "http-missing-security-headers",
            "http-cookie-insecure",
            "http-version-disclosure",
        })
        for rule_key, finding in by_rule.items():
            self.assertEqual(finding["kind"], "exposure")
            self.assertNotIn("cve_id", finding)
            self.assertEqual(finding["confidence"], CONFIDENCE_HIGH)
            entry = finding["entry_point"]
            self.assertEqual(entry["status"], "candidate")
            self.assertEqual(entry["target"],
                             "http://vps.example.com:80/")
            self.assertIn("HTTP finding", entry["summary"])
            self.assertIn("without a CVE match", entry["summary"])
            self.assertIn("Not confirmed by login", entry["note"])
            statuses = [item["status"] for item in finding["conditions"]]
            self.assertEqual(statuses.count("observed"), 2)
            self.assertEqual(statuses.count("unknown"), 2)
            self.assertEqual(statuses.count("not_applicable"), 1)
            texts = " ".join(item["text"]
                             for item in finding["conditions"])
            self.assertIn("HTTP check reported:", texts)
            self.assertNotIn("..", texts)
            impact = finding["impact"]
            self.assertIsNone(impact["cvss_score"])
            self.assertIsNone(impact["kev"])
            self.assertIsNone(impact["epss"])
            basis = " ".join(impact["basis"])
            self.assertIn("Observed:", basis)
            self.assertIn("HTTP evidence: HTTP 200 (page title: Demo Site)",
                          basis)
            self.assertIn("No redirect to HTTPS observed", basis)
            self.assertIn("Missing security headers:", basis)
            self.assertIn("Version fingerprint: Server: nginx 1.24.0",
                          basis)
            self.assertIn("passive GET / response", impact["note"])
            evidence = _evidence_by_label(finding)
            self.assertIn("HTTP response", evidence)
            self.assertIn("title=Demo Site",
                          evidence["HTTP response"]["value"])
            self.assertIn("Cookie attributes", evidence)
            self.assertIn(
                "session (missing Secure, HttpOnly, SameSite)",
                evidence["Cookie attributes"]["value"])
            self.assertIn("Version fingerprint", evidence)
            self.assertIn("Server: nginx 1.24.0",
                          evidence["Version fingerprint"]["value"])
            self.assertIn("HTTP checks", evidence)
            self.assertIn("HTTP finding", evidence)
            self.assertIn("No exploit payload",
                          evidence["Not performed"]["value"])
            remediation = finding["remediation"]
            self.assertTrue(remediation["permanent"])
            self.assertTrue(remediation["mitigation"])
            self.assertEqual(len(remediation["verify"]), 3)
            self.assertEqual(remediation["sources"], [])
            self.assertIn("No CVE is matched", remediation["note"])
        self.assertIn(
            "Redirect every HTTP request to HTTPS",
            " ".join(by_rule["http-no-https-redirect"]["remediation"][
                "permanent"]))
        self.assertIn(
            "Strict-Transport-Security",
            " ".join(by_rule["http-missing-security-headers"]["remediation"][
                "permanent"]))
        self.assertIn(
            "Set Secure, HttpOnly",
            " ".join(by_rule["http-cookie-insecure"]["remediation"][
                "permanent"]))
        self.assertIn(
            "Remove or generalise version details",
            " ".join(by_rule["http-version-disclosure"]["remediation"][
                "permanent"]))
        self.assertEqual(summary["totals"], {
            "paths": 1, "findings": 4, "kev": 0,
            "by_confidence": {"high": 4, "medium": 0, "low": 0},
        })
        self.assertEqual(summary["by_kind"], {"cve": 0, "exposure": 4})

        report = HostScanReport(
            target="vps.example.com", hosts=[host], entry_paths=paths,
            entry_summary=summary, notes=["test note"],
            started_at=90.0, finished_at=OBSERVED_AT)
        payload = report.to_dict()
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 4})
        service_audit = (
            payload["hosts"][0]["ports"][0]["service"]["details"]["http"])
        self.assertEqual(service_audit["title"], "Demo Site")
        self.assertEqual(len(service_audit["issues"]), 4)
        card_http = payload["entry_paths"][0]["visible"]["http"]
        self.assertEqual(card_http["scheme"], "http")
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "report.md"
            write_markdown(report, md_path)
            md = md_path.read_text(encoding="utf-8")
        self.assertIn("## Jalur Masuk", md)
        self.assertIn("- Findings by source: CVE 0, exposure 4", md)
        self.assertIn(
            "- HTTP: HTTP 200; title: Demo Site; no redirect to HTTPS", md)
        self.assertIn("- Version fingerprint: Server: nginx 1.24.0", md)
        self.assertIn(
            "- Cookies: session (missing Secure, HttpOnly, SameSite); "
            "prefs (Secure, HttpOnly, SameSite)", md)
        self.assertIn(
            "- HTTP check header-hsts: **not_applicable**", md)
        self.assertIn(
            "- HTTP check header-csp: **issue** - "
            "Content-Security-Policy header is missing.", md)
        self.assertIn(
            "- HTTP check https-redirect: **issue** - HTTP 200 does not "
            "redirect to HTTPS.", md)
        self.assertIn(
            "#### HTTP does not redirect to HTTPS - finding confidence: "
            "high", md)
        self.assertIn(
            "#### Missing HTTP security headers - finding confidence: high",
            md)
        self.assertIn(
            "#### Cookie missing security attributes - finding confidence: "
            "high", md)
        self.assertIn(
            "#### HTTP version disclosed - finding confidence: high", md)
        self.assertIn("http://vps.example.com:80/", md)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            _print_entry_summary(paths, summary)
        printed = stdout.getvalue()
        self.assertIn("exposure=4", printed)
        self.assertIn("findings=4", printed)

    def test_clean_http_response_creates_no_entry_path(self):
        raw = (
            b"HTTP/1.1 301 Moved Permanently\r\n"
            b"Location: https://secure.example.com/\r\n"
            + SECURE_HEADERS
            + b"Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        audit = _audit(raw, scheme="http")
        self.assertEqual(audit["issues"], [])
        service = self._service(audit)
        service.product = ""
        service.version = ""
        service.version_confidence = "none"
        host = self._host(service)
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)
        self.assertEqual(paths, [])
        self.assertEqual(summary["totals"]["paths"], 0)
        self.assertEqual(summary["totals"]["findings"], 0)

    def test_https_audit_does_not_use_https_redirect_rule(self):
        raw = (
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        audit = _audit(raw, scheme="https")
        host = self._host(
            self._service(audit, name="https"), port=443)
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        self.assertEqual(len(paths), 1)
        rules = {finding["rule"] for finding in paths[0]["findings"]}
        self.assertEqual(rules, {
            "http-missing-security-headers",
            "http-version-disclosure",
        })
        self.assertNotIn("http-no-https-redirect", rules)

    def test_http_service_without_audit_keeps_old_behaviour(self):
        service = ServiceInfo(
            name="http", product="nginx", version="1.24.0",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason="HTTP Server header", details={"server_header": "nginx"})
        paths = build_entry_paths(
            [self._host(service)], observed_at=OBSERVED_AT)
        self.assertEqual(paths, [])


class HttpGuiBackendTests(unittest.TestCase):
    def test_format_port_detail_and_entry_card_show_http_audit(self):
        audit = _audit(PLAIN_RESPONSE, PLAIN_HTML, scheme="http")
        service = ServiceInfo(
            name="http", product="nginx", version="1.24.0",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason=("HTTP 1.1 response read (status 200); Server header: "
                    "nginx/1.24.0; page title: Demo Site"),
            evidence="HTTP/1.1 200 OK\nServer: nginx/1.24.0\nTitle: Demo Site",
            details={"server_header": "nginx/1.24.0", "http": audit})
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        host.ports = [PortResult(
            ip="203.0.113.10", port=80, service=service)]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        report = HostScanReport(
            target="vps.example.com", hosts=[host], entry_paths=paths,
            entry_summary=summarize_entry_paths(paths),
            started_at=90.0, finished_at=OBSERVED_AT)
        payload = report.to_dict()
        host_entry = payload["hosts"][0]
        port_entry = host_entry["ports"][0]
        detail = format_port_detail(host_entry, port_entry, paths[0])
        self.assertIn("HTTP: HTTP 200 | Title: Demo Site", detail)
        self.assertIn("HTTPS redirect: not observed", detail)
        self.assertIn("Version fingerprint: Server: nginx 1.24.0", detail)
        self.assertIn(
            "Cookies: session (missing Secure, HttpOnly, SameSite); "
            "prefs (Secure, HttpOnly, SameSite)", detail)
        self.assertIn("HTTP check header-csp: issue", detail)
        self.assertNotIn("http={", detail)
        card = format_entry_card(paths[0])
        self.assertIn("HTTP: HTTP 200 | Title: Demo Site", card)
        self.assertIn(
            "HTTP does not redirect to HTTPS - finding confidence: high",
            card)
        self.assertIn("HTTP check header-csp: issue", card)
        scan_text = format_scan_text(payload)
        self.assertIn("HTTP title: Demo Site", scan_text)
        self.assertIn("HTTP issues: HTTP 200 does not redirect to HTTPS.",
                      scan_text)
        self.assertIn("Content-Security-Policy header is missing.",
                      scan_text)


if __name__ == "__main__":
    unittest.main()
