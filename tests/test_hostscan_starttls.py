"""Tests for STARTTLS and PostgreSQL SSLRequest TLS certificate checks."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import ssl
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan import probes  # noqa: E402
from hostscan.entrypath import build_entry_paths, summarize_entry_paths  # noqa: E402
from hostscan.gui_backend import format_entry_card, format_port_detail  # noqa: E402
from hostscan.models import (  # noqa: E402
    HostResult,
    HostScanReport,
    PortResult,
)
from hostscan.report import write_markdown  # noqa: E402
from tests.hostscan_support import (  # noqa: E402
    FIXTURE_DIR,
    RawTCPServer,
    read_exact,
    tls_context,
)

OBSERVED_AT = 100.0
POSTGRES_SSL_REQUEST = struct.pack("!II", 8, 80877103)


def _read_line(conn, limit: int = 512) -> bytes:
    data = b""
    while len(data) < limit:
        try:
            chunk = conn.recv(1)
        except (socket.timeout, TimeoutError, OSError):
            break
        if not chunk:
            break
        data += chunk
        if chunk == b"\n":
            break
    return data


def _serve_tls(ctx: ssl.SSLContext, conn) -> None:
    try:
        tls_conn = ctx.wrap_socket(conn, server_side=True)
    except (ssl.SSLError, OSError):
        return
    try:
        tls_conn.settimeout(0.5)
        try:
            tls_conn.recv(1024)
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            pass
    finally:
        try:
            tls_conn.close()
        except OSError:
            pass


def smtp_starttls_handler(ctx: ssl.SSLContext, *, advertise: bool = True,
                          starttls_ok: bool = True, commands=None):
    def handler(conn):
        conn.settimeout(2.0)
        conn.sendall(b"220 mail.example ESMTP Postfix\r\n")
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        if not line:
            return
        if not advertise:
            conn.sendall(b"250-mail.example\r\n250 PIPELINING\r\n")
            return
        conn.sendall(
            b"250-mail.example\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        if not line.upper().startswith(b"STARTTLS"):
            return
        if not starttls_ok:
            conn.sendall(b"454 TLS not available\r\n")
            return
        conn.sendall(b"220 Ready to start TLS\r\n")
        _serve_tls(ctx, conn)

    return handler


def pop3_starttls_handler(ctx: ssl.SSLContext, *, advertise: bool = True,
                          stls_ok: bool = True, commands=None):
    def handler(conn):
        conn.settimeout(2.0)
        conn.sendall(b"+OK Dovecot ready.\r\n")
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        if not line.upper().startswith(b"CAPA"):
            return
        if not advertise:
            conn.sendall(
                b"+OK Capability list follows\r\nUSER\r\n.\r\n")
            return
        conn.sendall(
            b"+OK Capability list follows\r\nUSER\r\nSTLS\r\n.\r\n")
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        if not line.upper().startswith(b"STLS"):
            return
        if not stls_ok:
            conn.sendall(b"-ERR STLS not available\r\n")
            return
        conn.sendall(b"+OK Begin TLS negotiation now\r\n")
        _serve_tls(ctx, conn)

    return handler


def imap_starttls_handler(ctx: ssl.SSLContext, *, advertise: bool = True,
                          starttls_ok: bool = True, commands=None):
    def handler(conn):
        conn.settimeout(2.0)
        conn.sendall(
            b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n")
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        parts = line.decode("latin-1", errors="replace").split()
        if len(parts) < 2 or parts[1].upper() != "CAPABILITY":
            return
        tag = parts[0]
        caps = "IMAP4rev1 STARTTLS AUTH=PLAIN" if advertise \
            else "IMAP4rev1 AUTH=PLAIN"
        conn.sendall(
            f"* CAPABILITY {caps}\r\n".encode("ascii")
            + f"{tag} OK Capability completed\r\n".encode("ascii"))
        if not advertise:
            return
        line = _read_line(conn)
        if commands is not None and line:
            commands.append(line.strip())
        parts = line.decode("latin-1", errors="replace").split()
        if len(parts) < 2 or parts[1].upper() != "STARTTLS":
            return
        tag = parts[0]
        if not starttls_ok:
            conn.sendall(f"{tag} NO STARTTLS not available\r\n".encode())
            return
        conn.sendall(f"{tag} OK Begin TLS negotiation now\r\n".encode())
        _serve_tls(ctx, conn)

    return handler


def postgres_tls_handler(ctx: ssl.SSLContext, *, supported: bool = True,
                         requests=None):
    def handler(conn):
        conn.settimeout(2.0)
        request = read_exact(conn, 8)
        if requests is not None and request:
            requests.append(request)
        if request != POSTGRES_SSL_REQUEST:
            return
        if not supported:
            conn.sendall(b"N")
            return
        conn.sendall(b"S")
        _serve_tls(ctx, conn)

    return handler


def _legacy_context() -> ssl.SSLContext:
    ctx = tls_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


class StartTlsSmtpTests(unittest.TestCase):
    def test_smtp_starttls_inspects_certificate(self):
        ctx = tls_context()
        commands = []
        with RawTCPServer(
                smtp_starttls_handler(ctx, commands=commands)) as server:
            info = probes.probe_smtp(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertEqual(info.name, "smtp")
        self.assertEqual(info.product, "Postfix")
        self.assertTrue(info.details["smtp_starttls"])
        self.assertTrue(info.details["smtp_starttls_advertised"])
        self.assertIn(b"EHLO xhackguard.local", commands)
        self.assertIn(b"STARTTLS", commands)
        self.assertLessEqual(
            set(commands), {b"EHLO xhackguard.local", b"STARTTLS"})
        tls = info.tls
        self.assertTrue(tls["version"].startswith("TLS"))
        self.assertTrue(tls["cipher"])
        cert = tls["certificate"]
        self.assertEqual(cert["subject"], "CN=localhost")
        self.assertTrue(cert["self_signed"])
        self.assertFalse(cert["expired"])
        self.assertTrue(cert["hostname_matches"])
        self.assertEqual(tls["weak_protocols"], [])
        self.assertEqual({item["rule"] for item in tls["issues"]},
                         {"tls-self-signed"})
        self.assertIn("STARTTLS handshake succeeded", info.reason)
        self.assertIn("certificate checked", info.reason)
        self.assertTrue(info.evidence.startswith("STARTTLS:"))
        json.dumps(info.to_dict())

    def test_smtp_without_starttls_keeps_banner_result(self):
        ctx = tls_context()
        commands = []
        with RawTCPServer(smtp_starttls_handler(
                ctx, advertise=False, commands=commands)) as server:
            info = probes.probe_smtp(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.0)
        self.assertEqual(info.name, "smtp")
        self.assertFalse(info.details["smtp_starttls"])
        self.assertFalse(info.details["smtp_starttls_advertised"])
        self.assertEqual(info.tls, {})
        self.assertEqual(commands, [b"EHLO xhackguard.local"])

        with RawTCPServer(smtp_starttls_handler(
                ctx, starttls_ok=False, commands=commands)) as server:
            refused = probes.probe_smtp(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.0)
        self.assertEqual(refused.name, "smtp")
        self.assertTrue(refused.details["smtp_starttls_advertised"])
        self.assertFalse(refused.details["smtp_starttls"])
        self.assertEqual(refused.tls, {})

    def test_smtp_starttls_flags_expired_and_hostname_mismatch(self):
        ctx = tls_context(FIXTURE_DIR / "expired_cert.pem",
                          FIXTURE_DIR / "expired_key.pem")
        with RawTCPServer(smtp_starttls_handler(ctx)) as server:
            info = probes.probe_smtp(
                "127.0.0.1", server.port, hostname="wrong.example.com",
                timeout=1.5)
        cert = info.tls["certificate"]
        self.assertTrue(cert["expired"])
        self.assertFalse(cert["hostname_matches"])
        self.assertEqual(cert["hostname"], "wrong.example.com")
        rules = {item["rule"] for item in info.tls["issues"]}
        self.assertEqual(rules, {
            "tls-expired",
            "tls-self-signed",
            "tls-hostname-mismatch",
        })


class StartTlsPop3Tests(unittest.TestCase):
    def test_pop3_starttls_inspects_certificate(self):
        ctx = tls_context()
        commands = []
        with RawTCPServer(
                pop3_starttls_handler(ctx, commands=commands)) as server:
            info = probes.probe_pop3(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertEqual(info.name, "pop3")
        self.assertEqual(info.product, "Dovecot")
        self.assertTrue(info.details["pop3_starttls"])
        self.assertTrue(info.details["pop3_starttls_advertised"])
        self.assertLessEqual(set(commands), {b"CAPA", b"STLS"})
        self.assertIn(b"CAPA", commands)
        self.assertIn(b"STLS", commands)
        tls = info.tls
        self.assertTrue(tls["version"].startswith("TLS"))
        cert = tls["certificate"]
        self.assertEqual(cert["subject"], "CN=localhost")
        self.assertTrue(cert["self_signed"])
        self.assertTrue(cert["hostname_matches"])
        self.assertEqual({item["rule"] for item in tls["issues"]},
                         {"tls-self-signed"})
        self.assertIn("STARTTLS handshake succeeded", info.reason)
        self.assertTrue(info.evidence.startswith("STARTTLS:"))
        json.dumps(info.to_dict())

    def test_pop3_without_stls_keeps_banner_result(self):
        ctx = tls_context()
        commands = []
        with RawTCPServer(pop3_starttls_handler(
                ctx, advertise=False, commands=commands)) as server:
            info = probes.probe_pop3(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.0)
        self.assertEqual(info.name, "pop3")
        self.assertFalse(info.details["pop3_starttls"])
        self.assertFalse(info.details["pop3_starttls_advertised"])
        self.assertEqual(info.tls, {})
        self.assertEqual(commands, [b"CAPA"])


class StartTlsImapTests(unittest.TestCase):
    def test_imap_starttls_inspects_certificate(self):
        ctx = tls_context()
        commands = []
        with RawTCPServer(
                imap_starttls_handler(ctx, commands=commands)) as server:
            info = probes.probe_imap(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertEqual(info.name, "imap")
        self.assertEqual(info.product, "Dovecot")
        self.assertTrue(info.details["imap_starttls"])
        self.assertTrue(info.details["imap_starttls_advertised"])
        self.assertEqual(commands[:2],
                         [b"a001 CAPABILITY", b"a002 STARTTLS"])
        self.assertFalse(any(b"LOGIN" in item.upper() for item in commands))
        tls = info.tls
        self.assertTrue(tls["version"].startswith("TLS"))
        cert = tls["certificate"]
        self.assertEqual(cert["subject"], "CN=localhost")
        self.assertTrue(cert["self_signed"])
        self.assertTrue(cert["hostname_matches"])
        self.assertEqual({item["rule"] for item in tls["issues"]},
                         {"tls-self-signed"})
        self.assertIn("STARTTLS handshake succeeded", info.reason)
        self.assertTrue(info.evidence.startswith("STARTTLS:"))
        json.dumps(info.to_dict())

    def test_imap_without_starttls_keeps_banner_result(self):
        ctx = tls_context()
        with RawTCPServer(imap_starttls_handler(
                ctx, advertise=False)) as server:
            info = probes.probe_imap(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.0)
        self.assertEqual(info.name, "imap")
        self.assertFalse(info.details["imap_starttls"])
        self.assertFalse(info.details["imap_starttls_advertised"])
        self.assertEqual(info.tls, {})

    def test_imap_starttls_flags_weak_protocol(self):
        ctx = _legacy_context()
        with RawTCPServer(imap_starttls_handler(ctx)) as server:
            info = probes.probe_imap(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertEqual(info.tls["weak_protocols"], ["TLSv1.1"])
        rules = {item["rule"] for item in info.tls["issues"]}
        self.assertIn("tls-weak-protocol", rules)
        checks = {item["id"]: item for item in info.tls["checks"]}
        self.assertEqual(checks["weak-protocol"]["status"], "issue")
        self.assertIn("TLSv1.1", checks["weak-protocol"]["detail"])


class PostgresTlsTests(unittest.TestCase):
    def test_postgres_sslrequest_inspects_certificate(self):
        ctx = tls_context()
        requests = []
        with RawTCPServer(
                postgres_tls_handler(ctx, requests=requests)) as server:
            info = probes.probe_postgres(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertEqual(info.name, "postgresql")
        self.assertEqual(info.product, "PostgreSQL")
        self.assertTrue(info.details["postgres_ssl_supported"])
        self.assertTrue(info.details["postgres_tls"])
        self.assertEqual(len(requests), 2)
        self.assertEqual(set(requests), {POSTGRES_SSL_REQUEST})
        tls = info.tls
        self.assertTrue(tls["version"].startswith("TLS"))
        cert = tls["certificate"]
        self.assertEqual(cert["subject"], "CN=localhost")
        self.assertTrue(cert["self_signed"])
        self.assertTrue(cert["hostname_matches"])
        self.assertEqual({item["rule"] for item in tls["issues"]},
                         {"tls-self-signed"})
        self.assertIn("PostgreSQL SSLRequest", info.reason)
        self.assertIn("TLS handshake succeeded", info.reason)
        self.assertTrue(info.evidence.startswith("TLS:"))
        json.dumps(info.to_dict())

    def test_postgres_without_ssl_keeps_banner_result(self):
        ctx = tls_context()
        requests = []
        with RawTCPServer(postgres_tls_handler(
                ctx, supported=False, requests=requests)) as server:
            info = probes.probe_postgres(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.0)
        self.assertEqual(info.name, "postgresql")
        self.assertFalse(info.details["postgres_ssl_supported"])
        self.assertNotIn("postgres_tls", info.details)
        self.assertEqual(info.tls, {})
        self.assertEqual(requests, [POSTGRES_SSL_REQUEST])

    def test_postgres_tls_flags_expired_certificate(self):
        ctx = tls_context(FIXTURE_DIR / "expired_cert.pem",
                          FIXTURE_DIR / "expired_key.pem")
        with RawTCPServer(postgres_tls_handler(ctx)) as server:
            info = probes.probe_postgres(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertTrue(info.tls["certificate"]["expired"])
        rules = {item["rule"] for item in info.tls["issues"]}
        self.assertEqual(rules, {"tls-expired", "tls-self-signed"})


class StartTlsReportTests(unittest.TestCase):
    def test_starttls_findings_appear_in_report_and_entry_paths(self):
        ctx = tls_context()
        with RawTCPServer(smtp_starttls_handler(ctx)) as server:
            info = probes.probe_smtp(
                "127.0.0.1", server.port, hostname="localhost", timeout=1.5)
        self.assertTrue(info.details["smtp_starttls"])
        host = HostResult(target="mail.example.com", host="mail.example.com",
                          ip="203.0.113.20")
        host.ports = [PortResult(
            ip="203.0.113.20", port=25, service=info)]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)
        self.assertEqual(len(paths), 1)
        card = paths[0]
        self.assertEqual(card["service"], "smtp Postfix")
        self.assertEqual(card["visible"]["tls"]["certificate"]["subject"],
                         "CN=localhost")
        self.assertEqual(
            len(card["visible"]["tls"]["checks"]), 4)
        rules = {finding["rule"] for finding in card["findings"]}
        self.assertEqual(rules, {"tls-self-signed"})
        finding = card["findings"][0]
        self.assertEqual(finding["kind"], "exposure")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["entry_point"]["status"], "candidate")
        self.assertIn("TLS finding", finding["entry_point"]["summary"])
        self.assertEqual(summary["by_kind"], {"cve": 0, "exposure": 1})
        self.assertEqual(summary["totals"]["findings"], 1)

        report = HostScanReport(
            target="mail.example.com", hosts=[host], entry_paths=paths,
            entry_summary=summary, notes=["test note"],
            started_at=90.0, finished_at=OBSERVED_AT)
        payload = report.to_dict()
        service_entry = payload["hosts"][0]["ports"][0]["service"]
        self.assertEqual(service_entry["name"], "smtp")
        self.assertTrue(service_entry["details"]["smtp_starttls"])
        self.assertEqual(service_entry["tls"]["certificate"]["subject"],
                         "CN=localhost")
        self.assertEqual(len(service_entry["tls"]["issues"]), 1)
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 1})
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "report.md"
            write_markdown(report, md_path)
            md = md_path.read_text(encoding="utf-8")
        self.assertIn("## Jalur Masuk", md)
        self.assertIn("- Findings by source: CVE 0, exposure 1", md)
        self.assertIn("- TLS certificate: subject=CN=localhost", md)
        self.assertIn("- TLS check self-signed: **issue**", md)
        self.assertIn(
            "#### Self-signed TLS certificate - finding confidence: high",
            md)
        self.assertIn("STARTTLS:", md)
        detail = format_port_detail(
            payload["hosts"][0], payload["hosts"][0]["ports"][0])
        self.assertIn("TLS certificate: subject=CN=localhost", detail)
        self.assertIn("TLS check self-signed: issue", detail)
        self.assertIn("smtp_starttls=True", detail)
        card_text = format_entry_card(paths[0])
        self.assertIn(
            "Self-signed TLS certificate - finding confidence: high",
            card_text)
        self.assertIn("TLS check self-signed: issue", card_text)

    def test_cli_reports_starttls_certificate(self):
        ctx = tls_context()
        server = RawTCPServer(smtp_starttls_handler(ctx))
        self.addCleanup(server.close)

        def smtp_detector(ip, port, hostname="", timeout=2.0, limiter=None):
            return probes.detect_service(
                ip, port, hostname=hostname, timeout=timeout,
                limiter=limiter, role="smtp")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.scanner.detect_service",
                            new=smtp_detector):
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
        self.assertIn("STARTTLS handshake succeeded", printed)
        self.assertIn("TLS certificate: subject=CN=localhost", printed)
        self.assertIn("TLS check self-signed: issue", printed)
        self.assertIn("FAIL      : fail-on=any matched 1 finding(s)", printed)
        service = data["hosts"][0]["ports"][0]["service"]
        self.assertEqual(service["name"], "smtp")
        self.assertTrue(service["details"]["smtp_starttls"])
        self.assertTrue(service["details"]["smtp_starttls_advertised"])
        self.assertTrue(service["tls"]["certificate"]["self_signed"])
        self.assertEqual({item["rule"] for item in service["tls"]["issues"]},
                         {"tls-self-signed"})
        card = data["entry_paths"][0]
        self.assertEqual(card["findings"][0]["rule"], "tls-self-signed")
        self.assertEqual(data["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 1})
        self.assertIn("TLS certificate:", md)
        self.assertIn("TLS check self-signed: **issue**", md)
        self.assertIn(
            "#### Self-signed TLS certificate - finding confidence: high",
            md)


if __name__ == "__main__":
    unittest.main()
