"""Service/version probe tests for the external host scanner (loopback only)."""

from __future__ import annotations

import json
import socket
import struct
import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan import probes  # noqa: E402
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_NONE,
)
from tests.hostscan_support import (  # noqa: E402
    RawTCPServer,
    http_handler,
    mongodb_handler,
    mongodb_reply,
    mysql_greeting_packet,
    mysql_handler,
    postgres_handler,
    rdp_handler,
    rdp_response,
    read_exact,
    redis_bulk_response,
    redis_handler,
    smb2_negotiate_response,
    smb_handler,
    tls_context,
    tls_http_handler,
)


def dead_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class RoleTests(unittest.TestCase):
    def test_role_for_well_known_ports(self):
        self.assertEqual(probes.role_for_port(22), "ssh")
        self.assertEqual(probes.role_for_port(2222), "ssh")
        self.assertEqual(probes.role_for_port(80), "http")
        self.assertEqual(probes.role_for_port(8080), "http")
        self.assertEqual(probes.role_for_port(443), "https")
        self.assertEqual(probes.role_for_port(8443), "https")
        self.assertEqual(probes.role_for_port(445), "smb")
        self.assertEqual(probes.role_for_port(3389), "rdp")
        self.assertEqual(probes.role_for_port(5985), "winrm")
        self.assertEqual(probes.role_for_port(5986), "winrm-tls")
        self.assertEqual(probes.role_for_port(3306), "mysql")
        self.assertEqual(probes.role_for_port(5432), "postgresql")
        self.assertEqual(probes.role_for_port(6379), "redis")
        self.assertEqual(probes.role_for_port(27017), "mongodb")
        self.assertEqual(probes.role_for_port(5900), "vnc")
        self.assertEqual(probes.role_for_port(5901), "")
        self.assertEqual(probes.role_for_port(3307), "")

    def test_hint_for_port_is_low_confidence(self):
        hint = probes.hint_for_port(3306)
        self.assertEqual(hint.name, "mysql")
        self.assertEqual(hint.confidence, CONFIDENCE_LOW)
        self.assertEqual(hint.version_confidence, CONFIDENCE_NONE)
        self.assertIn("standard-port hint", hint.reason)
        unknown = probes.hint_for_port(45678)
        self.assertEqual(unknown.name, "unknown")
        self.assertEqual(unknown.confidence, CONFIDENCE_LOW)
        ssh = probes.hint_for_port(22, "ssh")
        self.assertEqual(ssh.name, "ssh")
        self.assertIn("expected on this port", ssh.reason)


class SshTests(unittest.TestCase):
    def test_parse_openssh_banner(self):
        info = probes.parse_ssh_banner(
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        self.assertEqual(info.name, "ssh")
        self.assertEqual(info.product, "OpenSSH")
        self.assertEqual(info.version, "8.9p1")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["ssh_protocol"], "2.0")
        self.assertEqual(info.details["software"], "OpenSSH_8.9p1")
        self.assertEqual(info.details["comment"], "Ubuntu-3ubuntu0.6")
        self.assertIn("Ubuntu-3ubuntu0.6", info.reason)
        json.dumps(info.to_dict())

    def test_parse_dropbear_banner(self):
        info = probes.parse_ssh_banner("SSH-2.0-dropbear_2022.83\r\n")
        self.assertEqual(info.product, "dropbear")
        self.assertEqual(info.version, "2022.83")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_incomplete_banner_is_medium(self):
        info = probes.parse_ssh_banner("SSH-2.0-\r\n")
        self.assertEqual(info.name, "ssh")
        self.assertEqual(info.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)

    def test_non_ssh_banner_is_ignored(self):
        self.assertIsNone(probes.parse_ssh_banner("220 mail.example ESMTP\r\n"))

    def test_probe_ssh_loopback(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.probe_ssh("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "ssh")
        self.assertEqual(info.product, "OpenSSH")
        self.assertEqual(info.version, "9.6p1")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.evidence, banner.decode().strip())

    def test_probe_closed_port_returns_none(self):
        self.assertIsNone(
            probes.probe_http("127.0.0.1", dead_port(), timeout=0.3))


class HttpTests(unittest.TestCase):
    def test_parse_server_header(self):
        self.assertEqual(probes.parse_server_header("nginx/1.24.0"), ("nginx", "1.24.0"))
        self.assertEqual(probes.parse_server_header("Apache/2.4.57 (Ubuntu)"),
                         ("Apache", "2.4.57"))
        self.assertEqual(probes.parse_server_header("Microsoft-HTTPAPI/2.0"),
                         ("Microsoft-HTTPAPI", "2.0"))
        self.assertEqual(probes.parse_server_header("cloudflare"), ("cloudflare", ""))
        self.assertEqual(probes.parse_server_header(""), ("", ""))

    def test_parse_server_header_multi_word_and_parenthesized(self):
        self.assertEqual(probes.parse_server_header("Apache Tomcat/9.0.80"),
                         ("Apache Tomcat", "9.0.80"))
        self.assertEqual(
            probes.parse_server_header("Apache Tomcat/10.1.16 (Ubuntu)"),
            ("Apache Tomcat", "10.1.16"))
        self.assertEqual(
            probes.parse_server_header("Jetty(9.4.53.v20231009)"),
            ("Jetty", "9.4.53.v20231009"))
        self.assertEqual(probes.parse_server_header("Jetty/12.0.5"),
                         ("Jetty", "12.0.5"))
        self.assertEqual(probes.parse_server_header("Caddy"), ("Caddy", ""))
        self.assertEqual(probes.parse_server_header("Caddy/2.7.6"),
                         ("Caddy", "2.7.6"))
        self.assertEqual(
            probes.parse_server_header("Werkzeug/2.0.3 Python/3.9.7"),
            ("Werkzeug", "2.0.3"))
        self.assertEqual(
            probes.parse_server_header("TornadoServer/6.3.3"),
            ("TornadoServer", "6.3.3"))

    def test_parse_http_response(self):
        raw = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
               b"X-Powered-By: PHP/8.2\r\n\r\nbody")
        obs = probes.parse_http_response(raw)
        self.assertEqual(obs.version, "1.1")
        self.assertEqual(obs.status, 200)
        self.assertEqual(obs.header("server"), "nginx/1.24.0")
        self.assertEqual(obs.header("x-powered-by"), "PHP/8.2")
        self.assertIsNone(probes.parse_http_response(b"SSH-2.0-OpenSSH_9.6\r\n"))
        self.assertIsNone(probes.parse_http_response(b""))

    def test_probe_http_reads_server_version(self):
        requests = []
        response = (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Ubuntu)\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response, requests)) as server:
            info = probes.probe_http("127.0.0.1", server.port,
                                     hostname="vps.example.com", timeout=1.0)
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "Apache")
        self.assertEqual(info.version, "2.4.57")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["http_status"], 200)
        self.assertEqual(info.details["server_header"], "Apache/2.4.57 (Ubuntu)")
        self.assertIn("Apache/2.4.57 (Ubuntu)", info.reason)
        self.assertTrue(requests[0].startswith(b"HEAD / HTTP/1.0\r\n"))
        self.assertIn(b"Host: vps.example.com\r\n", requests[0])
        self.assertIn(b"User-Agent: XHackGuard-HostScan/1.0", requests[0])

    def test_probe_http_reads_jetty_parenthesized_version(self):
        response = (b"HTTP/1.1 200 OK\r\n"
                    b"Server: Jetty(9.4.53.v20231009)\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response)) as server:
            info = probes.probe_http("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.product, "Jetty")
        self.assertEqual(info.version, "9.4.53.v20231009")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["server_header"],
                         "Jetty(9.4.53.v20231009)")

    def test_http_without_server_header_still_has_service_confidence(self):
        response = b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        with RawTCPServer(http_handler(response)) as server:
            info = probes.probe_http("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "")
        self.assertEqual(info.version, "")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertIn("Server header absent", info.reason)

    def test_probe_http_rejects_non_http(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            self.assertIsNone(probes.probe_http("127.0.0.1", server.port,
                                                 timeout=0.5))


class TlsTests(unittest.TestCase):
    def test_probe_tls_https_with_server_version(self):
        ctx = tls_context()
        response = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        requests = []
        with RawTCPServer(tls_http_handler(ctx, response, requests)) as server:
            info = probes.probe_tls("127.0.0.1", server.port,
                                    hostname="localhost", timeout=1.5)
        self.assertEqual(info.name, "https")
        self.assertEqual(info.product, "nginx")
        self.assertEqual(info.version, "1.24.0")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertTrue(info.tls.get("version", "").startswith("TLS"))
        self.assertTrue(info.tls.get("cipher"))
        self.assertEqual(info.details["http_status"], 200)
        self.assertIn("TLS handshake succeeded", info.reason)
        self.assertTrue(info.evidence.startswith("TLS:"))
        self.assertTrue(requests[0].startswith(b"HEAD / HTTP/1.0\r\n"))

    def test_probe_tls_without_http_returns_tls_service(self):
        ctx = tls_context()
        with RawTCPServer(tls_http_handler(ctx, b"",
                                           close_after_handshake=True)) as server:
            info = probes.probe_tls("127.0.0.1", server.port,
                                    hostname="localhost", timeout=1.0)
        self.assertEqual(info.name, "tls")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertIn("no HTTP response", info.reason)
        self.assertTrue(info.tls.get("version", "").startswith("TLS"))

    def test_probe_tls_against_plain_http_returns_none(self):
        def close_after_read(conn):
            try:
                conn.recv(1024)
            except OSError:
                pass

        with RawTCPServer(close_after_read) as server:
            self.assertIsNone(probes.probe_tls("127.0.0.1", server.port,
                                                timeout=0.5))

    def test_https_role_falls_back_to_plain_http(self):
        response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
        with RawTCPServer(http_handler(response)) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         hostname="localhost", timeout=1.0,
                                         role="https")
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "nginx")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)


class SmbTests(unittest.TestCase):
    def test_build_smb2_negotiate(self):
        frame = probes.build_smb2_negotiate()
        self.assertEqual(frame[0], 0x00)
        length = int.from_bytes(frame[1:4], "big")
        self.assertEqual(length, len(frame) - 4)
        payload = frame[4:]
        self.assertEqual(payload[:4], b"\xfeSMB")
        self.assertEqual(struct.unpack_from("<H", payload, 12)[0], 0)
        # NEGOTIATE request StructureSize and dialect count
        self.assertEqual(struct.unpack_from("<HH", payload, 64), (36, 5))

    def test_probe_smb_negotiate_response(self):
        requests = []
        response = smb2_negotiate_response(dialect=0x0311, security_mode=0x0003)
        with RawTCPServer(smb_handler(response, requests)) as server:
            info = probes.probe_smb("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(requests[0], probes.build_smb2_negotiate())
        self.assertEqual(info.name, "smb")
        self.assertEqual(info.version, "SMB 3.1.1")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["smb_dialect_id"], "0x0311")
        self.assertTrue(info.details["smb_signing_required"])
        self.assertIn("signing required", info.reason)

    def test_parse_smb2_refused_status(self):
        header = (b"\xfeSMB"
                  + struct.pack("<HHIHHIIQIIQ", 64, 0, 0xC00000BB, 0, 1,
                                0, 0, 0, 0, 0, 0)
                  + b"\x00" * 16)
        info = probes.parse_smb_response(header)
        self.assertEqual(info.name, "smb")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertIn("0xC00000BB", info.reason)

    def test_parse_smb1_negotiate_response(self):
        data = b"\xffSMB" + b"\x72" + b"\x00\x00\x00\x00" + b"\x00" * 27
        info = probes.parse_smb_response(data)
        self.assertEqual(info.name, "smb")
        self.assertEqual(info.version, "SMB 1 (CIFS)")
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertIsNone(probes.parse_smb_response(b"junk"))

    def test_probe_smb_rejects_garbage(self):
        response = b"\x00\x00\x00\x04junk"
        with RawTCPServer(smb_handler(response)) as server:
            self.assertIsNone(probes.probe_smb("127.0.0.1", server.port,
                                                timeout=0.5))


class RdpTests(unittest.TestCase):
    def test_connection_request_shape(self):
        packet = probes.RDP_CONNECTION_REQUEST
        self.assertEqual(len(packet), 19)
        self.assertEqual(packet[:4], b"\x03\x00\x00\x13")
        self.assertEqual(packet[4:11], b"\x0e\xe0\x00\x00\x00\x00\x00")
        self.assertEqual(packet[11:], b"\x01\x00\x08\x00\x03\x00\x00\x00")

    def test_probe_rdp_selected_protocol(self):
        requests = []
        with RawTCPServer(rdp_handler(rdp_response(0x02, 2), requests)) as server:
            info = probes.probe_rdp("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(requests[0], probes.RDP_CONNECTION_REQUEST)
        self.assertEqual(info.name, "rdp")
        self.assertEqual(info.product, "RDP")
        self.assertEqual(info.version, "CredSSP (NLA)")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(info.details["selected_protocol_id"], 2)
        self.assertIn("not disclosed", info.reason)

    def test_probe_rdp_failure_response_still_identifies_rdp(self):
        with RawTCPServer(rdp_handler(rdp_response(0x03, 5))) as server:
            info = probes.probe_rdp("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "rdp")
        self.assertEqual(info.version, "")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertEqual(info.details["failure_code"],
                         "HYBRID_REQUIRED_BY_SERVER")

    def test_probe_rdp_legacy_confirm(self):
        with RawTCPServer(rdp_handler(rdp_response(None))) as server:
            info = probes.probe_rdp("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "rdp")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["negotiation"], "none")

    def test_parse_rdp_non_response(self):
        self.assertIsNone(probes.parse_rdp_response(b"HTTP/1.1 200 OK"))
        self.assertIsNone(probes.parse_rdp_response(b"\x03\x00\x00\x08\x0e\x80\x00\x00"))


class WinRmTests(unittest.TestCase):
    def test_probe_winrm_plain_httpapi(self):
        requests = []
        response = (b"HTTP/1.1 401 Unauthorized\r\n"
                    b"Server: Microsoft-HTTPAPI/2.0\r\n"
                    b"WWW-Authenticate: Negotiate\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response, requests)) as server:
            info = probes.probe_winrm("127.0.0.1", server.port,
                                      hostname="vps.example.com", timeout=1.0)
        self.assertEqual(info.name, "winrm")
        self.assertEqual(info.product, "Microsoft-HTTPAPI")
        self.assertEqual(info.version, "2.0")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["winrm_signature"], "server+auth")
        self.assertEqual(info.details["path"], "/wsman")
        self.assertTrue(requests[0].startswith(b"GET /wsman HTTP/1.0\r\n"))

    def test_auth_header_only_is_medium(self):
        response = (b"HTTP/1.1 401 Unauthorized\r\n"
                    b"WWW-Authenticate: Negotiate\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response)) as server:
            info = probes.probe_winrm("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "winrm")
        self.assertEqual(info.product, "")
        self.assertEqual(info.version, "")
        self.assertEqual(info.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertEqual(info.details["winrm_signature"], "auth")
        self.assertIn("WWW-Authenticate includes Negotiate", info.reason)

    def test_generic_http_on_wsman_is_not_winrm(self):
        response = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(http_handler(response)) as server:
            info = probes.probe_winrm("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "nginx")
        self.assertEqual(info.version, "1.24.0")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertFalse(info.details["winrm_signature"])
        self.assertIn("no WinRM signature", info.reason)

    def test_probe_winrm_tls(self):
        ctx = tls_context()
        response = (b"HTTP/1.1 401 Unauthorized\r\n"
                    b"Server: Microsoft-HTTPAPI/2.0\r\n"
                    b"WWW-Authenticate: Negotiate\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        with RawTCPServer(tls_http_handler(ctx, response)) as server:
            info = probes.probe_winrm("127.0.0.1", server.port,
                                      hostname="localhost", timeout=1.5, tls=True)
        self.assertEqual(info.name, "winrm")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version, "2.0")
        self.assertTrue(info.tls.get("version", "").startswith("TLS"))
        self.assertIn("TLS", info.evidence)


class MysqlTests(unittest.TestCase):
    def test_parse_mysql_greeting(self):
        packet = mysql_greeting_packet("8.0.36", capabilities=0x0000FFFF)
        info = probes.parse_mysql_greeting(packet)
        self.assertEqual(info.name, "mysql")
        self.assertEqual(info.product, "MySQL")
        self.assertEqual(info.version, "8.0.36")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["mysql_protocol"], 10)
        self.assertEqual(info.details["mysql_version_raw"], "8.0.36")
        self.assertEqual(info.details["mysql_auth_plugin"],
                         "mysql_native_password")
        self.assertNotIn("comment", info.details)
        self.assertIn("no login attempted", info.reason)
        json.dumps(info.to_dict())

    def test_parse_mysql_distro_suffix(self):
        packet = mysql_greeting_packet("8.0.36-0ubuntu0.22.04.1")
        info = probes.parse_mysql_greeting(packet)
        self.assertEqual(info.product, "MySQL")
        self.assertEqual(info.version, "8.0.36")
        self.assertEqual(info.details["comment"], "0ubuntu0.22.04.1")
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)

    def test_parse_mariadb_greeting(self):
        packet = mysql_greeting_packet(
            "5.5.5-10.11.6-MariaDB-0+deb12u1",
            auth_plugin="mysql_native_password")
        info = probes.parse_mysql_greeting(packet)
        self.assertEqual(info.name, "mysql")
        self.assertEqual(info.product, "MariaDB")
        self.assertEqual(info.version, "10.11.6")
        self.assertEqual(info.details["comment"], "MariaDB-0+deb12u1")
        self.assertIn("MariaDB", info.reason)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)

    def test_non_mysql_greeting_is_rejected(self):
        self.assertIsNone(probes.parse_mysql_greeting(b"SSH-2.0-OpenSSH_9.6\r\n"))
        self.assertIsNone(probes.parse_mysql_greeting(b"HTTP/1.1 200 OK\r\n"))
        self.assertIsNone(probes.parse_mysql_greeting(b""))
        self.assertIsNone(probes.parse_mysql_greeting(
            mysql_greeting_packet("8.0.36", protocol=9)))
        # Truncated packet header claims more bytes than are present.
        packet = mysql_greeting_packet("8.0.36")
        self.assertIsNone(probes.parse_mysql_greeting(packet[:12]))

    def test_probe_mysql_loopback(self):
        packet = mysql_greeting_packet("10.6.16-MariaDB")
        with RawTCPServer(mysql_handler(packet)) as server:
            info = probes.probe_mysql("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "mysql")
        self.assertEqual(info.product, "MariaDB")
        self.assertEqual(info.version, "10.6.16")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)


class PostgresTests(unittest.TestCase):
    def test_parse_postgres_ssl_response(self):
        for reply, supported in ((b"S", True), (b"N", False)):
            with self.subTest(reply=reply):
                info = probes.parse_postgres_response(reply)
                self.assertEqual(info.name, "postgresql")
                self.assertEqual(info.product, "PostgreSQL")
                self.assertEqual(info.version, "")
                self.assertEqual(info.confidence, CONFIDENCE_HIGH)
                self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
                self.assertEqual(info.details["postgres_probe"], "SSLRequest")
                self.assertEqual(info.details["postgres_ssl_supported"],
                                 supported)
                self.assertIn("no login was attempted", info.reason)
                json.dumps(info.to_dict())

    def test_parse_non_postgres_response_is_rejected(self):
        for raw in (b"", b"SSH-2.0-OpenSSH_9.6\r\n", b"HTTP/1.1", b"E",
                    b"SN"):
            with self.subTest(raw=raw):
                self.assertIsNone(probes.parse_postgres_response(raw))

    def test_probe_postgres_loopback_and_request(self):
        for reply, supported in ((b"S", True), (b"N", False)):
            with self.subTest(reply=reply):
                requests = []
                with RawTCPServer(postgres_handler(reply, requests)) as server:
                    info = probes.probe_postgres("127.0.0.1", server.port,
                                                 timeout=1.0)
                self.assertEqual(info.name, "postgresql")
                self.assertEqual(info.details["postgres_ssl_supported"],
                                 supported)
                self.assertEqual(requests, [struct.pack("!II", 8, 80877103)])

    def test_probe_postgres_rejects_ssh_banner(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.probe_postgres("127.0.0.1", server.port, timeout=0.5)
        self.assertIsNone(info)


def _redis_bulk(version: str = "7.0.15", mode: str = "standalone") -> bytes:
    body = ("# Server\r\n"
            f"redis_version:{version}\r\n"
            f"redis_mode:{mode}\r\n"
            "tcp_port:6379\r\n").encode("ascii")
    return redis_bulk_response(body)


class RedisTests(unittest.TestCase):
    def test_build_redis_info_command_is_read_only(self):
        self.assertEqual(probes.build_redis_info_command(),
                         b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")

    def test_parse_redis_info_response(self):
        info = probes.parse_redis_response(_redis_bulk())
        self.assertEqual(info.name, "redis")
        self.assertEqual(info.product, "Redis")
        self.assertEqual(info.version, "7.0.15")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["redis_mode"], "standalone")
        self.assertEqual(info.details["redis_probe"], "INFO server")
        self.assertNotIn("comment", info.details)
        json.dumps(info.to_dict())

    def test_parse_redis_noauth_and_protected_mode(self):
        noauth = probes.parse_redis_response(
            b"-NOAUTH Authentication required.\r\n")
        self.assertEqual(noauth.name, "redis")
        self.assertEqual(noauth.version, "")
        self.assertEqual(noauth.confidence, CONFIDENCE_HIGH)
        self.assertEqual(noauth.version_confidence, CONFIDENCE_NONE)
        self.assertTrue(noauth.details["redis_auth_required"])
        self.assertIn("no login attempted", noauth.reason)
        protected = probes.parse_redis_response(
            b"-DENIED Redis is running in protected mode because protected "
            b"mode is enabled\r\n")
        self.assertEqual(protected.name, "redis")
        self.assertTrue(protected.details["redis_protected_mode"])

    def test_parse_redis_bulk_without_version_is_medium(self):
        info = probes.parse_redis_response(
            redis_bulk_response(b"# Server\r\nredis_mode:sentinel\r\n"))
        self.assertEqual(info.name, "redis")
        self.assertEqual(info.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(info.version, "")
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)

    def test_parse_non_redis_response_is_rejected(self):
        for raw in (b"", b"HTTP/1.1 400 Bad Request\r\n",
                    b"-ERR unknown command\r\n", b"+PONG\r\n",
                    b"$999999\r\n"):
            with self.subTest(raw=raw):
                self.assertIsNone(probes.parse_redis_response(raw))

    def test_probe_redis_loopback(self):
        requests = []
        with RawTCPServer(redis_handler(_redis_bulk(), requests)) as server:
            info = probes.probe_redis("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "redis")
        self.assertEqual(info.version, "7.0.15")
        self.assertEqual(requests,
                         [b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"])
        self.assertNotIn(b"AUTH", requests[0])

    def test_probe_redis_auth_required_loopback(self):
        response = b"-NOAUTH Authentication required.\r\n"
        with RawTCPServer(redis_handler(response)) as server:
            info = probes.probe_redis("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "redis")
        self.assertEqual(info.version, "")
        self.assertTrue(info.details["redis_auth_required"])


class MongodbTests(unittest.TestCase):
    def test_build_mongodb_buildinfo_request(self):
        request = probes.build_mongodb_buildinfo()
        length, _rid, response_to, opcode = struct.unpack_from("<iiii", request, 0)
        self.assertEqual(length, len(request))
        self.assertEqual(opcode, 2013)
        self.assertEqual(response_to, 0)
        self.assertIn(b"buildInfo\x00", request)
        self.assertIn(b"$db\x00", request)
        self.assertIn(b"admin\x00", request)
        doc = probes.parse_bson_document(request, 21)
        self.assertEqual(doc, {"buildInfo": 1, "$db": "admin"})

    def test_parse_mongodb_op_msg_version(self):
        reply = mongodb_reply({"version": "6.0.12", "ok": 1.0})
        info = probes.parse_mongodb_response(reply)
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.product, "MongoDB")
        self.assertEqual(info.version, "6.0.12")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.details["mongodb_wire"], "OP_MSG")
        json.dumps(info.to_dict())

    def test_parse_mongodb_op_reply_version(self):
        reply = mongodb_reply({"version": "4.4.29", "ok": 1.0}, opcode=1)
        info = probes.parse_mongodb_response(reply)
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.version, "4.4.29")
        self.assertEqual(info.details["mongodb_wire"], "OP_REPLY")

    def test_parse_mongodb_auth_required(self):
        reply = mongodb_reply({"ok": 0.0, "code": 13,
                               "errmsg": "command buildInfo requires "
                                         "authentication"})
        info = probes.parse_mongodb_response(reply)
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.product, "MongoDB")
        self.assertEqual(info.version, "")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertTrue(info.details["mongodb_auth_required"])
        self.assertEqual(info.details["mongodb_error_code"], 13)
        self.assertIn("no login attempted", info.reason)

    def test_parse_mongodb_missing_version_is_medium(self):
        reply = mongodb_reply({"ok": 1.0})
        info = probes.parse_mongodb_response(reply)
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.confidence, CONFIDENCE_MEDIUM)
        self.assertEqual(info.version, "")
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)

    def test_parse_non_mongodb_response_is_rejected(self):
        for raw in (b"", b"HTTP/1.1 200 OK\r\n\r\n",
                    b"SSH-2.0-OpenSSH_9.6\r\n",
                    struct.pack("<iiii", 21, 1, 1, 2013) + b"\x00" * 5,
                    mongodb_reply({"foo": "bar"})):
            with self.subTest(raw=raw[:32]):
                self.assertIsNone(probes.parse_mongodb_response(raw))

    def test_probe_mongodb_loopback(self):
        requests = []
        reply = mongodb_reply({"version": "7.0.5", "ok": 1.0})
        with RawTCPServer(mongodb_handler(reply, requests)) as server:
            info = probes.probe_mongodb("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.version, "7.0.5")
        self.assertEqual(requests, [probes.build_mongodb_buildinfo()])

    def test_build_bson_document_roundtrip(self):
        fields = {"version": "5.0.26", "ok": 1.0, "extra": {"a": 1},
                  "flag": True, "missing": None}
        doc = probes.build_bson_document(fields)
        parsed = probes.parse_bson_document(doc)
        self.assertEqual(parsed["version"], "5.0.26")
        self.assertEqual(parsed["ok"], 1.0)
        self.assertNotIn("extra", parsed)
        self.assertIs(parsed["flag"], True)
        self.assertIsNone(parsed["missing"])


class VncTests(unittest.TestCase):
    def test_parse_vnc_banner(self):
        info = probes.parse_vnc_banner(b"RFB 003.008\n")
        self.assertEqual(info.name, "vnc")
        self.assertEqual(info.product, "")
        self.assertEqual(info.version, "RFB 3.8")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertEqual(info.details["vnc_rfb_version"], "3.8")
        self.assertEqual(info.details["vnc_rfb_banner"], "RFB 003.008")
        self.assertTrue(info.details["vnc_protocol_known"])
        self.assertIn("not disclosed", info.reason)
        json.dumps(info.to_dict())

    def test_parse_vnc_unknown_minor_is_medium(self):
        info = probes.parse_vnc_banner("RFB 003.889\r\n")
        self.assertEqual(info.name, "vnc")
        self.assertEqual(info.version, "RFB 3.889")
        self.assertEqual(info.confidence, CONFIDENCE_MEDIUM)
        self.assertFalse(info.details["vnc_protocol_known"])

    def test_parse_non_vnc_banner_is_rejected(self):
        for raw in (b"", b"RFB 004.001\n", b"RFB 003.008",
                    b"SSH-2.0-OpenSSH_9.6\r\n", b"HTTP/1.1 200 OK\r\n"):
            with self.subTest(raw=raw):
                self.assertIsNone(probes.parse_vnc_banner(raw))

    def test_probe_vnc_loopback(self):
        banner = b"RFB 003.008\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.probe_vnc("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "vnc")
        self.assertEqual(info.version, "RFB 3.8")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)


class DetectServiceTests(unittest.TestCase):
    def test_mysql_role_uses_greeting_probe(self):
        packet = mysql_greeting_packet("8.0.36")
        with RawTCPServer(mysql_handler(packet)) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=1.0, role="mysql")
        self.assertEqual(info.name, "mysql")
        self.assertEqual(info.product, "MySQL")
        self.assertEqual(info.version, "8.0.36")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_postgresql_role_uses_sslrequest_probe(self):
        with RawTCPServer(postgres_handler(b"S")) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=1.0, role="postgresql")
        self.assertEqual(info.name, "postgresql")
        self.assertEqual(info.product, "PostgreSQL")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)
        self.assertTrue(info.details["postgres_ssl_supported"])

    def test_redis_role_uses_info_probe(self):
        with RawTCPServer(redis_handler(_redis_bulk("7.2.4"))) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=1.0, role="redis")
        self.assertEqual(info.name, "redis")
        self.assertEqual(info.version, "7.2.4")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_mongodb_role_uses_buildinfo_probe(self):
        reply = mongodb_reply({"version": "8.0.3", "ok": 1.0})
        with RawTCPServer(mongodb_handler(reply)) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=1.0, role="mongodb")
        self.assertEqual(info.name, "mongodb")
        self.assertEqual(info.version, "8.0.3")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_vnc_role_uses_banner_probe(self):
        banner = b"RFB 003.008\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=1.0, role="vnc")
        self.assertEqual(info.name, "vnc")
        self.assertEqual(info.version, "RFB 3.8")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_vnc_on_nonstandard_port_is_detected_by_banner(self):
        banner = b"RFB 003.008\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.detect_service("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "vnc")
        self.assertEqual(info.version, "RFB 3.8")

    def test_silent_mysql_server_falls_back_to_low_confidence_hint(self):
        with RawTCPServer(lambda conn: None) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=0.3, role="mysql")
        self.assertEqual(info.name, "mysql")
        self.assertEqual(info.confidence, CONFIDENCE_LOW)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertIn("expected on this port", info.reason)


    def test_explicit_http_role_on_ephemeral_port(self):
        response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
        with RawTCPServer(http_handler(response)) as server:
            info = probes.detect_service("127.0.0.1", server.port, timeout=1.0,
                                         role="http")
        self.assertEqual(info.name, "http")
        self.assertEqual(info.product, "nginx")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_silent_ssh_server_falls_back_to_low_confidence_hint(self):
        with RawTCPServer(lambda conn: None) as server:
            info = probes.detect_service("127.0.0.1", server.port,
                                         timeout=0.3, role="ssh")
        self.assertEqual(info.name, "ssh")
        self.assertEqual(info.confidence, CONFIDENCE_LOW)
        self.assertEqual(info.version_confidence, CONFIDENCE_NONE)
        self.assertIn("expected on this port", info.reason)

    def test_unknown_port_without_banner_is_unknown_low(self):
        with RawTCPServer(lambda conn: None) as server:
            info = probes.detect_service("127.0.0.1", server.port, timeout=0.3)
        self.assertEqual(info.name, "unknown")
        self.assertEqual(info.confidence, CONFIDENCE_LOW)
        self.assertIn("no protocol response", info.reason)

    def test_ssh_on_nonstandard_port_is_detected_by_banner(self):
        banner = b"SSH-2.0-OpenSSH_9.6p1\r\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.detect_service("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "ssh")
        self.assertEqual(info.product, "OpenSSH")
        self.assertEqual(info.version, "9.6p1")
        self.assertEqual(info.confidence, CONFIDENCE_HIGH)

    def test_unrecognised_banner_keeps_evidence_and_low_confidence(self):
        banner = b"220 mail.example ESMTP Postfix\r\n"
        with RawTCPServer(lambda conn: conn.sendall(banner)) as server:
            info = probes.detect_service("127.0.0.1", server.port, timeout=1.0)
        self.assertEqual(info.name, "unknown")
        self.assertEqual(info.confidence, CONFIDENCE_LOW)
        self.assertIn("banner read", info.reason)
        self.assertIn("220 mail.example", info.evidence)


if __name__ == "__main__":
    unittest.main()
