"""Read-only service/version probes for the external host scanner (stage 1).

Only passive banners and standard harmless protocol handshakes are used:
SSH banner read, HTTP GET, TLS handshake with certificate checks
(including SMTP/POP3/IMAP STARTTLS and PostgreSQL SSLRequest),
SMB2 NEGOTIATE, RDP X.224
Connection Request, WinRM GET /wsman, database read-only info commands,
FTP/SMTP/POP3/IMAP banners, Telnet IAC read, DNS version.bind CH TXT,
MSSQL TDS PreLogin, Memcached version, Elasticsearch GET / and Docker API
GET /version. Nothing authenticates, brute-forces, exploits or changes state
on the target.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import httpcheck, tlscheck
from .models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_NONE,
    ServiceInfo,
)

USER_AGENT = "XHackGuard-HostScan/1.0 (read-only, authorised testing)"
MAX_HTTP_BYTES = 16384
MAX_BANNER_BYTES = 512
MAX_SMB_BYTES = 1024 * 1024

SSH_PORTS = frozenset({22, 2222})
HTTP_PORTS = frozenset({
    80, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9091,
})
HTTPS_PORTS = frozenset({443, 4443, 8443, 9443, 10443})
WINRM_PORTS = frozenset({5985})
WINRM_TLS_PORTS = frozenset({5986})
MYSQL_PORTS = frozenset({3306})
POSTGRESQL_PORTS = frozenset({5432})
REDIS_PORTS = frozenset({6379})
MONGODB_PORTS = frozenset({27017})
VNC_PORTS = frozenset({5900})
FTP_PORTS = frozenset({21})
SMTP_PORTS = frozenset({25, 587})
TELNET_PORTS = frozenset({23})
DNS_PORTS = frozenset({53})
POP3_PORTS = frozenset({110})
IMAP_PORTS = frozenset({143})
MSSQL_PORTS = frozenset({1433})
DOCKER_PORTS = frozenset({2375})
ELASTICSEARCH_PORTS = frozenset({9200})
MEMCACHED_PORTS = frozenset({11211})
SMB_PORTS = frozenset({445})
RDP_PORTS = frozenset({3389})
MAX_MONGODB_BYTES = 262144
MAX_RESP_BYTES = 65536
MAX_DNS_BYTES = 4096
MAX_MSSQL_BYTES = 32768
MAX_HTTP_BODY_BYTES = 65536
MAX_HTTP_AUDIT_BYTES = 32768

PORT_HINTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios",
    143: "imap",
    443: "https",
    445: "smb",
    587: "smtp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    3000: "http",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm",
    6379: "redis",
    8000: "http",
    8080: "http",
    8081: "http",
    8443: "https",
    8888: "http",
    9000: "http",
    9090: "http",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

ROLE_NAMES = {
    "ssh": "ssh",
    "http": "http",
    "https": "https",
    "mysql": "mysql",
    "postgresql": "postgresql",
    "redis": "redis",
    "mongodb": "mongodb",
    "vnc": "vnc",
    "ftp": "ftp",
    "smtp": "smtp",
    "telnet": "telnet",
    "dns": "dns",
    "pop3": "pop3",
    "imap": "imap",
    "mssql": "mssql",
    "docker": "docker",
    "elasticsearch": "elasticsearch",
    "memcached": "memcached",
    "smb": "smb",
    "rdp": "rdp",
    "winrm": "winrm",
    "winrm-tls": "winrm",
}


def role_for_port(port: int) -> str:
    """Expected protocol role for a well-known port ('' when unknown)."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return ""
    if port in SSH_PORTS:
        return "ssh"
    if port in SMB_PORTS:
        return "smb"
    if port in RDP_PORTS:
        return "rdp"
    if port in WINRM_PORTS:
        return "winrm"
    if port in WINRM_TLS_PORTS:
        return "winrm-tls"
    if port in HTTPS_PORTS:
        return "https"
    if port in HTTP_PORTS:
        return "http"
    if port in MYSQL_PORTS:
        return "mysql"
    if port in POSTGRESQL_PORTS:
        return "postgresql"
    if port in REDIS_PORTS:
        return "redis"
    if port in MONGODB_PORTS:
        return "mongodb"
    if port in VNC_PORTS:
        return "vnc"
    if port in FTP_PORTS:
        return "ftp"
    if port in SMTP_PORTS:
        return "smtp"
    if port in TELNET_PORTS:
        return "telnet"
    if port in DNS_PORTS:
        return "dns"
    if port in POP3_PORTS:
        return "pop3"
    if port in IMAP_PORTS:
        return "imap"
    if port in MSSQL_PORTS:
        return "mssql"
    if port in DOCKER_PORTS:
        return "docker"
    if port in ELASTICSEARCH_PORTS:
        return "elasticsearch"
    if port in MEMCACHED_PORTS:
        return "memcached"
    return ""


# --------------------------------------------------------------------------- #
# Socket helpers
# --------------------------------------------------------------------------- #
def _connect(ip: str, port: int, timeout: float,
             limiter=None) -> socket.socket:
    if limiter is not None:
        limiter.acquire()
    sock = socket.create_connection((ip, int(port)), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def _close(sock) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(str(text))
        return True
    except ValueError:
        return False


def _host_header(hostname: str = "", ip: str = "") -> str:
    value = (hostname or ip or "localhost").strip()
    value = "".join(ch for ch in value if ch not in "\r\n\t ")
    if ":" in value and not value.startswith("["):
        value = f"[{value}]"
    return value or "localhost"


def _recv_exact(sock, size: int) -> bytes:
    chunks = []
    remaining = max(0, int(size))
    while remaining > 0:
        try:
            data = sock.recv(min(4096, remaining))
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _read_banner(sock, limit: int = MAX_BANNER_BYTES) -> bytes:
    chunks = []
    total = 0
    while total < limit:
        try:
            data = sock.recv(min(256, limit - total))
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if b"\n" in data:
            break
    return b"".join(chunks)[:limit]


def _recv_line(sock, limit: int = 512) -> bytes:
    """Read one newline-terminated protocol line (byte budget capped)."""
    data = bytearray()
    while len(data) < max(1, int(limit)):
        try:
            chunk = sock.recv(1)
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
        if chunk == b"\n":
            break
    return bytes(data)


_LEADING_VERSION_RE = re.compile(r"^(\d+(?:\.\d+){1,2})(.*)$")


def _split_leading_version(raw: str):
    """Split ``8.0.36-0ubuntu...`` into ``('8.0.36', '0ubuntu...')``."""
    text = str(raw or "").strip()
    match = _LEADING_VERSION_RE.match(text)
    if not match:
        return "", text
    suffix = match.group(2).lstrip("-_+ ").strip()
    return match.group(1), suffix


def _read_http(sock) -> bytes:
    chunks = []
    total = 0
    while total < MAX_HTTP_BYTES:
        try:
            data = sock.recv(min(4096, MAX_HTTP_BYTES - total))
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        joined = b"".join(chunks)
        if b"\r\n\r\n" in joined or b"\n\n" in joined:
            break
    return b"".join(chunks)[:MAX_HTTP_BYTES]


def _read_http_full(sock, limit: int = MAX_HTTP_AUDIT_BYTES) -> bytes:
    """Read one HTTP response, headers plus body up to the audit limit.

    Stops when the Content-Length body is complete, when the closing HTML
    title tag was read, or when the peer closes the connection.
    """
    chunks = []
    total = 0
    header_end = -1
    body_start = -1
    content_length = None
    while total < limit:
        try:
            data = sock.recv(min(4096, limit - total))
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        joined = b"".join(chunks)
        if header_end == -1:
            pos_crlf = joined.find(b"\r\n\r\n")
            pos_lf = joined.find(b"\n\n")
            candidates = [pos for pos in (pos_crlf, pos_lf) if pos != -1]
            if candidates:
                header_end = min(candidates)
                sep = 4 if joined[header_end:header_end + 4] == b"\r\n\r\n" \
                    else 2
                body_start = header_end + sep
                head_text = joined[:header_end].decode(
                    "latin-1", errors="replace")
                match = re.search(r"(?im)^content-length:\s*(\d+)\s*$",
                                  head_text)
                if match:
                    content_length = int(match.group(1))
        if header_end != -1:
            if content_length is not None:
                if len(joined) >= body_start + content_length:
                    break
            elif b"</title" in joined.lower() or total >= 16384:
                break
    return b"".join(chunks)[:limit]


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
@dataclass
class HttpObservation:
    version: str = ""
    status: int = 0
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    raw: str = ""
    set_cookies: List[str] = field(default_factory=list)

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


def parse_http_response(raw: bytes) -> Optional[HttpObservation]:
    if not raw:
        return None
    text = raw.decode("latin-1", errors="replace")
    head = text
    for sep in ("\r\n\r\n", "\n\n"):
        pos = text.find(sep)
        if pos != -1:
            head = text[:pos]
            break
    lines = head.replace("\r\n", "\n").split("\n")
    if not lines:
        return None
    status_line = lines[0].strip()
    match = re.match(
        r"^HTTP/(?P<version>\d(?:\.\d)?)\s+(?P<status>\d{3})"
        r"(?:\s+(?P<reason>.*))?$",
        status_line,
    )
    if not match:
        return None
    headers: Dict[str, str] = {}
    set_cookies: List[str] = []
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key:
            headers[key] = value.strip()
            if key == "set-cookie":
                set_cookies.append(value.strip())
    raw_head = "\n".join(lines[:30])[:1200]
    return HttpObservation(
        version=match.group("version"),
        status=int(match.group("status")),
        reason=(match.group("reason") or "").strip(),
        headers=headers,
        raw=raw_head,
        set_cookies=set_cookies,
    )


_SERVER_SLASH_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9._-]*(?:\s+[A-Za-z][A-Za-z0-9._-]*)*)"
    r"\s*/\s*([^\s()]+)")
_SERVER_PAREN_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9._-]*(?:\s+[A-Za-z][A-Za-z0-9._-]*)*)"
    r"\s*\(\s*([^()\s]+)\s*\)")


def parse_server_header(value: str):
    """Split a Server header into (product, version).

    Handles ``Product/1.2``, multi-word products such as
    ``Apache Tomcat/9.0.80`` and parenthesized Jetty banners such as
    ``Jetty(9.4.53.v20231009)``. A value without a version returns an empty
    version string so callers keep version confidence at ``none``.
    """
    text = str(value or "").strip()
    if not text:
        return "", ""
    match = _SERVER_SLASH_RE.match(text)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    match = _SERVER_PAREN_RE.match(text)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    token = text.split()[0]
    if "/" in token:
        product, version = token.split("/", 1)
        return product.strip(), version.strip()
    return token, ""


def _http_request(host_header: str, path: str = "/",
                  method: str = "HEAD") -> bytes:
    return (
        f"{method} {path} HTTP/1.0\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="replace")


def service_from_http(obs: HttpObservation, *, name: str = "http",
                      tls: Optional[dict] = None,
                      body: Optional[bytes] = None) -> ServiceInfo:
    server = obs.header("server")
    powered = obs.header("x-powered-by")
    product, version = parse_server_header(server)
    version_confidence = CONFIDENCE_HIGH if version else CONFIDENCE_NONE
    reason = f"HTTP {obs.version} response read (status {obs.status})"
    if server:
        reason += f"; Server header: {server}"
    else:
        reason += "; Server header absent"
    evidence_lines = [f"HTTP/{obs.version} {obs.status} {obs.reason}".strip()]
    if server:
        evidence_lines.append(f"Server: {server}")
    if powered:
        evidence_lines.append(f"X-Powered-By: {powered}")
    details: Dict[str, Any] = {
        "http_status": obs.status,
        "http_version": obs.version,
        "server_header": server,
        "winrm_signature": False,
    }
    if powered:
        details["x_powered_by"] = powered
    if body is not None:
        scheme = "https" if (tls or name == "https") else "http"
        audit = httpcheck.inspect_http_response(
            obs, body, scheme=scheme)
        details["http"] = audit
        title = audit.get("title") or ""
        if title:
            evidence_lines.append(f"Title: {title}")
            reason += f"; page title: {title}"
        if audit.get("https_redirect"):
            location = audit.get("redirect_location") or ""
            evidence_lines.append(f"Redirects to HTTPS: {location}")
            reason += "; HTTP redirects to HTTPS"
    return ServiceInfo(
        name=name,
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=version_confidence,
        reason=reason,
        evidence="\n".join(evidence_lines),
        tls=dict(tls or {}),
        details=details,
    )


def probe_http(ip: str, port: int, hostname: str = "", timeout: float = 2.0,
               limiter=None, path: str = "/",
               method: str = "GET") -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(_http_request(_host_header(hostname, ip),
                                   path=path, method=method))
        if str(method or "").upper() == "GET":
            raw = _read_http_full(sock)
        else:
            raw = _read_http(sock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    obs = parse_http_response(raw)
    if obs is None:
        return None
    body = raw if str(method or "").upper() == "GET" else None
    return service_from_http(obs, name="http", body=body)


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def _tls_context(*, legacy: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        if legacy:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    except (AttributeError, ValueError):
        pass
    try:
        # The probe reads what the server offers; SECLEVEL 0 lets the
        # handshake reach legacy TLS 1.0/1.1 servers so weak protocols can
        # be detected. No application data beyond the protocol probe is
        # exchanged.
        ctx.set_ciphers("ALL:@SECLEVEL=0" if legacy else "DEFAULT:@SECLEVEL=0")
    except (AttributeError, ssl.SSLError):
        pass
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except (AttributeError, NotImplementedError, ssl.SSLError):
        pass
    return ctx


def _tls_wrap(sock, hostname: str, timeout: float, *, legacy: bool = False):
    ctx = _tls_context(legacy=legacy)
    server_hostname = (hostname if hostname and not _is_ip(hostname) else None)
    ssock = ctx.wrap_socket(sock, server_hostname=server_hostname)
    ssock.settimeout(timeout)
    return ssock


def _tls_info(ssock, expected_host: str = "",
              now: Optional[float] = None) -> Dict[str, Any]:
    cipher = ssock.cipher() or ("", "", 0)
    info: Dict[str, Any] = {
        "version": ssock.version() or "",
        "cipher": cipher[0] or "",
        "protocol": cipher[1] or "",
        "bits": int(cipher[2]) if len(cipher) > 2 and cipher[2] else 0,
        "alpn": ssock.selected_alpn_protocol() or "",
    }
    der = None
    try:
        der = ssock.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError, ValueError):
        der = None
    certificate = (tlscheck.inspect_certificate(
        der, expected_host=expected_host, now=now) if der else None)
    return tlscheck.finalize_tls(info, certificate, ())


def _probe_weak_protocols(ip: str, port: int, hostname: str = "",
                          timeout: float = 2.0, limiter=None,
                          negotiated: str = "",
                          prepare=None) -> List[str]:
    """Return weak protocol labels negotiated or accepted by the server.

    ``prepare(sock, timeout)`` optionally runs a read-only STARTTLS or
    SSLRequest exchange before the TLS handshake; it returns True when the
    connection is ready for TLS.
    """
    weak: List[str] = []
    canonical = tlscheck.canonical_weak_protocol(negotiated)
    if canonical:
        weak.append(canonical)
        return weak
    sock = None
    ssock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        if prepare is not None and not prepare(sock, timeout):
            return weak
        ssock = _tls_wrap(sock, hostname or "", timeout, legacy=True)
        canonical = tlscheck.canonical_weak_protocol(ssock.version() or "")
        if canonical:
            weak.append(canonical)
    except (ssl.SSLError, OSError, ValueError, TimeoutError):
        pass
    finally:
        _close(ssock)
        _close(sock)
    return weak


def _starttls_tls_info(sock, hostname: str, timeout: float,
                       expected_host: str) -> Optional[Dict[str, Any]]:
    """Wrap an already negotiated socket with TLS and inspect the cert."""
    ssock = None
    try:
        ssock = _tls_wrap(sock, hostname or "", timeout)
        return _tls_info(ssock, expected_host=expected_host)
    except (ssl.SSLError, OSError, ValueError, TimeoutError):
        return None
    finally:
        _close(ssock)


def _finalize_starttls(tls: Optional[Dict[str, Any]], ip: str, port: int,
                       hostname: str, timeout: float, limiter,
                       prepare) -> Optional[Dict[str, Any]]:
    if tls is None:
        return None
    weak = _probe_weak_protocols(
        ip, port, hostname, timeout, limiter, tls.get("version", ""),
        prepare=prepare)
    return tlscheck.finalize_tls(tls, None, weak)


def _tls_label(tls: Dict[str, Any]) -> str:
    parts = [tls.get("version") or "", tls.get("cipher") or ""]
    text = " / ".join(part for part in parts if part)
    return text or "TLS"


def _tls_only_service(tls: Dict[str, Any]) -> ServiceInfo:
    reason = (f"TLS handshake succeeded ({_tls_label(tls)}); "
              "no HTTP response")
    return ServiceInfo(
        name="tls",
        product="",
        version="",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_NONE,
        reason=reason,
        evidence=f"TLS handshake: {_tls_label(tls)}",
        tls=dict(tls),
        details={},
    )


def probe_tls(ip: str, port: int, hostname: str = "", timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    expected_host = hostname or ip
    sock = None
    tls: Optional[Dict[str, Any]] = None
    raw = b""
    try:
        sock = _connect(ip, port, timeout, limiter)
        try:
            ssock = _tls_wrap(sock, hostname or "", timeout)
        except (ssl.SSLError, OSError, ValueError, TimeoutError):
            return None
        try:
            tls = _tls_info(ssock, expected_host=expected_host)
            try:
                ssock.sendall(_http_request(_host_header(hostname, ip),
                                            path="/", method="GET"))
                raw = _read_http_full(ssock)
            except (OSError, ssl.SSLError, TimeoutError):
                raw = b""
        finally:
            _close(ssock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if tls is None:
        return None
    weak = _probe_weak_protocols(ip, port, hostname, timeout, limiter,
                                 tls.get("version", ""))
    tls = tlscheck.finalize_tls(tls, None, weak)
    obs = parse_http_response(raw)
    if obs is not None:
        info = service_from_http(obs, name="https", tls=tls, body=raw)
        info.reason = (f"TLS handshake succeeded ({_tls_label(tls)}); "
                       + info.reason)
        info.evidence = f"TLS: {_tls_label(tls)}\n" + info.evidence
        return info
    return _tls_only_service(tls)


# --------------------------------------------------------------------------- #
# SSH and generic banner
# --------------------------------------------------------------------------- #
_SSH_RE = re.compile(
    r"^SSH-(?P<protocol>\d+\.\d+)-(?P<software>\S+)"
    r"(?:\s+(?P<comment>.*))?$"
)


def split_ssh_software(token: str):
    """Split ``OpenSSH_8.9p1`` or ``dropbear_2022.83`` into product/version."""
    text = str(token or "").strip()
    if not text:
        return "", ""
    if text.lower().startswith("openssh_"):
        return "OpenSSH", text.split("_", 1)[1]
    match = re.match(
        r"^(?P<product>[A-Za-z][A-Za-z0-9+.-]*?)[_-]"
        r"(?P<version>\d[^\s]*)$",
        text,
    )
    if match:
        return match.group("product"), match.group("version")
    return text, ""


def parse_ssh_banner(banner) -> Optional[ServiceInfo]:
    if isinstance(banner, bytes):
        text = banner.decode("ascii", errors="replace")
    else:
        text = str(banner or "")
    line = ""
    for candidate in text.splitlines():
        if candidate.lstrip().startswith("SSH-"):
            line = candidate.strip()
            break
    if not line:
        return None
    match = _SSH_RE.match(line)
    if not match:
        return ServiceInfo(
            name="ssh",
            confidence=CONFIDENCE_MEDIUM,
            version_confidence=CONFIDENCE_NONE,
            reason=("SSH banner prefix read, but the identification string "
                    "is incomplete"),
            evidence=line[:240],
        )
    protocol = match.group("protocol")
    software = match.group("software")
    comment = (match.group("comment") or "").strip()
    product, version = split_ssh_software(software)
    reason = f"SSH banner read (protocol {protocol}, software {software})"
    if comment:
        reason += f"; comment: {comment}"
    details: Dict[str, Any] = {"ssh_protocol": protocol, "software": software}
    if comment:
        details["comment"] = comment
    return ServiceInfo(
        name="ssh",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=line[:240],
        details=details,
    )


def probe_ssh(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        raw = _read_banner(sock, MAX_BANNER_BYTES)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_ssh_banner(raw)


def probe_banner(ip: str, port: int, timeout: float = 2.0,
                 limiter=None) -> Optional[ServiceInfo]:
    """Passive banner read for ports without a dedicated stage-1 probe."""
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        raw = _read_banner(sock, MAX_BANNER_BYTES)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if not raw:
        return None
    mysql = parse_mysql_greeting(raw)
    if mysql is not None:
        return mysql
    vnc = parse_vnc_banner(raw)
    if vnc is not None:
        return vnc
    ssh = parse_ssh_banner(raw)
    if ssh is not None:
        return ssh
    obs = parse_http_response(raw)
    if obs is not None:
        return service_from_http(obs, name="http")
    for parser in (parse_ftp_banner, parse_smtp_banner):
        banner = parser(raw, strict=True)
        if banner is not None:
            return banner
    for parser in (parse_telnet_banner, parse_pop3_banner, parse_imap_banner):
        banner = parser(raw)
        if banner is not None:
            return banner
    text = raw.decode("latin-1", errors="replace").strip()
    if not text:
        return None
    return ServiceInfo(
        name="",
        confidence=CONFIDENCE_LOW,
        version_confidence=CONFIDENCE_NONE,
        reason="banner read; protocol not recognised by stage 1",
        evidence=" ".join(text.split())[:240],
    )


# --------------------------------------------------------------------------- #
# MySQL / MariaDB
# --------------------------------------------------------------------------- #
def parse_mysql_greeting(data: bytes) -> Optional[ServiceInfo]:
    """Parse an unsolicited MySQL protocol-10 greeting (read-only)."""
    if not isinstance(data, (bytes, bytearray)):
        return None
    raw = bytes(data)
    if len(raw) < 5:
        return None
    length = int.from_bytes(raw[0:3], "little")
    if length < 1 or len(raw) < 4 + length:
        return None
    payload = raw[4:4 + length]
    protocol = payload[0]
    if protocol != 10:
        return None
    nul = payload.find(b"\x00", 1)
    if nul <= 1:
        return None
    version_bytes = payload[1:nul]
    if len(version_bytes) > 128:
        return None
    try:
        version_raw = version_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not re.match(r"^[0-9][0-9A-Za-z.+~_-]*$", version_raw):
        return None
    is_mariadb = "mariadb" in version_raw.lower()
    product = "MariaDB" if is_mariadb else "MySQL"
    work = version_raw
    if is_mariadb and work.startswith("5.5.5-"):
        rest = work[len("5.5.5-"):]
        if re.match(r"^\d+\.\d+", rest):
            work = rest
    version, suffix = _split_leading_version(work)
    base = nul + 1
    details: Dict[str, Any] = {
        "mysql_protocol": protocol,
        "mysql_version_raw": version_raw,
    }
    evidence = (f"{product} greeting: protocol {protocol}, "
                f"server version {version_raw}")
    if len(payload) >= base + 21:
        cap_low = struct.unpack_from("<H", payload, base + 13)[0]
        charset = payload[base + 15]
        cap_high = struct.unpack_from("<H", payload, base + 18)[0]
        auth_len = payload[base + 20]
        details["mysql_capabilities"] = f"0x{((cap_high << 16) | cap_low):08X}"
        details["mysql_charset"] = charset
        part2_len = max(13, max(0, auth_len - 8))
        plugin_off = base + 31 + part2_len
        if plugin_off < len(payload):
            end = payload.find(b"\x00", plugin_off)
            if end > plugin_off:
                plugin_bytes = payload[plugin_off:end]
                if len(plugin_bytes) <= 64:
                    try:
                        plugin = plugin_bytes.decode("ascii")
                    except UnicodeDecodeError:
                        plugin = ""
                    if plugin and re.match(r"^[A-Za-z0-9_]+$", plugin):
                        details["mysql_auth_plugin"] = plugin
                        evidence += f", auth plugin {plugin}"
    if suffix:
        details["comment"] = suffix
    version_confidence = CONFIDENCE_HIGH if version else CONFIDENCE_NONE
    return ServiceInfo(
        name="mysql",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=version_confidence,
        reason=(f"{product} protocol {protocol} greeting read "
                f"(server version {version_raw}); no login attempted"),
        evidence=evidence[:240],
        details=details,
    )


def probe_mysql(ip: str, port: int, timeout: float = 2.0,
                limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        head = _recv_exact(sock, 4)
        if len(head) < 4:
            return None
        length = int.from_bytes(head[0:3], "little")
        if length < 1 or length > 4096:
            return None
        payload = _recv_exact(sock, length)
        if len(payload) < length:
            return None
        data = head + payload
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_mysql_greeting(data)


# --------------------------------------------------------------------------- #
# PostgreSQL
# --------------------------------------------------------------------------- #
POSTGRES_SSL_REQUEST = struct.pack("!II", 8, 80877103)


def parse_postgres_response(data: bytes, *,
                            tls: Optional[dict] = None) -> Optional[ServiceInfo]:
    if data not in (b"S", b"N"):
        return None
    ssl_supported = data == b"S"
    label = "S (SSL supported)" if ssl_supported else "N (SSL not supported)"
    tls_payload = dict(tls or {}) if ssl_supported else {}
    reason = ("PostgreSQL SSLRequest probe: server replied "
              f"{label}; server version is not disclosed without "
              "authentication and no login was attempted")
    evidence = f"PostgreSQL SSLRequest -> {data.decode('ascii')}"
    details: Dict[str, Any] = {"postgres_probe": "SSLRequest",
                                "postgres_ssl_supported": ssl_supported}
    if tls_payload:
        details["postgres_tls"] = True
        reason += (f"; TLS handshake succeeded ({_tls_label(tls_payload)}); "
                   "certificate checked")
        evidence = f"TLS: {_tls_label(tls_payload)}\n" + evidence
    elif ssl_supported:
        details["postgres_tls"] = False
    return ServiceInfo(
        name="postgresql",
        product="PostgreSQL",
        version="",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_NONE,
        reason=reason,
        evidence=evidence,
        tls=tls_payload,
        details=details,
    )


def _postgres_sslrequest_ready(sock, timeout: float) -> bool:
    """Send SSLRequest on a new connection; True when the reply is S."""
    try:
        sock.settimeout(timeout)
        sock.sendall(POSTGRES_SSL_REQUEST)
        return sock.recv(1) == b"S"
    except (OSError, ssl.SSLError, TimeoutError):
        return False


def probe_postgres(ip: str, port: int, hostname: str = "",
                   timeout: float = 2.0, limiter=None) -> Optional[ServiceInfo]:
    sock = None
    tls: Optional[Dict[str, Any]] = None
    data = b""
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(POSTGRES_SSL_REQUEST)
        sock.settimeout(timeout)
        data = sock.recv(16)
        if data not in (b"S", b"N"):
            return None
        # A real PostgreSQL reply is exactly one byte. Reject banner-style
        # services whose first byte happens to be S (for example SSH).
        sock.settimeout(max(0.05, min(0.15, float(timeout) * 0.25)))
        try:
            extra = sock.recv(1)
        except (socket.timeout, TimeoutError):
            extra = b""
        if extra:
            return None
        if data == b"S":
            tls = _starttls_tls_info(
                sock, hostname, timeout, hostname or ip)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    tls = _finalize_starttls(tls, ip, port, hostname, timeout, limiter,
                             _postgres_sslrequest_ready)
    return parse_postgres_response(data, tls=tls)


# --------------------------------------------------------------------------- #
# Redis
# --------------------------------------------------------------------------- #
def build_redis_info_command(section: str = "server") -> bytes:
    """RESP command for read-only INFO; no auth or write command."""
    data = str(section or "server").encode("ascii", errors="ignore")
    return (b"*2\r\n$4\r\nINFO\r\n$" + str(len(data)).encode("ascii")
            + b"\r\n" + data + b"\r\n")


def parse_redis_response(raw: bytes) -> Optional[ServiceInfo]:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    text = bytes(raw).decode("latin-1", errors="replace")
    if text.startswith("-"):
        first = text.splitlines()[0].strip()
        upper = first.upper()
        auth_required = ("NOAUTH" in upper
                         or "AUTHENTICATION REQUIRED" in upper)
        protected = "PROTECTED MODE" in upper
        if (auth_required or protected or "NOPERM" in upper
                or upper.startswith("-DENIED REDIS")):
            return ServiceInfo(
                name="redis",
                product="Redis",
                confidence=CONFIDENCE_HIGH,
                version_confidence=CONFIDENCE_NONE,
                reason=("Redis INFO server was rejected: "
                        f"{first[:160]}; no login attempted"),
                evidence=first[:240],
                details={"redis_probe": "INFO server",
                         "redis_auth_required": auth_required,
                         "redis_protected_mode": protected},
            )
        return None
    if not text.startswith("$"):
        return None
    first, _, rest = text.partition("\r\n")
    try:
        length = int(first[1:].strip())
    except ValueError:
        return None
    if length < 0 or length > MAX_RESP_BYTES:
        return None
    body = rest[:length]
    info: Dict[str, str] = {}
    for line in body.replace("\r\n", "\n").split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key:
            info[key] = value.strip()
    version_raw = info.get("redis_version", "")
    version, suffix = _split_leading_version(version_raw)
    if not version:
        return ServiceInfo(
            name="redis",
            product="Redis",
            confidence=CONFIDENCE_MEDIUM,
            version_confidence=CONFIDENCE_NONE,
            reason=("Redis INFO server response read; redis_version was "
                    "not found"),
            evidence="Redis INFO server response (redis_version missing)",
            details={"redis_probe": "INFO server"},
        )
    details: Dict[str, Any] = {
        "redis_probe": "INFO server",
        "redis_version": version,
        "redis_version_raw": version_raw,
    }
    mode = info.get("redis_mode")
    if mode:
        details["redis_mode"] = mode
    if suffix:
        details["comment"] = suffix
    evidence = f"INFO server: redis_version={version_raw}"
    if mode:
        evidence += f", redis_mode={mode}"
    return ServiceInfo(
        name="redis",
        product="Redis",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason=("Redis INFO server response read "
                f"(redis_version {version_raw}); no login or write command"),
        evidence=evidence[:240],
        details=details,
    )


def probe_redis(ip: str, port: int, timeout: float = 2.0,
                limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_redis_info_command("server"))
        line = _recv_line(sock, 256)
        if not line:
            return None
        raw = line
        if line.startswith(b"$"):
            try:
                length = int(line[1:].strip())
            except ValueError:
                length = -1
            if 0 <= length <= MAX_RESP_BYTES:
                raw = line + _recv_exact(sock, length + 2)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_redis_response(raw)


# --------------------------------------------------------------------------- #
# MongoDB
# --------------------------------------------------------------------------- #
def _bson_cstring(value: str) -> bytes:
    return str(value).encode("utf-8") + b"\x00"


def build_bson_document(fields: Dict[str, Any]) -> bytes:
    """Minimal BSON encoder for simple BSON documents."""
    elements = []
    for key, value in fields.items():
        if isinstance(value, bool):
            elements.append(b"\x08" + _bson_cstring(key)
                            + (b"\x01" if value else b"\x00"))
        elif isinstance(value, int):
            elements.append(b"\x10" + _bson_cstring(key)
                            + struct.pack("<i", value))
        elif isinstance(value, float):
            elements.append(b"\x01" + _bson_cstring(key)
                            + struct.pack("<d", value))
        elif isinstance(value, str):
            raw = value.encode("utf-8")
            elements.append(b"\x02" + _bson_cstring(key)
                            + struct.pack("<i", len(raw) + 1)
                            + raw + b"\x00")
        elif value is None:
            elements.append(b"\x0A" + _bson_cstring(key))
        elif isinstance(value, dict):
            elements.append(b"\x03" + _bson_cstring(key)
                            + build_bson_document(value))
        elif isinstance(value, (list, tuple)):
            elements.append(b"\x04" + _bson_cstring(key)
                            + build_bson_document(
                                {str(i): item
                                 for i, item in enumerate(value)}))
        else:
            raise TypeError(f"unsupported BSON value for {key!r}")
    body = b"".join(elements) + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def build_mongodb_buildinfo(request_id: int = 1) -> bytes:
    """OP_MSG buildInfo command; read-only and no authentication."""
    doc = build_bson_document({"buildInfo": 1, "$db": "admin"})
    body = struct.pack("<i", 0) + b"\x00" + doc
    header = struct.pack("<iiii", 16 + len(body), request_id, 0, 2013)
    return header + body


def _bson_cstring_at(data: bytes, offset: int):
    end = data.find(b"\x00", offset)
    if end == -1:
        return None
    return data[offset:end].decode("utf-8", errors="replace"), end + 1


def parse_bson_document(data: bytes, offset: int = 0) -> Optional[Dict[str, Any]]:
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None
    raw = bytes(data)
    if offset < 0 or offset + 5 > len(raw):
        return None
    size = struct.unpack_from("<i", raw, offset)[0]
    if size < 5 or offset + size > len(raw):
        return None
    end = offset + size - 1
    if raw[end] != 0:
        return None
    pos = offset + 4
    result: Dict[str, Any] = {}
    while pos < end:
        etype = raw[pos]
        pos += 1
        item = _bson_cstring_at(raw, pos)
        if item is None:
            return None
        key, pos = item
        if etype == 0x01:
            if pos + 8 > end:
                return None
            result[key] = struct.unpack_from("<d", raw, pos)[0]
            pos += 8
        elif etype == 0x02:
            if pos + 4 > end:
                return None
            slen = struct.unpack_from("<i", raw, pos)[0]
            pos += 4
            if slen < 1 or pos + slen > end:
                return None
            result[key] = raw[pos:pos + slen - 1].decode(
                "utf-8", errors="replace")
            pos += slen
        elif etype in (0x03, 0x04):
            if pos + 4 > end:
                return None
            dlen = struct.unpack_from("<i", raw, pos)[0]
            if dlen < 5 or pos + dlen > end:
                return None
            pos += dlen
        elif etype == 0x05:
            if pos + 5 > end:
                return None
            blen = struct.unpack_from("<i", raw, pos)[0]
            pos += 5
            if blen < 0 or pos + blen > end:
                return None
            pos += blen
        elif etype == 0x07:
            if pos + 12 > end:
                return None
            pos += 12
        elif etype == 0x08:
            if pos + 1 > end:
                return None
            result[key] = bool(raw[pos])
            pos += 1
        elif etype in (0x09, 0x11, 0x12):
            if pos + 8 > end:
                return None
            pos += 8
        elif etype == 0x0A:
            result[key] = None
        elif etype == 0x10:
            if pos + 4 > end:
                return None
            result[key] = struct.unpack_from("<i", raw, pos)[0]
            pos += 4
        elif etype == 0x13:
            if pos + 16 > end:
                return None
            pos += 16
        elif etype in (0x06, 0xFF, 0x7F):
            pass
        elif etype == 0x0B:
            for _ in range(2):
                part = _bson_cstring_at(raw, pos)
                if part is None:
                    return None
                _, pos = part
        elif etype in (0x0D, 0x0E):
            if pos + 4 > end:
                return None
            slen = struct.unpack_from("<i", raw, pos)[0]
            pos += 4
            if slen < 1 or pos + slen > end:
                return None
            pos += slen
        elif etype == 0x0F:
            if pos + 4 > end:
                return None
            total = struct.unpack_from("<i", raw, pos)[0]
            if total < 4 or pos + total > end:
                return None
            pos += total
        else:
            return None
        if pos > end:
            return None
    if pos != end:
        return None
    return result


def parse_mongodb_response(data: bytes) -> Optional[ServiceInfo]:
    if not isinstance(data, (bytes, bytearray)) or len(data) < 21:
        return None
    raw = bytes(data)
    length, _request_id, _response_to, opcode = struct.unpack_from(
        "<iiii", raw, 0)
    if length < 21 or length > len(raw):
        return None
    body = raw[16:length]
    if opcode == 2013:
        if len(body) < 5 or body[4] != 0:
            return None
        doc = parse_bson_document(body, 5)
        wire = "OP_MSG"
    elif opcode == 1:
        if len(body) < 20:
            return None
        number_returned = struct.unpack_from("<i", body, 16)[0]
        if number_returned < 1:
            return None
        doc = parse_bson_document(body, 20)
        wire = "OP_REPLY"
    else:
        return None
    if not isinstance(doc, dict):
        return None
    if "ok" not in doc and "errmsg" not in doc and "version" not in doc:
        return None
    ok_raw = doc.get("ok")
    if isinstance(ok_raw, bool):
        ok = ok_raw
    else:
        try:
            ok = bool(float(ok_raw))
        except (TypeError, ValueError):
            ok = False
    version_raw = (doc.get("version")
                   if isinstance(doc.get("version"), str) else "")
    errmsg = str(doc.get("errmsg") or "").strip()
    code = doc.get("code")
    if not ok:
        detail = errmsg or f"error code {code}"
        auth_required = bool(code == 13
                             or "authentication" in detail.lower()
                             or "unauthorized" in detail.lower())
        reason = "MongoDB buildInfo was rejected"
        if auth_required:
            reason += " (authentication required; no login attempted)"
        reason += f": {detail[:160]}"
        return ServiceInfo(
            name="mongodb",
            product="MongoDB",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=reason,
            evidence=(f"MongoDB {wire} buildInfo -> ok=0, code={code}, "
                      f"errmsg={detail[:160]}")[:240],
            details={
                "mongodb_wire": wire,
                "mongodb_auth_required": auth_required,
                "mongodb_error_code": code if isinstance(code, int) else None,
                "mongodb_error": detail[:200],
            },
        )
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    if not version:
        return ServiceInfo(
            name="mongodb",
            product="MongoDB",
            confidence=CONFIDENCE_MEDIUM,
            version_confidence=CONFIDENCE_NONE,
            reason="MongoDB buildInfo response read; version field missing",
            evidence=f"MongoDB {wire} buildInfo -> ok=1",
            details={"mongodb_wire": wire},
        )
    details: Dict[str, Any] = {
        "mongodb_wire": wire,
        "mongodb_version_raw": version_raw,
    }
    if suffix:
        details["comment"] = suffix
    return ServiceInfo(
        name="mongodb",
        product="MongoDB",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason=f"MongoDB buildInfo response read (version {version_raw})",
        evidence=f"MongoDB {wire} buildInfo -> version={version_raw}",
        details=details,
    )


def probe_mongodb(ip: str, port: int, timeout: float = 2.0,
                  limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_mongodb_buildinfo())
        head = _recv_exact(sock, 16)
        if len(head) < 16:
            return None
        length = struct.unpack_from("<i", head, 0)[0]
        if length < 21 or length > MAX_MONGODB_BYTES:
            return None
        body = _recv_exact(sock, length - 16)
        if len(body) < length - 16:
            return None
        data = head + body
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_mongodb_response(data)


# --------------------------------------------------------------------------- #
# VNC (RFB)
# --------------------------------------------------------------------------- #
_VNC_RFB_RE = re.compile(rb"^RFB\s+(\d{3})\.(\d{3})[ \t]*\r?\n")


def parse_vnc_banner(raw) -> Optional[ServiceInfo]:
    if isinstance(raw, bytes):
        data = raw
    else:
        data = str(raw or "").encode("latin-1", errors="replace")
    match = _VNC_RFB_RE.match(data)
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    if major != 3:
        return None
    known = (major, minor) in ((3, 3), (3, 5), (3, 7), (3, 8))
    proto = f"{major}.{minor}"
    banner = f"RFB {major:03d}.{minor:03d}"
    return ServiceInfo(
        name="vnc",
        product="",
        version=f"RFB {proto}",
        confidence=CONFIDENCE_HIGH if known else CONFIDENCE_MEDIUM,
        version_confidence=CONFIDENCE_NONE,
        reason=(f"VNC RFB banner read (protocol {proto}); server software "
                "and version are not disclosed by the RFB banner"),
        evidence=banner,
        details={"vnc_probe": "banner", "vnc_rfb_version": proto,
                 "vnc_rfb_banner": banner, "vnc_protocol_known": known},
    )


def probe_vnc(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        raw = _read_banner(sock, 64)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_vnc_banner(raw)


# --------------------------------------------------------------------------- #
# Common TCP service banners and handshakes
# --------------------------------------------------------------------------- #
_GREETING_220_RE = re.compile(r"^220(?:[ -]|$)")


def _banner_text(raw) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("latin-1", errors="replace")
    return str(raw or "")


def _banner_lines(raw) -> list:
    text = _banner_text(raw)
    return [" ".join(line.split()) for line in text.splitlines() if line.strip()]


def _banner_comment(text: str, limit: int = 60) -> str:
    """Extract a parenthesized note or a short trailing suffix."""
    text = str(text or "")
    match = re.search(r"\(([^()]{1,60})\)", text)
    if match:
        return " ".join(match.group(1).split())[:limit]
    cleaned = " ".join(text.split())[:limit].strip(" ;,-")
    low = cleaned.lower().strip(" .")
    if low in ("", "ready", "server ready", "service ready", "esmtp"):
        return ""
    return cleaned


# --------------------------------------------------------------------------- #
# FTP
# --------------------------------------------------------------------------- #
def parse_ftp_banner(raw, *, strict: bool = False) -> Optional[ServiceInfo]:
    """Parse a passive FTP 220 greeting; no login or command is sent."""
    lines = _banner_lines(raw)
    if not lines:
        return None
    first = lines[0]
    if not _GREETING_220_RE.match(first):
        return None
    lower = " ".join(lines[:4]).lower()
    if any(marker in lower for marker in
           ("smtp", "esmtp", "postfix", "exim", "sendmail", "exchange")):
        return None
    markers = ("ftp", "vsftpd", "proftpd", "pure-ftpd", "filezilla")
    if strict and not any(marker in lower for marker in markers):
        return None
    product = ""
    version_raw = ""
    comment = ""
    match = re.search(r"vsftpd[\s(/]*v?(\d+(?:\.\d+)+)", first, re.I)
    if match:
        product = "vsftpd"
        version_raw = match.group(1)
    elif re.search(r"\bvsftpd\b", first, re.I):
        product = "vsftpd"
    if not product:
        match = re.search(r"\bProFTPD\s+v?(\d+(?:\.\d+)*)", first, re.I)
        if match:
            product = "ProFTPD"
            version_raw = match.group(1)
            comment = _banner_comment(first[match.end():])
        else:
            match = re.search(r"\bProFTPD\b", first, re.I)
            if match:
                product = "ProFTPD"
                comment = _banner_comment(first[match.end():])
    if not product:
        match = re.search(r"\bPure-FTPd(?:\s+v?(\d+(?:\.\d+)*))?",
                          first, re.I)
        if match:
            product = "Pure-FTPd"
            version_raw = match.group(1) or ""
    if not product:
        match = re.search(
            r"\bFileZilla Server(?:\s+v?(\d+(?:\.\d+)+))?", first, re.I)
        if match:
            product = "FileZilla Server"
            version_raw = match.group(1) or ""
    if not product and re.search(r"\bMicrosoft FTP Service\b", first, re.I):
        product = "Microsoft FTP Service"
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    details: Dict[str, Any] = {"ftp_probe": "banner"}
    if version_raw:
        details["ftp_version_raw"] = version_raw
    note = comment or suffix
    if note:
        details["comment"] = note
    label = " ".join(part for part in (product, version or version_raw) if part)
    reason = "FTP 220 greeting read"
    if label:
        reason += f" ({label})"
    reason += "; no login attempted"
    return ServiceInfo(
        name="ftp",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=first[:240],
        details=details,
    )


def probe_ftp(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        raw = _read_banner(sock, MAX_BANNER_BYTES)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_ftp_banner(raw)


# --------------------------------------------------------------------------- #
# SMTP
# --------------------------------------------------------------------------- #
def parse_smtp_banner(raw, *, strict: bool = False) -> Optional[ServiceInfo]:
    """Parse a passive SMTP 220 greeting; no EHLO, login or mail is sent."""
    lines = _banner_lines(raw)
    if not lines:
        return None
    first = lines[0]
    if not _GREETING_220_RE.match(first):
        return None
    lower = " ".join(lines[:4]).lower()
    if "ftp" in lower and "smtp" not in lower and "esmtp" not in lower:
        return None
    if strict and "smtp" not in lower and "esmtp" not in lower:
        return None
    product = ""
    version_raw = ""
    comment = ""
    extra: Dict[str, Any] = {}
    match = re.search(r"\bPostfix(?:\s+v?(\d+(?:\.\d+)+))?", first, re.I)
    if match:
        product = "Postfix"
        version_raw = match.group(1) or ""
        comment = _banner_comment(first[match.end():])
    else:
        match = re.search(r"\bExim\s+v?(\d+(?:\.\d+)+)", first, re.I)
        if match:
            product = "Exim"
            version_raw = match.group(1)
            comment = _banner_comment(first[match.end():])
        else:
            match = re.search(r"\bSendmail\s+v?(\d+(?:\.\d+)+)",
                              first, re.I)
            if match:
                product = "Sendmail"
                version_raw = match.group(1)
            else:
                match = re.search(
                    r"\bOpenSMTPD(?:\s+v?(\d+(?:\.\d+)+))?", first, re.I)
                if match:
                    product = "OpenSMTPD"
                    version_raw = match.group(1) or ""
                elif "microsoft esmtp" in lower:
                    product = "Microsoft ESMTP"
                    win = re.search(r"Version:\s*([0-9][0-9.]*)", first,
                                    re.I)
                    if win:
                        extra["smtp_windows_version"] = win.group(1)
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    details: Dict[str, Any] = {"smtp_probe": "banner"}
    details.update(extra)
    if version_raw:
        details["smtp_version_raw"] = version_raw
    note = comment or suffix
    if note:
        details["comment"] = note
    label = " ".join(part for part in (product, version or version_raw) if part)
    reason = "SMTP 220 greeting read"
    if label:
        reason += f" ({label})"
    reason += "; no EHLO, login or mail command sent"
    return ServiceInfo(
        name="smtp",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=first[:240],
        details=details,
    )


_SMTP_EHLO = b"EHLO xhackguard.local\r\n"
_SMTP_STARTTLS = b"STARTTLS\r\n"


def _read_smtp_reply(sock, max_lines: int = 32) -> str:
    """Read one (possibly multiline) SMTP reply."""
    lines: List[str] = []
    for _ in range(max_lines):
        raw = _recv_line(sock, 512)
        if not raw:
            break
        text = raw.decode("latin-1", errors="replace").strip("\r\n")
        lines.append(text)
        if len(text) < 4 or text[3] != "-":
            break
    return "\n".join(lines)


def _smtp_starttls_ready(sock, timeout: float) -> bool:
    """Run banner, EHLO and STARTTLS on a new connection; True when ready."""
    try:
        sock.settimeout(timeout)
        banner = _read_smtp_reply(sock)
        if not banner.startswith("220"):
            return False
        sock.sendall(_SMTP_EHLO)
        reply = _read_smtp_reply(sock).upper()
        if not reply.startswith("250") or "STARTTLS" not in reply:
            return False
        sock.sendall(_SMTP_STARTTLS)
        return _read_smtp_reply(sock).upper().startswith("220")
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return False


def probe_smtp(ip: str, port: int, timeout: float = 2.0,
               limiter=None, hostname: str = "") -> Optional[ServiceInfo]:
    sock = None
    info: Optional[ServiceInfo] = None
    tls: Optional[Dict[str, Any]] = None
    advertised = False
    try:
        sock = _connect(ip, port, timeout, limiter)
        text = _read_smtp_reply(sock)
        info = parse_smtp_banner(text.encode("latin-1", errors="replace"))
        if info is None:
            return None
        try:
            sock.sendall(_SMTP_EHLO)
            reply = _read_smtp_reply(sock).upper()
            if reply.startswith("250") and "STARTTLS" in reply:
                advertised = True
                sock.sendall(_SMTP_STARTTLS)
                reply = _read_smtp_reply(sock)
                if reply.upper().startswith("220"):
                    tls = _starttls_tls_info(
                        sock, hostname, timeout, hostname or ip)
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            tls = None
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if info is None:
        return None
    info.details["smtp_starttls"] = tls is not None
    info.details["smtp_starttls_advertised"] = bool(advertised)
    info.reason = info.reason.replace(
        "; no EHLO, login or mail command sent",
        "; EHLO/STARTTLS check only, no login or mail command sent")
    tls = _finalize_starttls(tls, ip, port, hostname, timeout, limiter,
                             _smtp_starttls_ready)
    if tls is not None:
        info.tls = tls
        info.details["smtp_starttls"] = True
        info.reason += (
            f"; STARTTLS handshake succeeded ({_tls_label(tls)}); "
            "certificate checked")
        info.evidence = f"STARTTLS: {_tls_label(tls)}\n" + info.evidence
    return info


# --------------------------------------------------------------------------- #
# Telnet
# --------------------------------------------------------------------------- #
_TELNET_IAC = 0xFF
_TELNET_COMMANDS = frozenset({0xFA, 0xFB, 0xFC, 0xFD, 0xFE})
_TELNET_CMD_NAMES = {
    0xFA: "SB",
    0xFB: "WILL",
    0xFC: "WONT",
    0xFD: "DO",
    0xFE: "DONT",
}


def parse_telnet_banner(raw) -> Optional[ServiceInfo]:
    """Detect Telnet IAC option negotiation; no input is sent."""
    if isinstance(raw, str):
        data = raw.encode("latin-1", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        return None
    if len(data) < 2:
        return None
    window = data[:64]
    count = 0
    first_cmd = 0
    for index in range(len(window) - 1):
        if (window[index] == _TELNET_IAC
                and window[index + 1] in _TELNET_COMMANDS):
            count += 1
            if not first_cmd:
                first_cmd = window[index + 1]
    if not count:
        return None
    cmd_name = _TELNET_CMD_NAMES.get(first_cmd, f"0x{first_cmd:02X}")
    return ServiceInfo(
        name="telnet",
        product="",
        version="",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_NONE,
        reason=("Telnet IAC option negotiation read (first command "
                f"{cmd_name}); no login attempted"),
        evidence=(f"Telnet IAC negotiation: {count} option command(s), "
                  f"first {cmd_name}")[:240],
        details={"telnet_probe": "IAC", "telnet_iac_commands": count,
                 "telnet_first_iac": cmd_name},
    )


def probe_telnet(ip: str, port: int, timeout: float = 2.0,
                 limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.settimeout(min(float(timeout), 1.0))
        try:
            raw = sock.recv(256)
        except (socket.timeout, TimeoutError):
            raw = b""
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_telnet_banner(raw)


# --------------------------------------------------------------------------- #
# DNS (version.bind CH TXT over TCP)
# --------------------------------------------------------------------------- #
_DNS_ID = 0x5847
_DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def build_dns_version_query(request_id: int = _DNS_ID) -> bytes:
    """DNS TXT query for version.bind (CHAOS); read-only and no login."""
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in ("version", "bind")) + b"\x00"
    question = labels + struct.pack(">HH", 16, 3)
    message = (struct.pack(">HHHHHH", request_id, 0, 1, 0, 0, 0)
               + question)
    return struct.pack(">H", len(message)) + message


def _dns_name(data: bytes, offset: int):
    labels = []
    pos = offset
    end = offset
    jumped = False
    for _ in range(32):
        if pos >= len(data):
            return None, None
        length = data[pos]
        if length == 0:
            if not jumped:
                end = pos + 1
            return ".".join(labels), end
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                return None, None
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                end = pos + 2
            pos = pointer
            jumped = True
            continue
        if length & 0xC0:
            return None, None
        pos += 1
        if pos + length > len(data):
            return None, None
        labels.append(data[pos:pos + length].decode(
            "ascii", errors="replace"))
        pos += length
    return None, None


def _dns_skip_name(data: bytes, offset: int) -> Optional[int]:
    pos = offset
    for _ in range(32):
        if pos >= len(data):
            return None
        length = data[pos]
        if length == 0:
            return pos + 1
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                return None
            return pos + 2
        if length & 0xC0:
            return None
        pos += 1 + length
        if pos > len(data):
            return None
    return None


def _dns_txt_value(rdata: bytes) -> str:
    parts = []
    pos = 0
    while pos < len(rdata):
        length = rdata[pos]
        pos += 1
        if length == 0 or pos + length > len(rdata):
            break
        parts.append(rdata[pos:pos + length].decode(
            "latin-1", errors="replace"))
        pos += length
    return "".join(parts)


def _classify_dns_version(text: str):
    clean = " ".join(str(text or "").split())
    lower = clean.lower()
    if lower.startswith("dnsmasq"):
        rest = clean[len("dnsmasq"):].lstrip(" -_")
        version, suffix = _split_leading_version(rest)
        return "dnsmasq", version, suffix
    if lower.startswith("unbound"):
        rest = clean[len("unbound"):].lstrip(" -_")
        version, suffix = _split_leading_version(rest)
        return "Unbound", version, suffix
    if lower.startswith("bind"):
        rest = clean[len("bind"):].lstrip(" -_")
        version, suffix = _split_leading_version(rest)
        return "BIND", version, suffix
    if re.match(r"^\d+(?:\.\d+){1,2}", clean):
        version, suffix = _split_leading_version(clean)
        return "BIND", version, suffix
    if "microsoft" in lower:
        return "Microsoft DNS", "", ""
    return "", "", ""


def parse_dns_response(data: bytes) -> Optional[ServiceInfo]:
    """Parse a DNS response to the version.bind CH TXT query."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 12:
        return None
    raw = bytes(data)
    (ident, flags, qdcount, ancount, _ns, _ar) = struct.unpack_from(
        ">HHHHHH", raw, 0)
    if ident != _DNS_ID or not (flags & 0x8000):
        return None
    if ((flags >> 11) & 0x0F) != 0 or qdcount != 1:
        return None
    name, pos = _dns_name(raw, 12)
    if name is None or pos is None or pos + 4 > len(raw):
        return None
    qtype, qclass = struct.unpack_from(">HH", raw, pos)
    pos += 4
    if name.strip(".").lower() != "version.bind" or qtype != 16 \
            or qclass != 3:
        return None
    rcode = flags & 0x0F
    txt_values = []
    for _ in range(min(ancount, 32)):
        skip = _dns_skip_name(raw, pos)
        if skip is None or skip + 10 > len(raw):
            break
        pos = skip
        rtype, rclass, _ttl, rdlen = struct.unpack_from(">HHIH", raw, pos)
        pos += 10
        if pos + rdlen > len(raw):
            break
        rdata = raw[pos:pos + rdlen]
        pos += rdlen
        if rtype == 16 and rclass == 3:
            value = _dns_txt_value(rdata)
            if value:
                txt_values.append(value)
    rcode_name = _DNS_RCODES.get(rcode, f"RCODE{rcode}")
    details: Dict[str, Any] = {
        "dns_probe": "version.bind CH TXT",
        "dns_rcode": rcode,
        "dns_rcode_name": rcode_name,
    }
    if not txt_values:
        reason = ("DNS response to version.bind CH TXT read "
                  f"(rcode {rcode_name}); no version disclosed")
        if rcode != 0:
            reason += "; query refused or not implemented"
        reason += "; no login attempted"
        return ServiceInfo(
            name="dns",
            product="",
            version="",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=reason,
            evidence=(f"DNS version.bind response: rcode {rcode_name}, "
                      "answers 0"),
            details=details,
        )
    version_text = " ".join(txt_values[0].split())[:200]
    details["dns_version_txt"] = version_text
    product, version, suffix = _classify_dns_version(version_text)
    if not product:
        return ServiceInfo(
            name="dns",
            product="",
            version="",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=("DNS version.bind TXT response read, but the server "
                    "product is not recognised; no login attempted"),
            evidence=f"DNS version.bind TXT: {version_text}"[:240],
            details=details,
        )
    if version:
        details["dns_version_raw"] = version_text
        if suffix:
            details["comment"] = suffix
    label = " ".join(part for part in (product, version) if part)
    return ServiceInfo(
        name="dns",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=(f"DNS version.bind CH TXT response read ({label}); "
                "no login attempted"),
        evidence=f"DNS version.bind TXT: {version_text}"[:240],
        details=details,
    )


def probe_dns(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_dns_version_query())
        head = _recv_exact(sock, 2)
        if len(head) < 2:
            return None
        length = struct.unpack(">H", head)[0]
        if length < 12 or length > MAX_DNS_BYTES:
            return None
        body = _recv_exact(sock, length)
        if len(body) < length:
            return None
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_dns_response(body)


# --------------------------------------------------------------------------- #
# POP3 and IMAP
# --------------------------------------------------------------------------- #
def parse_pop3_banner(raw) -> Optional[ServiceInfo]:
    """Parse a passive POP3 +OK greeting; no login is attempted."""
    lines = _banner_lines(raw)
    if not lines:
        return None
    first = lines[0]
    if not re.match(r"^\+OK(?:\s|$)", first, re.I):
        return None
    product = ""
    version_raw = ""
    comment = ""
    match = re.search(r"\bDovecot(?:\s+v?(\d+(?:\.\d+)+))?", first, re.I)
    if match:
        product = "Dovecot"
        version_raw = match.group(1) or ""
        comment = _banner_comment(first[match.end():])
    elif re.search(r"\bCourier\b", first, re.I):
        product = "Courier"
    elif re.search(r"\bMicrosoft Exchange\b", first, re.I):
        product = "Microsoft Exchange"
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    details: Dict[str, Any] = {"pop3_probe": "banner"}
    if version_raw:
        details["pop3_version_raw"] = version_raw
    note = comment or suffix
    if note:
        details["comment"] = note
    label = " ".join(part for part in (product, version or version_raw) if part)
    reason = "POP3 +OK greeting read"
    if label:
        reason += f" ({label})"
    reason += "; no login attempted"
    return ServiceInfo(
        name="pop3",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=first[:240],
        details=details,
    )


_POP3_CAPA = b"CAPA\r\n"
_POP3_STLS = b"STLS\r\n"


def _read_pop3_line(sock, limit: int = 512) -> str:
    return _recv_line(sock, limit).decode(
        "latin-1", errors="replace").strip("\r\n")


def _read_pop3_multiline(sock, max_lines: int = 64) -> List[str]:
    lines: List[str] = []
    for _ in range(max_lines):
        text = _read_pop3_line(sock)
        if not text or text == ".":
            break
        lines.append(text)
    return lines


def _pop3_starttls_ready(sock, timeout: float) -> bool:
    """Run greeting, CAPA and STLS on a new connection; True when ready."""
    try:
        sock.settimeout(timeout)
        banner = _read_banner(sock, MAX_BANNER_BYTES)
        if not banner.upper().startswith(b"+OK"):
            return False
        sock.sendall(_POP3_CAPA)
        if not _read_pop3_line(sock).upper().startswith("+OK"):
            return False
        caps = [line.strip().upper() for line in _read_pop3_multiline(sock)]
        if "STLS" not in caps:
            return False
        sock.sendall(_POP3_STLS)
        return _read_pop3_line(sock).upper().startswith("+OK")
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return False


def probe_pop3(ip: str, port: int, timeout: float = 2.0,
               limiter=None, hostname: str = "") -> Optional[ServiceInfo]:
    sock = None
    info: Optional[ServiceInfo] = None
    tls: Optional[Dict[str, Any]] = None
    advertised = False
    try:
        sock = _connect(ip, port, timeout, limiter)
        banner = _read_banner(sock, MAX_BANNER_BYTES)
        info = parse_pop3_banner(banner)
        if info is None:
            return None
        try:
            sock.sendall(_POP3_CAPA)
            first = _read_pop3_line(sock)
            if first.upper().startswith("+OK"):
                caps = [line.strip().upper()
                        for line in _read_pop3_multiline(sock)]
                if "STLS" in caps:
                    advertised = True
                    sock.sendall(_POP3_STLS)
                    reply = _read_pop3_line(sock)
                    if reply.upper().startswith("+OK"):
                        tls = _starttls_tls_info(
                            sock, hostname, timeout, hostname or ip)
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            tls = None
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if info is None:
        return None
    info.details["pop3_starttls"] = tls is not None
    info.details["pop3_starttls_advertised"] = bool(advertised)
    tls = _finalize_starttls(tls, ip, port, hostname, timeout, limiter,
                             _pop3_starttls_ready)
    if tls is not None:
        info.tls = tls
        info.details["pop3_starttls"] = True
        info.reason += (
            f"; STARTTLS handshake succeeded ({_tls_label(tls)}); "
            "certificate checked")
        info.evidence = f"STARTTLS: {_tls_label(tls)}\n" + info.evidence
    return info


def parse_imap_banner(raw) -> Optional[ServiceInfo]:
    """Parse a passive IMAP * OK greeting; no login is attempted."""
    lines = _banner_lines(raw)
    if not lines:
        return None
    first = lines[0]
    match = re.match(r"^\*\s+OK(?:\s|$|\[)", first, re.I)
    if not match:
        return None
    product = ""
    version_raw = ""
    comment = ""
    found = re.search(r"\bDovecot(?:\s+v?(\d+(?:\.\d+)+))?", first, re.I)
    if found:
        product = "Dovecot"
        version_raw = found.group(1) or ""
        comment = _banner_comment(first[found.end():])
    else:
        found = re.search(
            r"\bCyrus IMAP(?:4)?(?:\s+v?(\d+(?:\.\d+)*))?", first, re.I)
        if found:
            product = "Cyrus IMAP"
            version_raw = found.group(1) or ""
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    details: Dict[str, Any] = {"imap_probe": "banner"}
    if version_raw:
        details["imap_version_raw"] = version_raw
    note = comment or suffix
    if note:
        details["comment"] = note
    label = " ".join(part for part in (product, version or version_raw) if part)
    reason = "IMAP * OK greeting read"
    if label:
        reason += f" ({label})"
    reason += "; no login attempted"
    return ServiceInfo(
        name="imap",
        product=product,
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=first[:240],
        details=details,
    )


def _imap_command(sock, tag: str, command: str,
                  max_lines: int = 64) -> List[str]:
    """Send one tagged IMAP command and read until its tagged reply."""
    try:
        sock.sendall(f"{tag} {command}\r\n".encode("ascii"))
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return []
    lines: List[str] = []
    prefix = f"{tag.upper()} "
    for _ in range(max_lines):
        raw = _recv_line(sock, 1024)
        if not raw:
            break
        text = raw.decode("latin-1", errors="replace").strip("\r\n")
        lines.append(text)
        if text.upper().startswith(prefix):
            break
    return lines


def _imap_has_starttls(lines: List[str]) -> bool:
    for line in lines:
        upper = line.upper().replace("[", " ").replace("]", " ")
        if "STARTTLS" in upper.split():
            return True
    return False


def _imap_tagged_ok(lines: List[str], tag: str) -> bool:
    return bool(lines) and lines[-1].upper().startswith(f"{tag.upper()} OK")


def _imap_starttls_ready(sock, timeout: float) -> bool:
    """Run greeting, CAPABILITY and STARTTLS; True when ready for TLS."""
    try:
        sock.settimeout(timeout)
        banner = _read_banner(sock, MAX_BANNER_BYTES)
        if not banner.upper().startswith(b"* OK"):
            return False
        lines = _imap_command(sock, "a001", "CAPABILITY")
        if not _imap_tagged_ok(lines, "a001") or not _imap_has_starttls(lines):
            return False
        lines = _imap_command(sock, "a002", "STARTTLS")
        return _imap_tagged_ok(lines, "a002")
    except (OSError, ssl.SSLError, TimeoutError, ValueError):
        return False


def probe_imap(ip: str, port: int, timeout: float = 2.0,
               limiter=None, hostname: str = "") -> Optional[ServiceInfo]:
    sock = None
    info: Optional[ServiceInfo] = None
    tls: Optional[Dict[str, Any]] = None
    advertised = False
    try:
        sock = _connect(ip, port, timeout, limiter)
        banner = _read_banner(sock, MAX_BANNER_BYTES)
        info = parse_imap_banner(banner)
        if info is None:
            return None
        try:
            lines = _imap_command(sock, "a001", "CAPABILITY")
            if _imap_tagged_ok(lines, "a001") and _imap_has_starttls(lines):
                advertised = True
                lines = _imap_command(sock, "a002", "STARTTLS")
                if _imap_tagged_ok(lines, "a002"):
                    tls = _starttls_tls_info(
                        sock, hostname, timeout, hostname or ip)
        except (OSError, ssl.SSLError, TimeoutError, ValueError):
            tls = None
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if info is None:
        return None
    info.details["imap_starttls"] = tls is not None
    info.details["imap_starttls_advertised"] = bool(advertised)
    tls = _finalize_starttls(tls, ip, port, hostname, timeout, limiter,
                             _imap_starttls_ready)
    if tls is not None:
        info.tls = tls
        info.details["imap_starttls"] = True
        info.reason += (
            f"; STARTTLS handshake succeeded ({_tls_label(tls)}); "
            "certificate checked")
        info.evidence = f"STARTTLS: {_tls_label(tls)}\n" + info.evidence
    return info


# --------------------------------------------------------------------------- #
# Microsoft SQL Server (TDS PreLogin)
# --------------------------------------------------------------------------- #
_MSSQL_RELEASES = {
    (7, 0): "7.0",
    (8, 0): "2000",
    (9, 0): "2005",
    (10, 0): "2008",
    (11, 0): "2012",
    (12, 0): "2014",
    (13, 0): "2016",
    (14, 0): "2017",
    (15, 0): "2019",
    (16, 0): "2022",
    (17, 0): "2025",
}


def build_mssql_prelogin(major: int = 15, minor: int = 0,
                         build: int = 2000, subbuild: int = 0) -> bytes:
    """TDS PreLogin request; read-only and no Login7 is sent."""
    version = struct.pack(">BBHH", major, minor, build, subbuild)
    option_table = (
        b"\x00" + struct.pack(">HH", 11, 6)
        + b"\x01" + struct.pack(">HH", 17, 1)
        + b"\xFF"
    )
    payload = option_table + version + b"\x00"
    header = struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 1, 0)
    return header + payload


def parse_mssql_prelogin(data: bytes) -> Optional[ServiceInfo]:
    """Parse a TDS PreLogin response; no login is attempted."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 14:
        return None
    raw = bytes(data)
    if raw[0] not in (0x04, 0x12):
        return None
    length = struct.unpack_from(">H", raw, 2)[0]
    if length < 14 or length > len(raw):
        return None
    payload = raw[8:length]
    options: Dict[int, bytes] = {}
    pos = 0
    while pos < len(payload):
        token = payload[pos]
        if token == 0xFF:
            break
        if pos + 5 > len(payload):
            return None
        offset, size = struct.unpack_from(">HH", payload, pos + 1)
        pos += 5
        if offset + size > len(payload):
            return None
        options[token] = payload[offset:offset + size]
    version_data = options.get(0x00)
    if version_data is None or len(version_data) < 6:
        return None
    (major, minor, build_hi, build_lo,
     sub_hi, sub_lo) = version_data[:6]
    if not 7 <= major <= 30:
        return None
    build = (build_hi << 8) | build_lo
    subbuild = (sub_hi << 8) | sub_lo
    version_raw = f"{major}.{minor}.{build}"
    if subbuild:
        version_raw += f".{subbuild}"
    release = _MSSQL_RELEASES.get((major, minor), "")
    details: Dict[str, Any] = {
        "mssql_probe": "TDS PreLogin",
        "mssql_build_version": version_raw,
        "mssql_major": major,
        "mssql_minor": minor,
    }
    encryption = options.get(0x01)
    if encryption:
        details["mssql_encryption"] = encryption[0]
    evidence = f"TDS PreLogin response: server version {version_raw}"
    if release:
        details["mssql_release"] = release
        evidence += f" (SQL Server {release})"
    reason = (f"Microsoft SQL Server PreLogin response read (build "
              f"{version_raw})")
    if release:
        reason = (f"Microsoft SQL Server PreLogin response read (build "
                  f"{version_raw}, SQL Server {release})")
    reason += "; no login attempted"
    return ServiceInfo(
        name="mssql",
        product="Microsoft SQL Server",
        version=release,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if release else CONFIDENCE_NONE,
        reason=reason,
        evidence=evidence[:240],
        details=details,
    )


def probe_mssql(ip: str, port: int, timeout: float = 2.0,
                limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_mssql_prelogin())
        head = _recv_exact(sock, 8)
        if len(head) < 8:
            return None
        length = struct.unpack_from(">H", head, 2)[0]
        if length < 14 or length > MAX_MSSQL_BYTES:
            return None
        body = _recv_exact(sock, length - 8)
        if len(body) < length - 8:
            return None
        data = head + body
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_mssql_prelogin(data)


# --------------------------------------------------------------------------- #
# Memcached
# --------------------------------------------------------------------------- #
def build_memcached_version_command() -> bytes:
    return b"version\r\n"


def parse_memcached_response(raw) -> Optional[ServiceInfo]:
    """Parse a Memcached VERSION reply; only the read-only version line."""
    lines = _banner_lines(raw)
    if not lines:
        return None
    first = lines[0]
    match = re.match(r"^VERSION\s+([0-9][0-9A-Za-z.+~_-]*)$", first)
    if not match:
        return None
    version_raw = match.group(1)
    version, suffix = _split_leading_version(version_raw)
    if not version:
        return None
    details: Dict[str, Any] = {
        "memcached_probe": "version",
        "memcached_version_raw": version_raw,
    }
    if suffix:
        details["comment"] = suffix
    return ServiceInfo(
        name="memcached",
        product="Memcached",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason=(f"Memcached version command response read ({version_raw}); "
                "no write command or login"),
        evidence=first[:240],
        details=details,
    )


def probe_memcached(ip: str, port: int, timeout: float = 2.0,
                    limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_memcached_version_command())
        raw = _recv_line(sock, 256)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_memcached_response(raw)


# --------------------------------------------------------------------------- #
# Elasticsearch and Docker HTTP APIs
# --------------------------------------------------------------------------- #
def _read_http_all(sock, limit: int = MAX_HTTP_BODY_BYTES) -> bytes:
    chunks = []
    total = 0
    while total < limit:
        try:
            data = sock.recv(min(4096, limit - total))
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)[:limit]


def _http_body(raw: bytes) -> bytes:
    for sep in (b"\r\n\r\n", b"\n\n"):
        pos = raw.find(sep)
        if pos != -1:
            return raw[pos + len(sep):]
    return b""


def _json_http_body(raw: bytes) -> Optional[Dict[str, Any]]:
    body = _http_body(raw)
    if not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def parse_elasticsearch_response(raw: bytes) -> Optional[ServiceInfo]:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    data = bytes(raw)
    obs = parse_http_response(data)
    if obs is None:
        return None
    product_header = obs.header("x-elastic-product").strip()
    server = obs.header("server").strip()
    doc = _json_http_body(data)
    version_data = doc.get("version") if isinstance(doc, dict) else None
    version_number = ""
    if isinstance(version_data, dict) \
            and isinstance(version_data.get("number"), str):
        version_number = version_data["number"].strip()
    tagline = doc.get("tagline") if isinstance(doc, dict) else None
    tagline_ok = (isinstance(tagline, str)
                  and "you know, for search" in tagline.lower())
    json_signature = bool(
        isinstance(doc, dict) and version_number
        and isinstance(version_data, dict)
        and any(key in doc for key in ("cluster_name", "tagline", "name")))
    header_signature = (product_header.lower() == "elasticsearch"
                        or server.lower().startswith("elasticsearch/"))
    if not (tagline_ok or json_signature or header_signature):
        return None
    cluster_name = ""
    if isinstance(doc, dict) and isinstance(doc.get("cluster_name"), str):
        cluster_name = doc["cluster_name"].strip()
    details: Dict[str, Any] = {
        "elasticsearch_probe": "GET /",
        "http_status": obs.status,
    }
    if cluster_name:
        details["elasticsearch_cluster_name"] = cluster_name
    if tagline_ok and isinstance(tagline, str):
        details["elasticsearch_tagline"] = tagline[:120]
    if version_number:
        details["elasticsearch_version_raw"] = version_number
    version, suffix = (_split_leading_version(version_number)
                       if version_number else ("", ""))
    if suffix:
        details["comment"] = suffix
    if obs.status in (401, 403):
        evidence = f"HTTP/{obs.version} {obs.status}"
        if product_header:
            evidence += f"; X-Elastic-Product: {product_header}"
        return ServiceInfo(
            name="elasticsearch",
            product="Elasticsearch",
            version="",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=(f"Elasticsearch API responded with HTTP {obs.status} "
                    "(authentication or authorization required); "
                    "no login attempted"),
            evidence=evidence[:240],
            details=details,
        )
    if obs.status >= 400:
        return None
    if version_number:
        reason = (f"Elasticsearch API GET / response read (version "
                  f"{version_number}); no login or write request")
    else:
        reason = ("Elasticsearch API GET / response read; version not "
                  "disclosed; no login or write request")
    evidence = f"HTTP/{obs.version} {obs.status}"
    if version_number:
        evidence += f"; version.number={version_number}"
    if cluster_name:
        evidence += f"; cluster_name={cluster_name}"
    return ServiceInfo(
        name="elasticsearch",
        product="Elasticsearch",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=evidence[:240],
        details=details,
    )


def probe_elasticsearch(ip: str, port: int, hostname: str = "",
                        timeout: float = 2.0,
                        limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(_http_request(_host_header(hostname, ip),
                                   path="/", method="GET"))
        raw = _read_http_all(sock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_elasticsearch_response(raw)


def parse_docker_response(raw: bytes) -> Optional[ServiceInfo]:
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    data = bytes(raw)
    obs = parse_http_response(data)
    if obs is None:
        return None
    server = obs.header("server").strip()
    api_header = obs.header("api-version").strip()
    doc = _json_http_body(data)
    version_raw = ""
    api_version = ""
    os_name = ""
    if isinstance(doc, dict):
        if isinstance(doc.get("Version"), str):
            version_raw = doc["Version"].strip()
        if isinstance(doc.get("ApiVersion"), str):
            api_version = doc["ApiVersion"].strip()
        if isinstance(doc.get("Os"), str):
            os_name = doc["Os"].strip()
    docker_header = server.lower().startswith("docker/")
    json_signature = bool(
        isinstance(doc, dict)
        and isinstance(doc.get("ApiVersion"), str)
        and isinstance(doc.get("Version"), str)
        and any(key in doc for key in
                ("Os", "Arch", "GitCommit", "MinAPIVersion", "Platform")))
    header_signature = (docker_header or bool(
        api_header and isinstance(doc, dict)
        and ("Version" in doc or "ApiVersion" in doc)))
    if not (json_signature or header_signature):
        return None
    details: Dict[str, Any] = {
        "docker_probe": "GET /version",
        "http_status": obs.status,
    }
    if api_version or api_header:
        details["docker_api_version"] = api_version or api_header
    if os_name:
        details["docker_os"] = os_name
    if version_raw:
        details["docker_version_raw"] = version_raw
    version, suffix = (_split_leading_version(version_raw)
                       if version_raw else ("", ""))
    if suffix:
        details["comment"] = suffix
    if obs.status in (401, 403):
        return ServiceInfo(
            name="docker",
            product="Docker Engine",
            version="",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=(f"Docker Engine API responded with HTTP {obs.status} "
                    "(authentication required); no login attempted"),
            evidence=f"HTTP/{obs.version} {obs.status}; {server}"[:240],
            details=details,
        )
    if obs.status >= 400:
        return None
    reason = "Docker Engine API /version read"
    if version_raw:
        reason += f" (version {version_raw})"
    if api_version:
        reason += f"; API version {api_version}"
    reason += "; read-only, no login"
    evidence = f"HTTP/{obs.version} {obs.status}"
    if server:
        evidence += f"; Server: {server}"
    if version_raw:
        evidence += f"; Version={version_raw}"
    if api_version:
        evidence += f"; ApiVersion={api_version}"
    return ServiceInfo(
        name="docker",
        product="Docker Engine",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH if version else CONFIDENCE_NONE,
        reason=reason,
        evidence=evidence[:240],
        details=details,
    )


def probe_docker(ip: str, port: int, hostname: str = "",
                 timeout: float = 2.0,
                 limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(_http_request(_host_header(hostname, ip),
                                   path="/version", method="GET"))
        raw = _read_http_all(sock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_docker_response(raw)


# --------------------------------------------------------------------------- #
# SMB
# --------------------------------------------------------------------------- #
SMB_DIALECTS = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def build_smb2_negotiate() -> bytes:
    """SMB2 NEGOTIATE request over Direct TCP (NetBIOS session header)."""
    dialects = tuple(SMB_DIALECTS)
    header = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        + b"\x00" * 16
    )
    body = (
        struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0)
        + b"\x00" * 16
        + struct.pack("<IHH", 0, 0, 0)
        + b"".join(struct.pack("<H", dialect) for dialect in dialects)
    )
    payload = header + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _smb2_service(data: bytes) -> Optional[ServiceInfo]:
    if len(data) < 64:
        return None
    status = struct.unpack_from("<I", data, 8)[0]
    command = struct.unpack_from("<H", data, 12)[0]
    if command != 0:
        return None
    if status != 0:
        return ServiceInfo(
            name="smb",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=(f"SMB2 response received (status 0x{status:08X}); "
                    "negotiate was refused"),
            evidence=f"SMB2 response status 0x{status:08X}, command NEGOTIATE",
            details={"smb_status": f"0x{status:08X}"},
        )
    if len(data) < 64 + 6:
        return ServiceInfo(
            name="smb",
            confidence=CONFIDENCE_MEDIUM,
            version_confidence=CONFIDENCE_NONE,
            reason="SMB2 NEGOTIATE response was truncated",
            evidence="SMB2 response header only",
        )
    security_mode = struct.unpack_from("<H", data, 64 + 2)[0]
    dialect = struct.unpack_from("<H", data, 64 + 4)[0]
    known = dialect in SMB_DIALECTS
    version = SMB_DIALECTS.get(dialect, f"unknown dialect 0x{dialect:04X}")
    capabilities = (struct.unpack_from("<I", data, 64 + 24)[0]
                    if len(data) >= 64 + 28 else 0)
    signing_enabled = bool(security_mode & 0x0001)
    signing_required = bool(security_mode & 0x0002)
    signing_text = ("required" if signing_required
                    else ("enabled" if signing_enabled else "disabled"))
    return ServiceInfo(
        name="smb",
        product="",
        version=version,
        confidence=CONFIDENCE_HIGH,
        version_confidence=(CONFIDENCE_HIGH if known else CONFIDENCE_MEDIUM),
        reason=(f"SMB2 NEGOTIATE response read (dialect {version}); "
                f"signing {signing_text}"),
        evidence=(f"SMB2 NEGOTIATE response: dialect 0x{dialect:04X} "
                  f"({version}), security mode 0x{security_mode:04X}, "
                  f"capabilities 0x{capabilities:08X}"),
        details={
            "smb_dialect": version,
            "smb_dialect_id": f"0x{dialect:04X}",
            "smb_security_mode": f"0x{security_mode:04X}",
            "smb_signing_enabled": signing_enabled,
            "smb_signing_required": signing_required,
            "smb_capabilities": f"0x{capabilities:08X}",
        },
    )


def _smb1_service(data: bytes) -> Optional[ServiceInfo]:
    if len(data) < 5 or data[4] != 0x72:
        return None
    status = struct.unpack_from("<I", data, 5)[0] if len(data) >= 9 else 0
    if status != 0:
        return ServiceInfo(
            name="smb",
            version="",
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_NONE,
            reason=(f"SMB1 response received (status 0x{status:08X}); "
                    "legacy SMB service"),
            evidence=f"SMB1 NEGOTIATE status 0x{status:08X}",
            details={"smb_status": f"0x{status:08X}",
                     "smb_dialect": "SMB 1 (CIFS)"},
        )
    return ServiceInfo(
        name="smb",
        version="SMB 1 (CIFS)",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason="SMB1 NEGOTIATE response read (legacy SMB 1/CIFS)",
        evidence="SMB1 NEGOTIATE response (legacy SMB 1/CIFS)",
        details={"smb_dialect": "SMB 1 (CIFS)", "smb_dialect_id": "0x0001"},
    )


def parse_smb_response(data: bytes) -> Optional[ServiceInfo]:
    if not data:
        return None
    magic = data[:4]
    if magic == b"\xfeSMB":
        return _smb2_service(data)
    if magic == b"\xffSMB":
        return _smb1_service(data)
    if magic == b"\xfdSMB":
        return ServiceInfo(
            name="smb",
            confidence=CONFIDENCE_MEDIUM,
            version_confidence=CONFIDENCE_NONE,
            reason=("SMB3 transform header received (encrypted or compressed "
                    "SMB)"),
            evidence="SMB3 transform header (0xfd 'SMB')",
            details={"smb_transform": True},
        )
    return None


def probe_smb(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(build_smb2_negotiate())
        head = _recv_exact(sock, 4)
        if len(head) < 4 or head[0] != 0x00:
            return None
        length = int.from_bytes(head[1:4], "big")
        if length < 1 or length > MAX_SMB_BYTES:
            return None
        body = _recv_exact(sock, length)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_smb_response(body)


# --------------------------------------------------------------------------- #
# RDP
# --------------------------------------------------------------------------- #
RDP_CONNECTION_REQUEST = (
    b"\x03\x00\x00\x13"                  # TPKT: version 3, length 19
    b"\x0e\xe0\x00\x00\x00\x00\x00"      # X.224 Connection Request
    b"\x01\x00\x08\x00\x03\x00\x00\x00"  # RDP_NEG_REQ: SSL | HYBRID
)

RDP_PROTOCOLS = {
    0: "Standard RDP Security",
    1: "TLS",
    2: "CredSSP (NLA)",
    4: "RDSTLS",
    8: "CredSSP (NLA, extended)",
}
RDP_FAILURES = {
    1: "SSL_REQUIRED_BY_SERVER",
    2: "SSL_NOT_ALLOWED_BY_SERVER",
    3: "SSL_CERT_NOT_ON_SERVER",
    4: "INCONSISTENT_FLAGS",
    5: "HYBRID_REQUIRED_BY_SERVER",
    6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
}


def parse_rdp_response(data: bytes) -> Optional[ServiceInfo]:
    if not data or len(data) < 11:
        return None
    if data[0] != 0x03 or data[1] != 0x00:
        return None
    if data[5] != 0xD0:  # X.224 Connection Confirm
        return None
    if len(data) >= 19 and data[11] in (0x02, 0x03):
        neg_type = data[11]
        neg_len = struct.unpack_from("<H", data, 13)[0]
        if neg_len >= 8:
            value = struct.unpack_from("<I", data, 15)[0]
            if neg_type == 0x02:
                label = RDP_PROTOCOLS.get(
                    value, f"unknown protocol 0x{value:08X}")
                known = value in RDP_PROTOCOLS
                return ServiceInfo(
                    name="rdp",
                    product="RDP",
                    version=label,
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=(CONFIDENCE_MEDIUM if known
                                        else CONFIDENCE_NONE),
                    reason=(f"RDP negotiation response (X.224 Connection "
                            f"Confirm): selected protocol {label}; server "
                            "build and OS are not disclosed without "
                            "authentication"),
                    evidence=(f"X.224 Connection Confirm, RDP_NEG_RSP "
                              f"selectedProtocol=0x{value:08X} ({label})"),
                    details={
                        "selected_protocol": label,
                        "selected_protocol_id": value,
                        "x224": "Connection Confirm",
                        "negotiation": "response",
                    },
                )
            failure = RDP_FAILURES.get(
                value, f"unknown failure 0x{value:08X}")
            return ServiceInfo(
                name="rdp",
                product="RDP",
                version="",
                confidence=CONFIDENCE_HIGH,
                version_confidence=CONFIDENCE_NONE,
                reason=(f"RDP negotiation failure response: {failure}; "
                        "service is RDP"),
                evidence=(f"X.224 Connection Confirm, RDP_NEG_FAILURE "
                          f"failureCode=0x{value:08X} ({failure})"),
                details={
                    "failure_code": failure,
                    "failure_code_id": value,
                    "x224": "Connection Confirm",
                    "negotiation": "failure",
                },
            )
    return ServiceInfo(
        name="rdp",
        product="RDP",
        version="",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_NONE,
        reason=("X.224 Connection Confirm received; no RDP negotiation "
                "block (legacy/standard RDP security)"),
        evidence="X.224 Connection Confirm (TPKT)",
        details={"x224": "Connection Confirm", "negotiation": "none"},
    )


def probe_rdp(ip: str, port: int, timeout: float = 2.0,
              limiter=None) -> Optional[ServiceInfo]:
    sock = None
    data = b""
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(RDP_CONNECTION_REQUEST)
        head = _recv_exact(sock, 4)
        if len(head) < 4 or head[0] != 0x03 or head[1] != 0x00:
            return None
        length = int.from_bytes(head[2:4], "big")
        if length < 11 or length > 4096:
            return None
        rest = _recv_exact(sock, length - 4)
        if len(rest) < length - 4:
            return None
        data = head + rest
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_rdp_response(data)


# --------------------------------------------------------------------------- #
# WinRM
# --------------------------------------------------------------------------- #
def classify_winrm_http(obs: HttpObservation,
                        tls_info: Optional[dict] = None) -> ServiceInfo:
    server = obs.header("server")
    auth = obs.header("www-authenticate")
    status = obs.status
    server_low = server.lower()
    auth_low = auth.lower()
    sig_server = "microsoft-httpapi" in server_low
    sig_auth = any(token in auth_low
                   for token in ("negotiate", "ntlm", "kerberos"))
    tls_payload = dict(tls_info or {})
    if sig_server or sig_auth:
        strong = sig_server and (sig_auth or status in (200, 400, 401, 403, 405))
        product, version = parse_server_header(server)
        version_confidence = (CONFIDENCE_HIGH
                              if version and sig_server else CONFIDENCE_NONE)
        reasons = [f"WinRM probe /wsman: HTTP {obs.version} status {status}"]
        if sig_server:
            reasons.append(f"Server: {server}")
        if sig_auth:
            reasons.append(f"WWW-Authenticate includes {auth}")
        if tls_payload.get("version"):
            reasons.append(f"TLS {tls_payload.get('version')}")
        evidence = [f"GET /wsman -> HTTP/{obs.version} {status} {obs.reason}".strip()]
        if server:
            evidence.append(f"Server: {server}")
        if auth:
            evidence.append(f"WWW-Authenticate: {auth}")
        if tls_payload:
            evidence.insert(0, f"TLS: {_tls_label(tls_payload)}")
        if sig_server and sig_auth:
            signature = "server+auth"
        elif sig_server:
            signature = "server"
        else:
            signature = "auth"
        return ServiceInfo(
            name="winrm",
            product=product if sig_server else "",
            version=version if sig_server else "",
            confidence=(CONFIDENCE_HIGH if strong else CONFIDENCE_MEDIUM),
            version_confidence=version_confidence,
            reason="; ".join(reasons),
            evidence="\n".join(evidence),
            tls=tls_payload,
            details={
                "http_status": status,
                "http_version": obs.version,
                "server_header": server,
                "www_authenticate": auth,
                "winrm_signature": signature,
                "path": "/wsman",
            },
        )
    name = "https" if tls_payload else "http"
    info = service_from_http(obs, name=name, tls=tls_payload)
    info.reason = f"WinRM probe /wsman: {info.reason}; no WinRM signature"
    if tls_payload:
        info.evidence = f"TLS: {_tls_label(tls_payload)}\n" + info.evidence
    info.details["path"] = "/wsman"
    return info


def probe_winrm(ip: str, port: int, hostname: str = "", timeout: float = 2.0,
                limiter=None, tls: bool = False,
                path: str = "/wsman") -> Optional[ServiceInfo]:
    sock = None
    tls_info = None
    raw = b""
    try:
        sock = _connect(ip, port, timeout, limiter)
        if tls:
            try:
                ssock = _tls_wrap(sock, hostname or "", timeout)
            except (ssl.SSLError, OSError, ValueError, TimeoutError):
                return None
            tls_info = _tls_info(ssock, expected_host=hostname or ip)
            conn = ssock
        else:
            conn = sock
        try:
            conn.sendall(_http_request(_host_header(hostname, ip),
                                       path=path, method="GET"))
            raw = _read_http(conn)
        except (OSError, ssl.SSLError, TimeoutError):
            raw = b""
        finally:
            if tls:
                _close(conn)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    if tls_info is not None:
        weak = _probe_weak_protocols(ip, port, hostname, timeout, limiter,
                                     tls_info.get("version", ""))
        tls_info = tlscheck.finalize_tls(tls_info, None, weak)
    obs = parse_http_response(raw)
    if obs is None:
        if tls_info is not None:
            return _tls_only_service(tls_info)
        return None
    return classify_winrm_http(obs, tls_info=tls_info or {})


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def hint_for_port(port: int, role: str = "") -> ServiceInfo:
    """Low-confidence fallback: standard-port hint only."""
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        port_number = port
    name = ROLE_NAMES.get(role) or PORT_HINTS.get(port_number, "unknown")
    if role:
        expected = ROLE_NAMES.get(role, role)
        reason = (f"port {port}/tcp open; {expected} is expected on this "
                  "port, but no matching protocol response was read")
    elif name != "unknown":
        reason = (f"port {port}/tcp open; standard-port hint '{name}' only "
                  "(no protocol probe for this port in stage 1)")
    else:
        reason = (f"port {port}/tcp open; no protocol response and no "
                  "standard-port hint")
    return ServiceInfo(
        name=name,
        confidence=CONFIDENCE_LOW,
        version_confidence=CONFIDENCE_NONE,
        reason=reason,
    )


def detect_service(ip: str, port: int, hostname: str = "",
                   timeout: float = 2.0, limiter=None,
                   role: Optional[str] = None) -> ServiceInfo:
    """Identify the basic service/version on one open port.

    ``role`` is derived from the port by default; tests and callers may pass
    an explicit role for a non-standard port.
    """
    selected_role = role_for_port(port) if role is None else role
    info: Optional[ServiceInfo] = None
    try:
        if selected_role == "ssh":
            info = probe_ssh(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "http":
            info = probe_http(ip, port, hostname=hostname, timeout=timeout,
                              limiter=limiter)
        elif selected_role == "https":
            info = probe_tls(ip, port, hostname=hostname, timeout=timeout,
                             limiter=limiter)
            if info is None:
                info = probe_http(ip, port, hostname=hostname, timeout=timeout,
                                  limiter=limiter)
        elif selected_role == "mysql":
            info = probe_mysql(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "postgresql":
            info = probe_postgres(ip, port, hostname=hostname, timeout=timeout,
                                  limiter=limiter)
        elif selected_role == "redis":
            info = probe_redis(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "mongodb":
            info = probe_mongodb(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "vnc":
            info = probe_vnc(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "ftp":
            info = probe_ftp(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "smtp":
            info = probe_smtp(ip, port, hostname=hostname, timeout=timeout,
                              limiter=limiter)
        elif selected_role == "telnet":
            info = probe_telnet(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "dns":
            info = probe_dns(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "pop3":
            info = probe_pop3(ip, port, hostname=hostname, timeout=timeout,
                              limiter=limiter)
        elif selected_role == "imap":
            info = probe_imap(ip, port, hostname=hostname, timeout=timeout,
                              limiter=limiter)
        elif selected_role == "mssql":
            info = probe_mssql(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "docker":
            info = probe_docker(ip, port, hostname=hostname, timeout=timeout,
                                limiter=limiter)
        elif selected_role == "elasticsearch":
            info = probe_elasticsearch(ip, port, hostname=hostname,
                                       timeout=timeout, limiter=limiter)
        elif selected_role == "memcached":
            info = probe_memcached(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "smb":
            info = probe_smb(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "rdp":
            info = probe_rdp(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "winrm":
            info = probe_winrm(ip, port, hostname=hostname, timeout=timeout,
                               limiter=limiter, tls=False)
        elif selected_role == "winrm-tls":
            info = probe_winrm(ip, port, hostname=hostname, timeout=timeout,
                               limiter=limiter, tls=True)
            if info is None:
                info = probe_winrm(ip, port, hostname=hostname, timeout=timeout,
                                   limiter=limiter, tls=False)
        else:
            banner = probe_banner(ip, port, timeout=timeout, limiter=limiter)
            if banner is not None and banner.name:
                return banner
            if banner is not None:
                hint = hint_for_port(port, selected_role)
                hint.evidence = banner.evidence
                hint.reason = (f"port {port}/tcp open; banner read, but the "
                               "service is not recognised by stage 1")
                return hint
    except Exception as exc:  # never let one probe abort a scan
        hint = hint_for_port(port, selected_role)
        hint.reason = f"service detection error: {type(exc).__name__}: {exc}"
        return hint
    if info is not None:
        return info
    return hint_for_port(port, selected_role)
