"""Read-only service/version probes for the external host scanner (stage 1).

Only passive banners and standard harmless protocol handshakes are used:
SSH banner read, HTTP HEAD/GET, TLS handshake, SMB2 NEGOTIATE, RDP X.224
Connection Request and WinRM GET /wsman. Nothing authenticates, brute-forces,
exploits or changes state on the target.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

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
SMB_PORTS = frozenset({445})
RDP_PORTS = frozenset({3389})
MAX_MONGODB_BYTES = 262144
MAX_RESP_BYTES = 65536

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
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key:
            headers[key] = value.strip()
    raw_head = "\n".join(lines[:30])[:1200]
    return HttpObservation(
        version=match.group("version"),
        status=int(match.group("status")),
        reason=(match.group("reason") or "").strip(),
        headers=headers,
        raw=raw_head,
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
                      tls: Optional[dict] = None) -> ServiceInfo:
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
               method: str = "HEAD") -> Optional[ServiceInfo]:
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        sock.sendall(_http_request(_host_header(hostname, ip),
                                   path=path, method=method))
        raw = _read_http(sock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    obs = parse_http_response(raw)
    if obs is None:
        return None
    return service_from_http(obs, name="http")


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def _tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (AttributeError, ValueError):
        pass
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except (AttributeError, NotImplementedError, ssl.SSLError):
        pass
    return ctx


def _tls_wrap(sock, hostname: str, timeout: float):
    ctx = _tls_context()
    server_hostname = (hostname if hostname and not _is_ip(hostname) else None)
    ssock = ctx.wrap_socket(sock, server_hostname=server_hostname)
    ssock.settimeout(timeout)
    return ssock


def _tls_info(ssock) -> Dict[str, Any]:
    cipher = ssock.cipher() or ("", "", 0)
    return {
        "version": ssock.version() or "",
        "cipher": cipher[0] or "",
        "protocol": cipher[1] or "",
        "bits": int(cipher[2]) if len(cipher) > 2 and cipher[2] else 0,
        "alpn": ssock.selected_alpn_protocol() or "",
    }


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
    sock = None
    try:
        sock = _connect(ip, port, timeout, limiter)
        try:
            ssock = _tls_wrap(sock, hostname or "", timeout)
        except (ssl.SSLError, OSError, ValueError, TimeoutError):
            return None
        tls = _tls_info(ssock)
        raw = b""
        try:
            try:
                ssock.sendall(_http_request(_host_header(hostname, ip),
                                            path="/", method="HEAD"))
                raw = _read_http(ssock)
            except (OSError, ssl.SSLError, TimeoutError):
                raw = b""
        finally:
            _close(ssock)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    obs = parse_http_response(raw)
    if obs is not None:
        info = service_from_http(obs, name="https", tls=tls)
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


def parse_postgres_response(data: bytes) -> Optional[ServiceInfo]:
    if data not in (b"S", b"N"):
        return None
    ssl_supported = data == b"S"
    label = "S (SSL supported)" if ssl_supported else "N (SSL not supported)"
    return ServiceInfo(
        name="postgresql",
        product="PostgreSQL",
        version="",
        confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_NONE,
        reason=("PostgreSQL SSLRequest probe: server replied "
                f"{label}; server version is not disclosed without "
                "authentication and no login was attempted"),
        evidence=f"PostgreSQL SSLRequest -> {data.decode('ascii')}",
        details={"postgres_probe": "SSLRequest",
                 "postgres_ssl_supported": ssl_supported},
    )


def probe_postgres(ip: str, port: int, timeout: float = 2.0,
                   limiter=None) -> Optional[ServiceInfo]:
    sock = None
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
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        _close(sock)
    return parse_postgres_response(data)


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
            tls_info = _tls_info(ssock)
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
            info = probe_postgres(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "redis":
            info = probe_redis(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "mongodb":
            info = probe_mongodb(ip, port, timeout=timeout, limiter=limiter)
        elif selected_role == "vnc":
            info = probe_vnc(ip, port, timeout=timeout, limiter=limiter)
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
