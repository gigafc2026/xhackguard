"""Loopback TCP servers and packet builders for host scanner tests."""

from __future__ import annotations

import socket
import ssl
import struct
import threading
from pathlib import Path

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "hostscan"


class RawTCPServer:
    """Tiny loopback server; handlers run one connection at a time."""

    def __init__(self, handler, *, max_connections: int = 8):
        self.handler = handler
        self.max_connections = max_connections
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        handled = 0
        while not self._stop.is_set() and handled < self.max_connections:
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            handled += 1
            try:
                conn.settimeout(2.0)
                self.handler(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def read_exact(conn, size: int, timeout: float = 2.0) -> bytes:
    conn.settimeout(timeout)
    chunks = []
    remaining = int(size)
    while remaining > 0:
        try:
            data = conn.recv(min(4096, remaining))
        except (socket.timeout, TimeoutError, OSError):
            break
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def read_tpkt_request(conn) -> bytes:
    head = read_exact(conn, 4)
    if len(head) < 4:
        return head
    length = int.from_bytes(head[2:4], "big")
    return head + read_exact(conn, max(0, length - 4))


def http_handler(response: bytes, requests=None):
    """Read one HTTP request; close on non-HTTP traffic (e.g. TLS hello)."""

    def handler(conn):
        conn.settimeout(1.0)
        try:
            data = conn.recv(4096)
        except (socket.timeout, TimeoutError, OSError):
            return
        if not data.startswith((b"HEAD", b"GET")):
            return
        while b"\r\n\r\n" not in data and len(data) < 8192:
            try:
                chunk = conn.recv(4096)
            except (socket.timeout, TimeoutError, OSError):
                break
            if not chunk:
                break
            data += chunk
        if requests is not None:
            requests.append(data)
        conn.sendall(response)

    return handler


def tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(FIXTURE_DIR / "cert.pem"),
                        keyfile=str(FIXTURE_DIR / "key.pem"))
    return ctx


def tls_http_handler(ctx: ssl.SSLContext, response: bytes, requests=None,
                     *, close_after_handshake: bool = False):
    def handler(conn):
        try:
            tls_conn = ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            if close_after_handshake:
                return
            tls_conn.settimeout(1.0)
            try:
                data = tls_conn.recv(4096)
            except (socket.timeout, TimeoutError, OSError):
                return
            if not data.startswith((b"HEAD", b"GET")):
                return
            while b"\r\n\r\n" not in data and len(data) < 8192:
                chunk = tls_conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            if requests is not None:
                requests.append(data)
            tls_conn.sendall(response)
        except OSError:
            pass
        finally:
            try:
                tls_conn.close()
            except OSError:
                pass

    return handler


def smb_handler(response: bytes, requests=None):
    def handler(conn):
        head = read_exact(conn, 4)
        if len(head) < 4:
            return
        length = int.from_bytes(head[1:4], "big")
        body = read_exact(conn, length)
        if requests is not None:
            requests.append(head + body)
        conn.sendall(response)

    return handler


def smb2_negotiate_response(dialect: int = 0x0311, security_mode: int = 0x0001,
                            capabilities: int = 0x0000002F) -> bytes:
    header = (
        b"\xfeSMB"
        + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        + b"\x00" * 16
    )
    body = (
        struct.pack("<HHHH", 65, security_mode, dialect, 0)
        + b"\x11" * 16
        + struct.pack("<I", capabilities)
        + struct.pack("<III", 65536, 65536, 65536)
        + struct.pack("<QQ", 0, 0)
        + struct.pack("<HHI", 128, 0, 0)
    )
    payload = header + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def rdp_handler(response: bytes, requests=None):
    def handler(conn):
        request = read_tpkt_request(conn)
        if requests is not None:
            requests.append(request)
        if request:
            conn.sendall(response)

    return handler


def rdp_response(neg_type=None, value: int = 0) -> bytes:
    x224 = b"\x0e\xd0\x00\x00\x12\x34\x00"
    if neg_type is None:
        payload = x224
    else:
        payload = x224 + struct.pack("<BBHI", neg_type, 0, 8, value)
    return b"\x03\x00" + struct.pack(">H", len(payload) + 4) + payload
