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


def tls_context(certfile=None, keyfile=None) -> ssl.SSLContext:
    cert_path = Path(certfile) if certfile else FIXTURE_DIR / "cert.pem"
    key_path = Path(keyfile) if keyfile else FIXTURE_DIR / "key.pem"
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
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


def mysql_greeting_packet(version: str = "8.0.36", protocol: int = 10,
                          auth_plugin: str = "mysql_native_password",
                          capabilities: int = 0x0000FFFF) -> bytes:
    payload = bytearray()
    payload.append(protocol)
    payload += version.encode("ascii") + b"\x00"
    payload += struct.pack("<I", 7)
    payload += b"12345678"
    payload += b"\x00"
    payload += struct.pack("<H", capabilities & 0xFFFF)
    payload += bytes([45])
    payload += struct.pack("<H", 0x0002)
    payload += struct.pack("<H", (capabilities >> 16) & 0xFFFF)
    payload += bytes([21])
    payload += b"\x00" * 10
    payload += b"123456789012\x00"
    payload += auth_plugin.encode("ascii") + b"\x00"
    return len(payload).to_bytes(3, "little") + b"\x00" + bytes(payload)


def redis_bulk_response(payload: bytes) -> bytes:
    return b"$" + str(len(payload)).encode("ascii") + b"\r\n" + payload + b"\r\n"


def bson_document(fields: dict) -> bytes:
    elements = []
    for key, value in fields.items():
        name = key.encode("utf-8") + b"\x00"
        if isinstance(value, bool):
            elements.append(b"\x08" + name + (b"\x01" if value else b"\x00"))
        elif isinstance(value, int):
            elements.append(b"\x10" + name + struct.pack("<i", value))
        elif isinstance(value, float):
            elements.append(b"\x01" + name + struct.pack("<d", value))
        elif isinstance(value, str):
            raw = value.encode("utf-8")
            elements.append(b"\x02" + name + struct.pack("<i", len(raw) + 1)
                            + raw + b"\x00")
        elif value is None:
            elements.append(b"\x0A" + name)
        else:
            raise TypeError(f"unsupported BSON test value: {value!r}")
    body = b"".join(elements) + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def mongodb_reply(fields: dict, *, opcode: int = 2013,
                  response_to: int = 1) -> bytes:
    doc = bson_document(fields)
    if opcode == 2013:
        body = struct.pack("<i", 0) + b"\x00" + doc
    elif opcode == 1:
        body = struct.pack("<iqii", 0, 0, 0, 1) + doc
    else:
        raise ValueError(f"unsupported MongoDB opcode: {opcode}")
    return struct.pack("<iiii", 16 + len(body), 10, response_to, opcode) + body


def mysql_handler(packet: bytes):
    def handler(conn):
        conn.sendall(packet)
    return handler


def postgres_handler(reply: bytes, requests=None):
    def handler(conn):
        request = read_exact(conn, 8)
        if requests is not None:
            requests.append(request)
        if request:
            conn.sendall(reply)
    return handler


def redis_handler(response: bytes, requests=None):
    def handler(conn):
        data = b""
        expected = b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n"
        while len(data) < len(expected):
            chunk = read_exact(conn, len(expected) - len(data))
            if not chunk:
                break
            data += chunk
        if requests is not None:
            requests.append(data)
        if data:
            conn.sendall(response)
    return handler


def mongodb_handler(reply: bytes, requests=None):
    def handler(conn):
        head = read_exact(conn, 16)
        if len(head) < 16:
            return
        length = struct.unpack_from("<i", head, 0)[0]
        body = read_exact(conn, max(0, length - 16))
        if requests is not None:
            requests.append(head + body)
        conn.sendall(reply)
    return handler


def dns_txt_response(text="9.18.24", *, rcode: int = 0,
                     request_id: int = 0x5847, qtype: int = 16,
                     qclass: int = 3, answer_name: bytes = b"\xc0\x0c"):
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in ("version", "bind")) + b"\x00"
    question = labels + struct.pack(">HH", qtype, qclass)
    flags = 0x8000 | 0x0400 | (rcode & 0x0F)
    if text is None or rcode != 0:
        header = struct.pack(">HHHHHH", request_id, flags, 1, 0, 0, 0)
        return header + question
    raw = text.encode("latin-1")
    rdata = bytes([len(raw)]) + raw
    answer = (answer_name + struct.pack(">HHIH", 16, 3, 60, len(rdata))
              + rdata)
    header = struct.pack(">HHHHHH", request_id, flags, 1, 1, 0, 0)
    return header + question + answer


def dns_handler(reply: bytes, requests=None):
    def handler(conn):
        head = read_exact(conn, 2)
        if len(head) < 2:
            return
        length = struct.unpack(">H", head)[0]
        body = read_exact(conn, length)
        if requests is not None:
            requests.append(head + body)
        conn.sendall(struct.pack(">H", len(reply)) + reply)
    return handler


def _tds_prelogin_payload(major: int, minor: int, build: int, subbuild: int,
                          encryption: int) -> bytes:
    version = struct.pack(">BBHH", major, minor, build, subbuild)
    table = (b"\x00" + struct.pack(">HH", 11, 6)
             + b"\x01" + struct.pack(">HH", 17, 1)
             + b"\xFF")
    return table + version + bytes([encryption])


def mssql_prelogin_response(major: int = 15, minor: int = 0,
                            build: int = 2000, subbuild: int = 0,
                            encryption: int = 0,
                            packet_type: int = 0x04) -> bytes:
    payload = _tds_prelogin_payload(major, minor, build, subbuild,
                                    encryption)
    header = struct.pack(">BBHHBB", packet_type, 0x01, 8 + len(payload),
                         0, 1, 0)
    return header + payload


def mssql_handler(reply: bytes, requests=None):
    def handler(conn):
        head = read_exact(conn, 8)
        if len(head) < 8:
            return
        length = struct.unpack_from(">H", head, 2)[0]
        body = read_exact(conn, max(0, length - 8))
        if requests is not None:
            requests.append(head + body)
        conn.sendall(reply)
    return handler


def memcached_handler(response: bytes, requests=None):
    def handler(conn):
        data = read_exact(conn, len(b"version\r\n"))
        if requests is not None:
            requests.append(data)
        if data:
            conn.sendall(response)
    return handler
