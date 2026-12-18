"""A server that answers 200 for every path.

Every unknown path returns the same page, with the path echoed and a counter
bumped, so two responses are never byte-identical but always recognisable. This
is the shape that produces "everything is exposed" reports from a naive scanner.

Nothing here is genuinely vulnerable: the page is escaped, headers are present,
and OPTIONS is honest. Only the missing 404 is wrong.
"""

from __future__ import annotations

import http.server
import itertools
import threading
import urllib.parse

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

PAGE = """<!DOCTYPE html>
<html><head><title>Portal</title></head>
<body>
<h1>Portal</h1>
<p>Selamat datang di portal internal. Halaman ini dilayani untuk semua
alamat, termasuk alamat yang sebenarnya tidak pernah ada.</p>
<ul>
<li><a href="/a">Bagian A</a></li>
<li><a href="/b">Bagian B</a></li>
<li><a href="/search?q=halo">Pencarian</a></li>
</ul>
<p>Diminta: {path}</p>
<p>Nomor permintaan: {counter}</p>
<p>Portal v1.0 - tidak ada berkas konfigurasi yang terbuka.</p>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SoftSrv"
    sys_version = ""
    counter = itertools.count(1)

    def log_message(self, *args):
        pass

    def version_string(self):
        return "SoftSrv"

    @staticmethod
    def _escape(value):
        return (value.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        parts = urllib.parse.urlsplit(self.path)
        shown = self._escape(parts.path or "/")
        return PAGE.format(path=shown, counter=next(self.counter))

    def do_GET(self):
        self._send(self._page())

    def do_HEAD(self):
        self._send("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._send(self._page())

    def do_OPTIONS(self):
        self._send("", 200, {"Allow": "GET, HEAD, POST, OPTIONS"})


def start():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"
