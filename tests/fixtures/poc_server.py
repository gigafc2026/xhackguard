"""Deliberately weak HTTP server used by tests/test_poc.py."""

from __future__ import annotations

import http.server
import threading
import urllib.parse

ITEM_OK = "<html><body><h1>Item</h1><p>price 100</p></body></html>"
ITEM_EMPTY = "<html><body><h1>No item</h1></body></html>"
BASE = """<html><body>
<a href="/search?q=hello">search</a>
<a href="/item?id=1">item</a>
<a href="/redirect?next=/home">redirect</a>
<a href="/download?file=readme.txt">download</a>
<form method="post" action="/profile"><input name="email"></form>
<form method="post" action="/upload" enctype="multipart/form-data"><input type="file" name="file"></form>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path
        if path == "/":
            return self._send(BASE)
        if path == "/search":
            return self._send(f"<html><body>results for {query.get('q', '')}</body></html>")
        if path == "/item":
            value = query.get("id", "")
            ok = value.isdigit() or "'1'='1" in value or "1=1" in value
            return self._send(ITEM_OK if ok else ITEM_EMPTY)
        if path == "/redirect":
            return self._send("", 302, {"Location": query.get("next", "/")})
        if path == "/download":
            if "etc/passwd" in query.get("file", ""):
                return self._send("root:x:0:0:root:/root:/bin/bash\n")
            return self._send("readme")
        if path == "/.env":
            return self._send("APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n")
        if path == "/.git/config":
            return self._send("[core]\n\trepositoryformatversion = 0\n")
        if path == "/phpinfo.php":
            return self._send("<html>phpinfo() PHP Version 8.1</html>")
        return self._send("<html>not found</html>", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        return self._send("<html>saved</html>")

    def do_OPTIONS(self):
        self._send("", 200, {"Allow": "GET, POST, OPTIONS, PUT"})


def start() -> tuple:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"