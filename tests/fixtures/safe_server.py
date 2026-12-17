"""A deliberately well-behaved HTTP server.

Every module should stay quiet against it: headers complete, cookie flags set,
output escaped, redirects restricted to single-slash paths, no exposure files,
no banner version, CSRF token present. Any `confirmed` or `high` finding here is
a false positive worth fixing.
"""

from __future__ import annotations

import http.server
import re
import threading
import urllib.parse

PAGE = """<html><body>
<a href="/search?q=hello">search</a>
<a href="/item?id=1">item</a>
<a href="/redirect?next=/home">redirect</a>
<a href="/download?file=readme.txt">download</a>
<form method="post" action="/profile">
<input type="hidden" name="csrf" value="tok">
<input name="email"></form>
<form method="post" action="/upload" enctype="multipart/form-data">
<input type="file" name="file"></form>
</body></html>"""

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
}

ALLOWED_FILES = {"readme.txt": "readme", "guide.txt": "guide"}
COOKIE = "sid=fixed; Path=/; HttpOnly; Secure; SameSite=Lax"

# one leading slash, then anything that is not another slash or a backslash:
# "/home" passes, "//host" and "/\\host" do not
LOCAL_PATH = re.compile(r"^/[^/\\]")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SafeSrv"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "SafeSrv"

    def _send(self, body, status=200, headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", COOKIE)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def _escape(value):
        return (value.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path or "/"

        if path == "/":
            return self._send(PAGE)
        if path == "/search":
            return self._send(
                "<html><body>results for "
                + self._escape(query.get("q", "")) + "</body></html>")
        if path == "/item":
            # every id renders the same page, so no boolean differential
            return self._send("<html><body><h1>Item</h1><p>price 100</p>"
                              "</body></html>")
        if path == "/redirect":
            target = query.get("next", "/home")
            if not LOCAL_PATH.match(target):
                target = "/"
            return self._send("", 302, {"Location": target})
        if path == "/download":
            name = query.get("file", "")
            if name in ALLOWED_FILES:
                return self._send(ALLOWED_FILES[name])
            return self._send("not found", 404)
        return self._send("<html>not found</html>", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        return self._send("<html>saved</html>")

    def do_OPTIONS(self):
        self._send("", 200, {"Allow": "GET, HEAD, POST, OPTIONS"})


def start():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"
