"""Deliberately weak HTTP server used by the PoC tests.

Endpoints cover reflection, boolean SQLi, traversal, redirect, exposure, a login
form with a CSRF token, a per-account note, an owner-only secret and a fetcher
that calls a URL server-side (for out-of-band SSRF).

Login discovery needs more than one shape, so three extra pages exist: ``/signin``
is a plain form with a password box and a hidden token, ``/searchonly`` holds
nothing but a search input, ``/external`` posts to another origin and
``/captcha`` carries a code field and a captcha image.

Only the successful login sets a cookie; every other response leaves the jar
alone so a session survives the crawl.
"""

from __future__ import annotations

import http.server
import threading
import urllib.error
import urllib.parse
import urllib.request

ITEM_OK = "<html><body><h1>Item</h1><p>price 100</p></body></html>"
ITEM_EMPTY = "<html><body><h1>No item</h1></body></html>"

BASE = """<html><body>
<a href="/search?q=hello">search</a>
<a href="/item?id=1">item</a>
<a href="/redirect?next=/home">redirect</a>
<a href="/download?file=readme.txt">download</a>
<a href="/fetch?url=/">fetch</a>
<a href="/note?id=1">note</a>
<a href="/secret?id=1">secret</a>
<a href="/signin">sign in</a>
<form method="post" action="/profile"><input name="email"></form>
<form method="post" action="/upload" enctype="multipart/form-data">
<input type="file" name="file"></form>
</body></html>"""

SIGNIN = """<html><body><h1>Sign in</h1>
<form method="post" action="/signin">
<input type="hidden" name="_token" value="tok999">
<input name="email" placeholder="email">
<input type="password" name="password">
<button type="submit">sign in</button></form></body></html>"""

SEARCH_ONLY = """<html><body>
<form action="/search"><input name="q" placeholder="search"></form>
</body></html>"""

EXTERNAL = """<html><body>
<form method="post" action="https://example.org/login">
<input name="email"><input type="password" name="password"></form>
</body></html>"""

CAPTCHA = """<html><body>
<form method="post" action="/captcha">
<input name="user"><input type="password" name="password">
<input name="kode_captcha"><img src="/captcha.png" alt="code"></form>
</body></html>"""

USERS = {"alice": "a", "bob": "b"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _cookie(self, name):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                key, value = part.split("=", 1)
                if key.strip() == name:
                    return value.strip()
        return ""

    def _send(self, body, status=200, headers=None, set_cookie=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _fetch(self, target):
        if not target.startswith("http"):
            target = self._base() + "/" + target.lstrip("/")
        try:
            with urllib.request.urlopen(target, timeout=4) as resp:
                return resp.read(2000).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                return "http " + str(exc.code)
            finally:
                exc.close()
        except Exception as exc:
            return "error " + type(exc).__name__

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path or "/"
        if path == "/":
            return self._send(BASE)
        if path == "/login":
            return self._send(
                '<form method="post" action="/login">'
                '<input type="hidden" name="csrf" value="tok123">'
                '<input name="user"><input name="pass"></form>')
        if path == "/signin":
            return self._send(SIGNIN)
        if path == "/searchonly":
            return self._send(SEARCH_ONLY)
        if path == "/external":
            return self._send(EXTERNAL)
        if path == "/captcha":
            return self._send(CAPTCHA)
        if path == "/search":
            return self._send(
                f"<html><body>results for {query.get('q', '')}</body></html>")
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
        if path == "/fetch":
            target = query.get("url", "")
            if not target:
                return self._send("<html><body>no url</body></html>")
            return self._send("<html><body>" + self._fetch(target)
                              + "</body></html>")
        if path == "/note":
            sid = self._cookie("sid")
            if sid == "alice":
                return self._send("<html><body>alice private note</body></html>")
            if sid == "bob":
                return self._send("<html><body>bob private note</body></html>")
            return self._send("login required", 401)
        if path == "/secret":
            if self._cookie("sid") == "alice":
                return self._send("<html><body>alice secret</body></html>")
            return self._send("forbidden", 403)
        if path == "/.env":
            return self._send("APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n")
        if path == "/.git/config":
            return self._send("[core]\n\trepositoryformatversion = 0\n")
        if path == "/phpinfo.php":
            return self._send("<html>phpinfo() PHP Version 8.1</html>")
        return self._send("<html>not found</html>", 404)

    def _base(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        if self.path.startswith("/login") or self.path.startswith("/signin"):
            data = dict(urllib.parse.parse_qsl(body))
            user = data.get("user") or data.get("email") or ""
            password = data["pass"] if "pass" in data else data.get("password", "")
            if password == USERS.get(user):
                return self._send("welcome", 200,
                                  set_cookie=f"sid={user}; Path=/")
            return self._send("bad credentials", 200)
        return self._send("<html>saved</html>")

    def do_OPTIONS(self):
        self._send("", 200, {"Allow": "GET, POST, OPTIONS, PUT"})


def start():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"
