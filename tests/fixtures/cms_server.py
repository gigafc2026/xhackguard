"""A WordPress-shaped server for the CMS fingerprint tests.

Two variants share one handler: ``wordpress`` serves every marker the module
knows, ``weak`` serves the landing page and readme only, so the threshold can be
tested from both sides. No other module behaviour is modelled here - this server
exists to be fingerprinted.
"""

from __future__ import annotations

import http.server
import threading
import urllib.parse

INDEX = """<html><head>
<meta name="generator" content="WordPress 6.4.2">
</head><body><h1>Site</h1></body></html>"""

PLAIN_INDEX = "<html><body><h1>Site</h1></body></html>"

WP_LOGIN = """<html><body>
<form name="loginform" method="post" action="/wp-login.php">
<input type="text" name="log" id="user_login">
<input type="password" name="pwd" id="user_pass">
</form></body></html>"""

README = "<html><body><h1>WordPress</h1> Version 6.4.2</body></html>"

USERS = '[{"id":1,"slug":"admin","name":"admin"}]'
XMLRPC = "<methodResponse><params><param>system.listMethods</param></params></methodResponse>"

FULL = {
    "/": INDEX,
    "/wp-login.php": WP_LOGIN,
    "/wp-json/": '{"namespaces":["wp/v2","oembed/1.0"]}',
    "/wp-json/wp/v2/users": USERS,
    "/readme.html": README,
    "/xmlrpc.php": XMLRPC,
}

WEAK = {
    "/": PLAIN_INDEX,
    "/readme.html": README,
}


class _Handler(http.server.BaseHTTPRequestHandler):
    pages: dict = FULL

    def log_message(self, *args):
        pass

    def _send(self, body, status=200, content_type="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path or "/"
        body = self.pages.get(path)
        if body is None:
            return self._send("<html>not found</html>", 404)
        if path.startswith("/wp-json"):
            return self._send(body, 200, "application/json")
        return self._send(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._send("<methodResponse/>")


class WeakHandler(_Handler):
    pages = WEAK


def start(kind: str = "wordpress"):
    handler = WeakHandler if kind == "weak" else _Handler
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"
