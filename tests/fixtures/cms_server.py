"""A WordPress-shaped server for the CMS and WordPress module tests.

Two variants share one handler: ``wordpress`` serves every marker the modules
know, ``weak`` serves the landing page and readme only, so the fingerprint
threshold can be tested from both sides. No other module behaviour is modelled
here - this server exists to be fingerprinted and probed.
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
<input type="submit" name="wp-submit" value="Log In">
</form></body></html>"""

REGISTER = """<html><body>
<form name="registerform" method="post" action="register">
<input type="text" name="user_login" id="user_login">
<input type="email" name="user_email" id="user_email">
<input type="submit" name="wp-submit" value="Register">
</form></body></html>"""

CLOSED = """<html><body>
<p>User registration is disabled.</p>
</body></html>"""

README = "<html><body><h1>WordPress</h1> Version 6.4.2</body></html>"

UPLOADS = "<html><body><h1>Index of /wp-content/uploads</h1></body></html>"

CONFIG_BAK = "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_PASSWORD', 'x');\n"

DEBUG_LOG = "[01-Jan-2026 10:00:00 UTC] PHP Warning:  Undefined index in /var/www/x.php\n"

USERS = '[{"id":1,"slug":"admin","name":"admin"},{"id":2,"slug":"editor","name":"editor"}]'

XMLRPC = ("<html><body>XML-RPC server accepts POST requests only.</body></html>")

FULL = {
    "/": INDEX,
    "/wp-login.php": WP_LOGIN,
    "/wp-json/": '{"namespaces":["wp/v2","oembed/1.0"]}',
    "/wp-json/wp/v2/users": USERS,
    "/readme.html": README,
    "/xmlrpc.php": XMLRPC,
    "/wp-content/uploads/": UPLOADS,
    "/wp-config.php.bak": CONFIG_BAK,
    "/wp-content/debug.log": DEBUG_LOG,
}

WEAK = {
    "/": PLAIN_INDEX,
    "/readme.html": README,
}


class _Handler(http.server.BaseHTTPRequestHandler):
    pages: dict = FULL
    registration_open: bool = True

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
        parts = urllib.parse.urlsplit(self.path)
        path = parts.path or "/"
        query = dict(urllib.parse.parse_qsl(parts.query))

        if path == "/wp-login.php" and query.get("action") == "register":
            return self._send(REGISTER if self.registration_open else CLOSED)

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


class ClosedRegistrationHandler(_Handler):
    registration_open = False


def start(kind: str = "wordpress"):
    handler = WeakHandler if kind == "weak" else _Handler
    if kind == "closed":
        handler = ClosedRegistrationHandler
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"
