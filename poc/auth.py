"""
Login flow
==========

Fills and submits a login form so later requests carry a real session. Hidden
fields (CSRF tokens) are read from the form first and filled in, so the flow
works against frameworks that require them.

The cookie baseline is captured *after* the login page is loaded and just before
the submit, because a login page frequently sets a throwaway cookie of its own.

Success is decided by an explicit marker when one is supplied, otherwise by a
new cookie or a redirect away from the login URL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

from core.http_client import HttpClient, HttpResult


class AuthError(Exception):
    pass


class _HiddenFields(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields: Dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag != "input":
            return
        attrs = dict(attrs)
        if (attrs.get("type") or "").lower() != "hidden":
            return
        name = attrs.get("name")
        if name:
            self.fields[name] = attrs.get("value") or ""


@dataclass
class LoginSpec:
    url: str
    fields: List[str] = field(default_factory=list)
    method: str = "POST"
    json_body: bool = False
    ok_marker: str = ""
    fail_marker: str = ""

    def pairs(self, user: str, password: str) -> List[Tuple[str, str]]:
        out = []
        for raw in self.fields:
            if "=" not in raw:
                raise AuthError(f"login field without '=': {raw}")
            name, value = raw.split("=", 1)
            out.append((name.strip(), value.replace("{user}", user)
                        .replace("{pass}", password)))
        return out

    def body(self, user: str, password: str) -> Tuple[str, str]:
        pairs = self.pairs(user, password)
        if self.json_body:
            import json
            return json.dumps(dict(pairs)), "application/json"
        from urllib.parse import urlencode
        return urlencode(pairs), "application/x-www-form-urlencoded"


@dataclass
class AuthResult:
    ok: bool
    reason: str
    status: int = 0
    cookies: Dict[str, str] = field(default_factory=dict)
    final_url: str = ""


def split_credentials(raw: str) -> Tuple[str, str]:
    if ":" not in raw:
        raise AuthError("account must be 'user:password'")
    user, password = raw.split(":", 1)
    return user, password


def login(client: HttpClient, spec: LoginSpec, user: str,
          password: str) -> AuthResult:
    page = client.get(spec.url)
    if page.error:
        return AuthResult(False, f"login page unreachable: {page.error}")

    hidden: Dict[str, str] = {}
    if "html" in page.header("content-type"):
        parser = _HiddenFields()
        try:
            parser.feed(page.text)
            hidden = parser.fields
        except Exception:
            hidden = {}

    # baseline after the page load: throwaway cookies are already in it
    before = client.export_cookies()

    body, content_type = spec.body(user, password)
    if hidden and not spec.json_body:
        from urllib.parse import urlencode
        merged = dict(hidden)
        merged.update(dict(spec.pairs(user, password)))
        body = urlencode(list(merged.items()))

    res: HttpResult = client.request(
        spec.method, spec.url, data=body,
        headers={"Content-Type": content_type})
    text = res.text
    cookies = client.export_cookies()
    final_url = res.header("location") or res.url

    if spec.fail_marker and spec.fail_marker in text:
        return AuthResult(False, "failure marker present", res.status,
                          cookies, final_url)
    if spec.ok_marker:
        ok = spec.ok_marker in text
        return AuthResult(ok, "ok marker " + ("found" if ok else "missing"),
                          res.status, cookies, final_url)

    new_cookies = {k: v for k, v in cookies.items() if before.get(k) != v}
    left_login = urlsplit(final_url).path != urlsplit(spec.url).path
    if new_cookies or (left_login and res.status < 400):
        return AuthResult(True, "session established", res.status, cookies,
                          final_url)
    return AuthResult(False, "no new cookie and no redirect", res.status,
                      cookies, final_url)
