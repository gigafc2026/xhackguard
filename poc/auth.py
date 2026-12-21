"""
Login flow
==========

Fills and submits a login form so later requests carry a real session. Hidden
fields (CSRF tokens) are read from the form first and filled in, so the flow
works against frameworks that require them.

After the credentials, the reply is classified by poc/gate.py. Nothing, a PIN,
or a captcha. A PIN is validated before it is sent and only sent once, because
a few wrong attempts can lock the account; a captcha is allowed to be retried.
The gate result outranks the heuristics below, so a PIN prompt is never mistaken
for a session.

Settings arrive through configure() rather than the options dataclass, so the
engine needs no change: pin is account A, pin_b is account B, ask answers a
captcha. A successful PIN is remembered per host in pins.json.

The cookie baseline is captured after the login page is loaded and just before
the submit, because a login page frequently sets a throwaway cookie of its own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from core.http_client import HttpClient, HttpResult

from . import gate as gate_mod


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
    gate: str = gate_mod.NONE


CFG: Dict[str, object] = {"pin": "", "pin_b": "", "ask": None, "headed": False}
STORE = Path(__file__).with_name("pins.json")
VERIF_PATHS = ("/json/post/verifpin", "/verifpin", "/json/post/verif_pin",
               "/json/post/pin", "/pin", "/otp")
CAPTCHA_PATHS = ("/captcha", "/json/captcha", "/securimage", "/kode")
PIN_KEYS = ("entered_pin", "pin")


def configure(pin: str = "", pin_b: str = "", ask=None,
              headed: bool = False) -> None:
    """Set the gate settings once, before any login runs."""
    CFG["pin"] = pin or ""
    CFG["pin_b"] = pin_b or ""
    CFG["ask"] = ask
    CFG["headed"] = bool(headed)


def _host(url: str) -> str:
    return urlsplit(url).netloc.lower()


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def load_pin(host: str) -> str:
    try:
        return json.loads(STORE.read_text("utf-8")).get(host, "")
    except Exception:
        return ""


def save_pin(host: str, pin: str) -> None:
    try:
        data = json.loads(STORE.read_text("utf-8"))
    except Exception:
        data = {}
    data[host] = pin
    try:
        STORE.write_text(json.dumps(data, indent=2), "utf-8")
    except Exception:
        pass


def split_credentials(raw: str) -> Tuple[str, str]:
    if ":" not in raw:
        raise AuthError("account must be 'user:password'")
    user, password = raw.split(":", 1)
    return user, password


def _json_headers(spec: LoginSpec) -> Dict[str, str]:
    headers = {"Accept": "application/json",
               "X-Requested-With": "XMLHttpRequest"}
    if spec.json_body:
        headers["Content-Type"] = "application/json"
    return headers


def _verif_paths(spec: LoginSpec) -> List[str]:
    origin = _origin(spec.url)
    paths: List[str] = []
    if "ceklogin" in spec.url:
        paths.append(spec.url.replace("ceklogin", "verifpin"))
    paths.extend(origin + item for item in VERIF_PATHS)
    seen: List[str] = []
    for item in paths:
        if item not in seen:
            seen.append(item)
    return seen


def _solve_pin(client: HttpClient, spec: LoginSpec, gate: gate_mod.Gate,
               pin: str) -> Tuple[gate_mod.Gate, str]:
    """Send the PIN exactly once, or explain why it was not sent."""
    host = _host(spec.url)
    if not pin:
        pin = load_pin(host)
    if not pin:
        return gate, f"PIN {gate.pin_len} digit dibutuhkan, tidak ada nilainya"
    if not gate_mod.valid_pin(pin, gate.pin_len):
        return gate, (f"PIN harus {gate.pin_len} digit angka, "
                      f"tidak dikirim supaya percobaan tidak terbuang")

    for path in _verif_paths(spec):
        for key in PIN_KEYS:
            body = json.dumps({key: pin})
            res = client.request("POST", path, data=body,
                                 headers=_json_headers(spec))
            answer = gate_mod.from_json(res.status, res.text.encode("utf-8", "replace"))
            if answer.kind == gate_mod.NONE and answer.ok:
                save_pin(host, pin)
                return answer, "PIN diterima"
            if answer.kind == gate_mod.PIN:
                continue
    return gate, "PIN ditolak"


def _solve_captcha(client: HttpClient, spec: LoginSpec, gate: gate_mod.Gate,
                   user: str, password: str, ask) -> Tuple[gate_mod.Gate, str]:
    if ask is None:
        return gate, "captcha dibutuhkan, tidak ada penjawab"

    image_url = gate.captcha_image
    if not image_url:
        for path in CAPTCHA_PATHS:
            probe = _origin(spec.url) + path
            res = client.get(probe)
            if res.status == 200 and res.text[:4] not in ("<!DO", "<htm"):
                image_url = probe
                break
    if not image_url:
        return gate, "gambar captcha tidak ditemukan"

    image = client.get(image_url)
    answer = (ask(image_url, image.text.encode("utf-8", "replace")) or "").strip()
    if not answer:
        return gate, "captcha kosong"

    field = gate.captcha_fields[0] if gate.captcha_fields else "captcha"
    if spec.json_body:
        payload = {name: value for name, value in spec.pairs(user, password)}
        payload[field] = answer
        body = json.dumps(payload)
    else:
        from urllib.parse import urlencode
        pairs = spec.pairs(user, password) + [(field, answer)]
        body = urlencode(pairs)

    res = client.request(spec.method, spec.url, data=body,
                         headers={"Content-Type": "application/json"
                                  if spec.json_body
                                  else "application/x-www-form-urlencoded"})
    again = gate_mod.from_json(res.status, res.text.encode("utf-8", "replace"))
    if again.kind == gate_mod.NONE and again.ok:
        return again, "captcha diterima"
    return again, "captcha ditolak"


def _resolve(client: HttpClient, spec: LoginSpec, res: HttpResult,
             user: str, password: str, pin: str,
             ask) -> Tuple[HttpResult, gate_mod.Gate, str]:
    gate = gate_mod.from_json(res.status, res.text.encode("utf-8", "replace"))
    note = ""

    if gate.kind == gate_mod.PIN:
        gate, note = _solve_pin(client, spec, gate, pin)
        if gate.kind == gate_mod.NONE and gate.ok:
            res = client.get(spec.url)
    elif gate.kind == gate_mod.CAPTCHA:
        gate, note = _solve_captcha(client, spec, gate, user, password, ask)
        if gate.kind == gate_mod.NONE and gate.ok:
            res = client.get(spec.url)
    return res, gate, note


def login(client: HttpClient, spec: LoginSpec, user: str,
          password: str, pin: str = "", ask=None) -> AuthResult:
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

    res, gate, note = _resolve(client, spec, res, user, password,
                               pin or str(CFG.get("pin") or ""),
                               ask or CFG.get("ask"))
    text = res.text
    cookies = client.export_cookies()
    final_url = res.header("location") or res.url
    suffix = f" ({note})" if note else ""

    if gate.kind == gate_mod.PIN:
        return AuthResult(False, "PIN required: " + note, res.status,
                          cookies, final_url, gate.kind)
    if gate.kind == gate_mod.CAPTCHA:
        return AuthResult(False, "captcha required: " + note, res.status,
                          cookies, final_url, gate.kind)

    if spec.fail_marker and spec.fail_marker in text:
        return AuthResult(False, "failure marker present" + suffix, res.status,
                          cookies, final_url, gate.kind)
    if spec.ok_marker:
        ok = spec.ok_marker in text
        return AuthResult(ok, "ok marker " + ("found" if ok else "missing") + suffix,
                          res.status, cookies, final_url, gate.kind)
    if gate.kind == gate_mod.NONE and gate.ok:
        return AuthResult(True, "gate resolved" + suffix, res.status,
                          cookies, final_url, gate.kind)

    new_cookies = {k: v for k, v in cookies.items() if before.get(k) != v}
    left_login = urlsplit(final_url).path != urlsplit(spec.url).path
    if new_cookies or (left_login and res.status < 400):
        return AuthResult(True, "session established" + suffix, res.status,
                          cookies, final_url, gate.kind)
    return AuthResult(False, "no new cookie and no redirect" + suffix, res.status,
                      cookies, final_url, gate.kind)
