"""Sesi otomatis untuk PoC: lewati WAF, login, lalu tangani gerbang.

Kredensial dikirim lebih dulu, baru apa yang diminta server digolongkan lewat
poc/gate.py. PIN dikirim sekali saja karena tiga kegagalan bisa mengunci akun;
captcha boleh diulang karena tidak mengunci.

Semua kegagalan bersifat lunak: fungsi mengembalikan Session dengan catatan,
tidak pernah melempar, sehingga PoC tetap bisa jalan sebagai tamu.

Scope dan budget
----------------
Bila ``scope`` diberikan, setiap URL (browser, token, login, PIN, captcha,
dan redirect) diperiksa lebih dulu; URL di luar scope tidak pernah dikirim.
Bila ``budget`` diberikan (objek dengan ``take() -> bool``), setiap request
memakai satu unit. ``Session.requests`` mencatat request yang benar-benar
dicoba, ``blocked`` catat yang ditolak scope, dan ``limit_reached`` menandai
budget yang habis. ``plan_requests`` membuat daftar langkah yang sama untuk
ringkasan rencana tanpa mengirim apa pun.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import gate as gate_mod

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

LOGIN_PATHS = ("/json/post/ceklogin", "/ceklogin", "/login", "/auth/login", "/api/login")
VERIF_PATHS = ("/json/post/verifpin", "/verifpin", "/json/post/verif_pin",
               "/json/post/pin", "/pin", "/otp")
CAPTCHA_PATHS = ("/captcha", "/json/captcha", "/securimage", "/kode")
PIN_KEYS = ("entered_pin", "pin", "otp", "verifpin", "code")
CRED_PAIRS = (("entered_login", "entered_password"), ("username", "password"),
              ("email", "password"), ("user", "pass"))
BAD_MARKERS = (b"salah", b"wrong", b"invalid", b"gagal", b"failed")

STORE = Path(__file__).with_name("pins.json")


@dataclass
class Session:
    cookie: str = ""
    user_agent: str = UA
    logged_in: bool = False
    count: int = 0
    note: str = ""
    gate: gate_mod.Gate = field(default_factory=lambda: gate_mod.Gate(gate_mod.UNKNOWN))
    hosts: list = field(default_factory=list)
    final_url: str = ""
    pin_ok: bool = False
    pin_len: int = gate_mod.DEFAULT_PIN_LEN
    gate_url: str = ""
    requests: int = 0
    blocked: int = 0
    limit_reached: bool = False

    def track(self, url: str) -> None:
        netloc = urlsplit(url).netloc.lower()
        if netloc and netloc not in self.hosts:
            self.hosts.append(netloc)


def plan_requests(url: str, account: str = "", scope=None) -> list:
    """Deterministic bootstrap requests in the order prepare() makes them.

    Browser warm sends one navigation to the target. With an account, the
    token fetch and the conventional login POST paths follow. The browser can
    also fetch subresources; warm() counts each of them at runtime. Gate steps
    (PIN and captcha) depend on the live response and are not listed here;
    they still pass the same scope check and budget during the run.
    """
    text = str(url or "").strip()
    if not text:
        return []
    base = text.rstrip("/")
    steps = [{"method": "GET", "url": text, "step": "browser"}]
    if account and ":" in account:
        steps.append({"method": "GET", "url": base + "/", "step": "token"})
        for path in LOGIN_PATHS:
            steps.append({"method": "POST", "url": base + path,
                          "step": "login"})
    if scope is not None:
        steps = [step for step in steps if scope.allows(step["url"])]
    return steps


def _ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _ScopeRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect whose target leaves the scope."""

    def __init__(self, scope):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.scope is not None and not self.scope.allows(newurl):
            raise urllib.error.HTTPError(
                newurl, code, "redirect out of scope", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _request(url, cookie="", ua=UA, body=None, headers=None, *,
             scope=None, budget=None, session=None):
    if scope is not None and not scope.allows(url):
        if session is not None:
            session.blocked += 1
            session.note = "out of scope: " + url
        return 0, {}, b""
    if budget is not None and not budget.take():
        if session is not None:
            session.limit_reached = True
            session.note = "request limit reached"
        return 0, {}, b""
    if session is not None:
        session.requests += 1
    h = {"User-Agent": ua,
         "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
         "Accept-Language": "en-US,en;q=0.9",
         "Connection": "keep-alive"}
    if cookie:
        h["Cookie"] = cookie
    h.update(headers or {})
    req = urllib.request.Request(url, data=body, headers=h,
                                 method="POST" if body else "GET")
    handlers = [urllib.request.HTTPSHandler(context=_ctx())]
    if scope is not None:
        handlers.append(_ScopeRedirect(scope))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, dict(resp.headers), resp.read(300_000)
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), (exc.read(120_000) if exc.fp else b"")
    except Exception:
        return 0, {}, b""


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


def _token(base: str, cookie: str, ua: str, *, scope=None, budget=None,
           session=None) -> str:
    _, _, body = _request(base + "/", cookie, ua, scope=scope,
                          budget=budget, session=session)
    match = re.search(rb'name="csrf-token" content="([^"]+)"', body)
    return match.group(1).decode() if match else ""


def warm(url: str, headless: bool = True, *, scope=None, budget=None) -> Session:
    """Buka target di browser, tunggu challenge, baca gerbang dari DOM."""
    session = Session()
    if scope is not None and not scope.allows(url):
        session.blocked += 1
        session.note = "target out of scope: " + url
        return session
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        session.note = "playwright tidak terpasang"
        return session
    remaining = getattr(budget, "remaining", None)
    if remaining is not None and remaining <= 0:
        session.limit_reached = True
        session.note = "request limit reached"
        return session

    pw = sync_playwright().start()
    browser = pw.chromium.launch(headless=headless)
    try:
        context = browser.new_context(viewport={"width": 1366, "height": 900})
        if scope is not None or budget is not None:
            def _route(route):
                target_url = route.request.url
                if not target_url.startswith(("http://", "https://")):
                    try:
                        route.continue_()
                    except Exception:
                        pass
                    return
                if scope is not None and not scope.allows(target_url):
                    session.blocked += 1
                    try:
                        route.abort()
                    except Exception:
                        pass
                    return
                if budget is not None and not budget.take():
                    session.limit_reached = True
                    session.note = "request limit reached"
                    try:
                        route.abort()
                    except Exception:
                        pass
                    return
                session.requests += 1
                try:
                    route.continue_()
                except Exception:
                    pass
            try:
                context.route("**/*", _route)
            except Exception:
                if budget is not None and not budget.take():
                    session.limit_reached = True
                    session.note = "request limit reached"
                    return session
                session.requests += 1
        else:
            session.requests += 1
        page = context.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=60000)
        for _ in range(40):
            if "just a moment" not in page.title().lower():
                break
            page.wait_for_timeout(1000)

        session.gate = gate_mod.from_dom(page)
        session.gate_url = page.url
        session.final_url = page.url
        session.track(page.url)

        if session.gate.kind == gate_mod.CAPTCHA and session.gate.widget:
            for _ in range(3):
                try:
                    page.click(f".{session.gate.widget} input, .{session.gate.widget}", timeout=3000)
                except Exception:
                    pass
                page.wait_for_timeout(4000)
                if gate_mod.from_dom(page).kind != gate_mod.CAPTCHA:
                    break

        session.user_agent = page.evaluate("navigator.userAgent") or UA
        jar = context.cookies()
        session.count = len(jar)
        session.cookie = "; ".join(f"{c['name']}={c['value']}" for c in jar)
    except Exception as exc:
        if not session.limit_reached:
            session.note = f"browser gagal: {exc}"
    finally:
        try:
            browser.close()
            pw.stop()
        except Exception:
            pass
    return session


def _login_headers(base: str, token: str) -> dict:
    headers = {"Content-Type": "application/json",
               "Accept": "application/json",
               "X-Requested-With": "XMLHttpRequest",
               "Referer": base + "/"}
    if token:
        headers["X-CSRF-TOKEN"] = token
    return headers


def _try_login(base: str, session: Session, user: str, password: str,
               token: str, *, scope=None, budget=None) -> str:
    """Kirim kredensial. Kembalikan path yang menjawab, atau string kosong."""
    for path in LOGIN_PATHS:
        if session.limit_reached:
            break
        body = json.dumps({"entered_login": user,
                           "entered_password": password}).encode()
        status, headers, resp = _request(base + path, session.cookie,
                                         session.user_agent, body,
                                         _login_headers(base, token),
                                         scope=scope, budget=budget,
                                         session=session)
        gate = gate_mod.from_json(status, resp)
        if gate.kind == gate_mod.UNKNOWN and any(b in resp.lower() for b in BAD_MARKERS):
            continue
        session.gate = gate
        session.track(headers.get("Location", "") or base)
        if gate.kind in (gate_mod.NONE, gate_mod.PIN, gate_mod.CAPTCHA):
            return path
    return ""


def _submit_pin(base: str, session: Session, login_path: str,
                pin: str, *, scope=None, budget=None) -> bool:
    if not gate_mod.valid_pin(pin, session.pin_len):
        session.note = (f"PIN harus {session.pin_len} digit angka, "
                        f"tidak dikirim supaya percobaan tidak terbuang")
        return False

    token = _token(base, session.cookie, session.user_agent, scope=scope,
                   budget=budget, session=session)
    headers = _login_headers(base, token)
    paths = []
    if "ceklogin" in login_path:
        paths.append(login_path.replace("ceklogin", "verifpin"))
    paths.extend(p for p in VERIF_PATHS if p not in paths)

    for path in paths:
        for key in PIN_KEYS[:2]:
            if session.limit_reached:
                break
            body = json.dumps({key: pin}).encode()
            status, resp_headers, resp = _request(
                base + path, session.cookie, session.user_agent, body, headers,
                scope=scope, budget=budget, session=session)
            gate = gate_mod.from_json(status, resp)
            if gate.kind == gate_mod.NONE and gate.ok:
                session.gate = gate
                session.pin_ok = True
                session.logged_in = True
                session.note = "login + PIN " + path
                session.track(resp_headers.get("Location", "") or base)
                save_pin(urlsplit(base).netloc, pin)
                return True
            if gate.kind == gate_mod.PIN:
                continue
    session.note = "PIN ditolak"
    return False


def _solve_captcha(base: str, session: Session, login_path: str,
                   user: str, password: str, token: str, ask, *,
                   scope=None, budget=None) -> bool:
    if ask is None:
        session.note = "captcha dibutuhkan, tidak ada penjawab"
        return False

    image_url = session.gate.captcha_image
    if not image_url:
        for path in CAPTCHA_PATHS:
            if session.limit_reached:
                break
            status, _, blob = _request(base + path, session.cookie,
                                       session.user_agent, scope=scope,
                                       budget=budget, session=session)
            if status == 200 and blob[:4] not in (b"<!DO", b"<htm"):
                image_url = base + path
                break
    if not image_url:
        session.note = "gambar captcha tidak ditemukan"
        return False

    _, _, blob = _request(image_url, session.cookie, session.user_agent,
                          headers={"Accept": "image/*"}, scope=scope,
                          budget=budget, session=session)
    if not blob and (session.blocked or session.limit_reached):
        session.note = ("request limit reached" if session.limit_reached
                        else "captcha image out of scope")
        return False
    answer = (ask(image_url, blob) or "").strip()
    if not answer:
        session.note = "captcha kosong"
        return False

    field = session.gate.captcha_fields[0] if session.gate.captcha_fields else "captcha"
    payload = {"entered_login": user, "entered_password": password, field: answer}
    body = json.dumps(payload).encode()
    status, headers, resp = _request(base + login_path, session.cookie,
                                     session.user_agent, body,
                                     _login_headers(base, token),
                                     scope=scope, budget=budget,
                                     session=session)
    gate = gate_mod.from_json(status, resp)
    session.gate = gate
    session.track(headers.get("Location", "") or base)
    if gate.kind == gate_mod.NONE and gate.ok:
        session.logged_in = True
        session.note = "login + captcha"
        return True
    return False


def prepare(url: str, account: str = "", pin: str = "",
            ask=None, headless: bool = True, *, scope=None,
            budget=None) -> Session:
    """Sesi siap pakai: cookie dari browser, login, lalu gerbang apa pun."""
    base = url.rstrip("/")
    if scope is not None and not scope.allows(url):
        session = Session()
        session.blocked += 1
        session.note = "target out of scope: " + url
        return session
    session = warm(url, headless=headless, scope=scope, budget=budget)
    if not account or ":" not in account:
        return session
    if session.note.startswith("target out of scope"):
        return session

    user, _, password = account.partition(":")
    token = _token(base, session.cookie, session.user_agent, scope=scope,
                   budget=budget, session=session)
    login_path = _try_login(base, session, user, password, token,
                            scope=scope, budget=budget)

    if not login_path:
        if session.limit_reached:
            session.note = "request limit reached"
        elif session.blocked:
            session.note = f"blocked by scope: {session.blocked} request(s)"
        else:
            session.note = session.note or "semua percobaan login gagal"
        return session

    if session.gate.kind == gate_mod.NONE and session.gate.ok:
        session.logged_in = True
        session.note = "login tanpa gerbang " + login_path
        return session

    if session.gate.kind == gate_mod.PIN:
        session.pin_len = session.gate.pin_len
        if not pin:
            pin = load_pin(urlsplit(base).netloc)
        _submit_pin(base, session, login_path, pin, scope=scope,
                    budget=budget)
        return session

    if session.gate.kind == gate_mod.CAPTCHA:
        _solve_captcha(base, session, login_path, user, password, token, ask,
                       scope=scope, budget=budget)
        return session

    session.note = "gerbang tidak dikenal: " + session.gate.detail
    return session
