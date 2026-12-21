"""Sesi otomatis untuk PoC: lewati challenge WAF, lalu login.

Dipanggil dari tab PoC sebelum modul berjalan, supaya pengguna cukup mengisi
URL dan akun. Browser dipakai hanya untuk mendapatkan cookie yang sah; login
dilakukan lewat HTTP biasa memakai cookie itu.

Semua kegagalan bersifat lunak: fungsi mengembalikan objek Session dengan
catatan, tidak pernah melempar, sehingga PoC tetap bisa jalan sebagai tamu.
"""
from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

LOGIN_PATHS = ("/json/post/ceklogin", "/ceklogin", "/login", "/auth/login", "/api/login")
OK_MARKERS = (b"redirect_index", b'"status_code"')
BAD_MARKERS = (b"salah", b"wrong", b"invalid", b"gagal", b"failed", b"error")
CRED_PAIRS = (("entered_login", "entered_password"), ("username", "password"),
              ("email", "password"), ("user", "pass"))


@dataclass
class Session:
    cookie: str = ""
    user_agent: str = UA
    logged_in: bool = False
    count: int = 0
    note: str = ""


def _ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(url, cookie="", ua=UA, body=None, headers=None):
    h = {"User-Agent": ua,
         "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
         "Accept-Language": "en-US,en;q=0.9",
         "Connection": "keep-alive"}
    if cookie:
        h["Cookie"] = cookie
    h.update(headers or {})
    req = urllib.request.Request(url, data=body, headers=h,
                                 method="POST" if body else "GET")
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_ctx()))
    try:
        with opener.open(req, timeout=25) as resp:
            return resp.status, resp.read(300_000)
    except urllib.error.HTTPError as exc:
        return exc.code, (exc.read(120_000) if exc.fp else b"")
    except Exception:
        return 0, b""


def warm(url: str) -> Session:
    """Buka target di browser, tunggu challenge selesai, ambil cookienya."""
    session = Session()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        session.note = "playwright tidak terpasang"
        return session

    pw = sync_playwright().start()
    browser = pw.chromium.launch(headless=True)
    try:
        context = browser.new_context(viewport={"width": 1366, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=60000)
        for _ in range(40):
            if "just a moment" not in page.title().lower():
                break
            page.wait_for_timeout(1000)
        session.user_agent = page.evaluate("navigator.userAgent") or UA
        jar = context.cookies()
        session.count = len(jar)
        session.cookie = "; ".join(f"{c['name']}={c['value']}" for c in jar)
    except Exception as exc:
        session.note = f"browser gagal: {exc}"
    finally:
        try:
            browser.close()
            pw.stop()
        except Exception:
            pass
    return session


def _token(base: str, cookie: str, ua: str) -> str:
    _, body = _request(base + "/", cookie, ua)
    match = re.search(rb'name="csrf-token" content="([^"]+)"', body)
    return match.group(1).decode() if match else ""


def prepare(url: str, account: str = "") -> Session:
    """Sesi siap pakai: cookie dari browser plus login bila akun diberikan."""
    base = url.rstrip("/")
    session = warm(base)
    if not account or ":" not in account:
        return session

    user, _, password = account.partition(":")
    token = _token(base, session.cookie, session.user_agent)
    json_headers = {"Content-Type": "application/json",
                    "Accept": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                    "Referer": base + "/"}
    if token:
        json_headers["X-CSRF-TOKEN"] = token

    for path in LOGIN_PATHS:
        body = json.dumps({"entered_login": user,
                           "entered_password": password}).encode()
        status, resp = _request(base + path, session.cookie,
                                session.user_agent, body, json_headers)
        low = resp.lower()
        if status in (200, 302) and any(m in resp for m in OK_MARKERS) \
                and not any(b in low for b in BAD_MARKERS):
            session.logged_in = True
            session.note = "login json " + path
            return session

    form_headers = {"Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "text/html", "Referer": base + "/"}
    for path in LOGIN_PATHS:
        for user_key, pass_key in CRED_PAIRS:
            body = urllib.parse.urlencode(
                {user_key: user, pass_key: password, "_token": token}).encode()
            status, resp = _request(base + path, session.cookie,
                                    session.user_agent, body, form_headers)
            if status in (200, 302) and not any(b in resp.lower() for b in BAD_MARKERS):
                session.logged_in = True
                session.note = "login form " + path
                return session

    session.note = "semua percobaan login gagal"
    return session
