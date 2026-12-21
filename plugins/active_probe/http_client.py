"""Sesi HTTP dengan cookie jar, jeda, retry, dan deteksi challenge WAF."""
from __future__ import annotations

import http.cookiejar
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path

CHALLENGE_MARKERS = (b"Just a moment", b"cf-mitigated", b"__cf_chl")


class Session:
    def __init__(self, base_url: str, user_agent: str, delay: float = 0.25,
                 retries: int = 2, insecure: bool = True):
        self.base = base_url.rstrip("/")
        self.ua = user_agent
        self.delay = delay
        self.retries = retries
        self.requests = 0
        self.token = ""
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=ctx),
        )

    def inject(self, cookies: dict) -> None:
        """Masukkan cookie hasil browser ke jar."""
        host = urllib.parse_host(self.base)
        for name, value in (cookies or {}).items():
            c = http.cookiejar.Cookie(
                0, name, value, None, False, host, False, False, "/", True,
                False, None, False, None, None, {})
            self.jar.set_cookie(c)

    def url(self, path: str) -> str:
        return path if path.startswith("http") else self.base + path

    def _headers(self, extra, method: str) -> dict:
        h = {
            "User-Agent": self.ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": self.base + "/",
            "Connection": "keep-alive",
        }
        if self.token and method != "GET":
            h["X-CSRF-TOKEN"] = self.token
            h["X-Requested-With"] = "XMLHttpRequest"
        h.update(extra or {})
        return h

    def fetch(self, path: str, method: str = "GET", body: bytes | None = None,
              headers: dict | None = None) -> tuple[int, bytes]:
        last = (0, b"")
        for attempt in range(self.retries + 1):
            if self.delay:
                time.sleep(self.delay)
            req = urllib.request.Request(
                self.url(path), data=body, method=method,
                headers=self._headers(headers, method))
            self.requests += 1
            try:
                with self.opener.open(req, timeout=25) as resp:
                    data = resp.read(400_000)
                    if self._challenged(resp.status, data):
                        last = (resp.status, data)
                        time.sleep(2.5 * (attempt + 1))
                        continue
                    return resp.status, data
            except urllib.error.HTTPError as exc:
                data = exc.read(200_000) if exc.fp else b""
                if self._challenged(exc.code, data):
                    last = (exc.code, data)
                    time.sleep(2.5 * (attempt + 1))
                    continue
                return exc.code, data
            except Exception:
                time.sleep(1.5 * (attempt + 1))
                last = (0, b"")
        return last

    @staticmethod
    def _challenged(status: int, data: bytes) -> bool:
        return status == 403 and any(m in data[:4000] for m in CHALLENGE_MARKERS)


def urllib.parse_host(base: str) -> str:
    from urllib.parse import urlsplit
    return urlsplit(base).hostname or ""
