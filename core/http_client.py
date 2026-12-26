"""
XHackGuard - HTTP client for PoC mode
=====================================

Small, dependency-free wrapper over urllib with the guardrails an active
verifier needs: scope enforcement, request budget, rate limit, optional
redirect following, TLS toggle, cookie jar, response cache, retry on pressure,
and a full request/response record for the report.

Nothing here is destructive on its own - the caller decides the method.

Budget discipline
-----------------
``push_budget`` narrows the budget for the duration of one module, so a single
greedy module cannot spend the whole run. ``pop_budget`` restores it. The stack
form only suits a sequential run; with workers, each thread instead calls
``set_thread_cap`` and the cap travels with that thread.

Retries are not charged to the budget: one logical request reserves one slot,
however many attempts it takes.
"""

from __future__ import annotations

import contextlib
import gzip
import http.cookiejar
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional

from .scope import Scope

MAX_BODY = 512 * 1024
DEFAULT_UA = "XHackGuard-PoC/1.1 (+static analyzer, authorised testing)"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
RETRY_STATUS = (429, 503)


class BudgetExceeded(Exception):
    """Raised when the request budget for the run is spent."""


@dataclass
class HttpResult:
    url: str
    method: str
    status: int = 0
    reason: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    error: str = ""
    cached: bool = False
    blocked: bool = False
    attempts: int = 1
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: bytes = b""
    dry_run: bool = False

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.header("content-type")
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400

    def snippet(self, limit: int = 600) -> str:
        return " ".join(self.text.split())[:limit]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpClient:
    def __init__(self, *, timeout: float = 10.0, verify_tls: bool = True,
                 follow_redirects: bool = False, rate: float = 4.0,
                 max_requests: int = 400, headers: Optional[Dict[str, str]] = None,
                 cookie: str = "", user_agent: str = DEFAULT_UA,
                 proxy: str = "", scope: Optional[Scope] = None,
                 state=None, cache_ttl: float = 300.0,
                 retries: int = 2, max_retry_wait: float = 30.0,
                 dry_run: bool = False):
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.follow_redirects = follow_redirects
        self.rate = max(0.0, rate or 0.0)
        self.max_requests = max_requests
        self.retries = max(0, int(retries or 0))
        self.max_retry_wait = max(0.0, float(max_retry_wait or 0.0))
        self.headers = dict(headers or {})
        self.cookie = cookie
        self.user_agent = user_agent
        self.proxy = proxy
        self.scope = scope
        self.state = state
        self.cache_ttl = cache_ttl
        self.dry_run = bool(dry_run)
        self.count = 0
        self.blocked = 0
        self.cached = 0
        self.retried = 0
        self.records: List[HttpResult] = []
        self._jar = http.cookiejar.CookieJar()
        self._lock = threading.Lock()
        self._local = threading.local()
        self._next_slot = 0.0
        self._openers: Dict[bool, urllib.request.OpenerDirector] = {}
        self._budget_stack: List[int] = []

    # -- budget / pacing --------------------------------------------------- #
    def _reserve(self) -> None:
        with self._lock:
            if self.count >= self.max_requests:
                raise BudgetExceeded(f"request budget of {self.max_requests} exhausted")
            cap = getattr(self._local, "cap", None)
            used = getattr(self._local, "used", 0)
            if cap is not None and used >= cap:
                raise BudgetExceeded(f"module cap of {cap} requests reached")
            self._local.used = used + 1
            self.count += 1
            if self.rate:
                now = time.monotonic()
                slot = max(self._next_slot, now)
                self._next_slot = slot + (1.0 / self.rate)
                wait = slot - now
            else:
                wait = 0.0
        if wait > 0 and not self.dry_run:
            time.sleep(wait)

    def push_budget(self, requests: int) -> None:
        """Narrow the budget to ``requests`` more requests, keeping the old one."""
        with self._lock:
            self._budget_stack.append(self.max_requests)
            self.max_requests = min(
                self.max_requests, self.count + max(1, int(requests)))

    def pop_budget(self) -> None:
        with self._lock:
            if self._budget_stack:
                self.max_requests = self._budget_stack.pop()

    @contextlib.contextmanager
    def budget_scope(self, requests: int) -> Iterator["HttpClient"]:
        self.push_budget(requests)
        try:
            yield self
        finally:
            self.pop_budget()

    def set_thread_cap(self, requests: int) -> None:
        """Cap requests made from this thread; used when modules run in parallel."""
        self._local.cap = max(1, int(requests))
        self._local.used = 0

    def clear_thread_cap(self) -> None:
        self._local.cap = None
        self._local.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.count)

    # -- cookie snapshot --------------------------------------------------- #
    def export_cookies(self) -> Dict[str, str]:
        return {cookie.name: cookie.value for cookie in self._jar}

    def import_cookies(self, mapping: Dict[str, str]) -> None:
        if mapping:
            self.cookie = "; ".join(f"{k}={v}" for k, v in mapping.items())

    # -- cache ------------------------------------------------------------- #
    def _auth_token(self, headers: Dict[str, str]) -> str:
        return (headers.get("Authorization") or headers.get("Cookie")
                or self.cookie or "")

    def _cache_key(self, method: str, url: str, headers: Dict[str, str]) -> str:
        if not self.state or self.cache_ttl <= 0 or method not in SAFE_METHODS:
            return ""
        return self.state.cache_key(method, url, self._auth_token(headers))

    # -- transport --------------------------------------------------------- #
    def _opener(self, follow: bool) -> urllib.request.OpenerDirector:
        with self._lock:
            opener = self._openers.get(follow)
            if opener is not None:
                return opener
            handlers: List[urllib.request.BaseHandler] = [
                urllib.request.HTTPCookieProcessor(self._jar),
            ]
            if self.proxy:
                handlers.append(urllib.request.ProxyHandler(
                    {"http": self.proxy, "https": self.proxy}))
            if not follow:
                handlers.append(_NoRedirect())
            ctx = ssl.create_default_context()
            if not self.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
            self._openers[follow] = opener
            return opener

    def _attempt(self, method: str, url: str, body, hdrs: Dict[str, str],
                 follow: bool) -> HttpResult:
        req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
        started = time.perf_counter()
        result = HttpResult(url=url, method=method)
        result.request_headers = dict(hdrs)
        result.request_body = body or b""
        try:
            with self._opener(follow).open(req, timeout=self.timeout) as resp:
                result.status = resp.status
                result.reason = resp.reason or ""
                result.headers = {k.lower(): v for k, v in resp.headers.items()}
                result.body = self._read(resp)
        except urllib.error.HTTPError as exc:
            result.status = exc.code
            result.reason = str(exc.reason or "")
            result.headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            try:
                result.body = self._read(exc)
            except Exception:
                result.body = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
        except (urllib.error.URLError, socket.timeout, ssl.SSLError,
                ConnectionError, TimeoutError) as exc:
            result.error = f"{type(exc).__name__}: {exc}"
        except Exception as exc:  # pragma: no cover - defensive
            result.error = f"{type(exc).__name__}: {exc}"
        finally:
            result.elapsed = time.perf_counter() - started
        return result

    @staticmethod
    def _retryable(result: HttpResult) -> bool:
        if result.error:
            return True
        return result.status in RETRY_STATUS

    def _backoff(self, result: HttpResult, attempt: int) -> float:
        wait = 0.0
        raw = (result.header("retry-after") or "").strip()
        if raw:
            try:
                wait = float(raw)
            except ValueError:
                wait = 0.0
        if wait <= 0:
            wait = 0.5 * (2 ** attempt)
        return min(wait, self.max_retry_wait) if self.max_retry_wait else wait

    def request(self, method: str, url: str, *, data=None,
                headers: Optional[Dict[str, str]] = None,
                follow: Optional[bool] = None) -> HttpResult:
        method = method.upper()

        if self.scope is not None and not self.scope.allows(url):
            result = HttpResult(url=url, method=method, error="out of scope",
                                blocked=True)
            with self._lock:
                self.blocked += 1
                self.records.append(result)
            return result

        merged_headers = dict(headers or {})
        key = "" if self.dry_run else self._cache_key(method, url, merged_headers)
        if key:
            hit = self.state.get_cached(key, self.cache_ttl)
            if hit is not None:
                with self._lock:
                    self.cached += 1
                    self.records.append(hit)
                return hit

        self._reserve()
        follow = self.follow_redirects if follow is None else follow

        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        hdrs.update(self.headers)
        if self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        for header_name, value in merged_headers.items():
            if value is not None:
                hdrs[header_name] = value

        body = data.encode("utf-8") if isinstance(data, str) else data
        if self.dry_run:
            planned = HttpResult(
                url=url, method=method, status=0, reason="",
                headers={}, body=b"", elapsed=0.0, error="", blocked=True,
                attempts=1, request_headers=dict(hdrs),
                request_body=body or b"", dry_run=True)
            with self._lock:
                self.records.append(planned)
            return planned
        allowed = self.retries if method in SAFE_METHODS else 0
        result = None
        attempt = 0
        while True:
            result = self._attempt(method, url, body, hdrs, follow)
            result.attempts = attempt + 1
            if attempt >= allowed or not self._retryable(result):
                break
            delay = self._backoff(result, attempt)
            with self._lock:
                self.retried += 1
            time.sleep(delay)
            attempt += 1

        with self._lock:
            self.records.append(result)
        if key and not result.error and result.status < 400:
            self.state.put_cached(key, result)
        return result

    @staticmethod
    def _read(resp) -> bytes:
        raw = resp.read(MAX_BODY)
        enc = (resp.headers.get("Content-Encoding") or "").lower()
        try:
            if enc == "gzip":
                raw = gzip.decompress(raw)
            elif enc == "deflate":
                raw = zlib.decompress(raw)
        except Exception:
            pass
        return raw[:MAX_BODY]

    def get(self, url: str, **kw) -> HttpResult:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw) -> HttpResult:
        return self.request("HEAD", url, **kw)

    def options(self, url: str, **kw) -> HttpResult:
        return self.request("OPTIONS", url, **kw)

    def post(self, url: str, **kw) -> HttpResult:
        return self.request("POST", url, **kw)

    def close(self) -> None:
        with self._lock:
            self._openers.clear()
            self._budget_stack.clear()
