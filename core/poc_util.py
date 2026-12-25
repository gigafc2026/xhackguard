"""Shared helpers for PoC plugins: URL surgery, param choice, diffing."""

from __future__ import annotations

import difflib
import html
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

PARAM_HINTS = {
    "sqli": ("id", "uid", "pid", "item", "product", "cat", "category", "page",
             "num", "n", "order", "sort", "user", "account", "record", "row",
             "offset", "limit", "year", "month", "code"),
    "xss": ("q", "s", "search", "query", "name", "keyword", "term", "msg",
            "message", "title", "lang", "ref", "error", "text", "comment"),
    "lfi": ("file", "path", "page", "template", "tpl", "view", "include", "doc",
            "document", "download", "dir", "folder", "load", "read", "img"),
    "redirect": ("next", "url", "redirect", "redirect_to", "redirect_uri", "return",
                 "returnurl", "return_url", "r", "dest", "destination", "target",
                 "to", "continue", "callback", "goto", "out"),
    "ssrf": ("url", "uri", "src", "source", "target", "host", "domain", "site",
             "link", "image", "avatar", "webhook", "callback", "feed", "rss",
             "api", "proxy", "fetch", "remote"),
    "upload": ("file", "upload", "attachment", "image", "avatar", "photo", "doc"),
}

AUTH_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key",
                "proxy-authorization"}


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    form_fields: List[str] = field(default_factory=list)
    has_token: bool = False
    enctype: str = ""
    source_ref: str = ""
    note: str = ""

    @property
    def is_form(self) -> bool:
        return self.method.upper() == "POST"


def split_url(url: str) -> Tuple[str, List[Tuple[str, str]], str]:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), \
        parse_qsl(parts.query, keep_blank_values=True), parts.fragment


def replace_param(url: str, name: str, value: str) -> str:
    base, pairs, fragment = split_url(url)
    out, replaced = [], False
    for key, old in pairs:
        if key == name and not replaced:
            out.append((key, value))
            replaced = True
        else:
            out.append((key, old))
    if not replaced:
        out.append((name, value))
    query = urlencode(out, quote_via=quote, safe="")
    parts = urlsplit(base)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, fragment))


def pick_params(endpoints: Sequence[Endpoint], target: str, kind: str,
                limit: int = 10) -> List[Tuple[str, str]]:
    """Rank (url, param) candidates.

    Endpoints derived from a static report win: their parameters are the ones
    the code actually reads. Otherwise hint matches come first and arbitrary
    parameters last.
    """
    hints = PARAM_HINTS.get(kind, ())
    base, pairs, _ = split_url(target)
    candidates: List[Tuple[int, int, str, str]] = []
    order = 0
    for name, _value in pairs:
        candidates.append((0 if name.lower() in hints else 2, order, base, name))
        order += 1
    for endpoint in endpoints:
        for name in endpoint.params:
            if endpoint.source_ref:
                score = 0
            else:
                score = 0 if name.lower() in hints else 2
            candidates.append((score, order, endpoint.url, name))
            order += 1
    candidates.sort(key=lambda row: (row[0], row[1]))
    seen, out = set(), []
    for _score, _order, url, name in candidates:
        key = (url.split("?")[0], name)
        if key in seen:
            continue
        seen.add(key)
        out.append((url, name))
        if len(out) >= limit:
            break
    return out


def normalize(text: str, limit: int = 6000) -> str:
    text = text[:limit].lower()
    text = re.sub(r"\b[0-9a-f]{8,}\b", "#", text)
    text = re.sub(r"\b\d{2,}\b", "#", text)
    text = re.sub(r"\s+", " ", text)
    return html.unescape(text).strip()


def similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, normalize(a), normalize(b)).ratio()


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for key, value in headers.items():
        if key.lower() in AUTH_HEADERS:
            value = value[:18] + ("..." if len(value) > 18 else "")
        out[key] = value
    return out


def same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)


def slug(text: str, limit: int = 48) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:limit] or "poc"


CURL_SKIP = {"accept-encoding", "connection", "content-length"}


def _sent_cookie(result, cookie: str) -> str:
    headers = getattr(result, "request_headers", None) or {}
    for key, value in headers.items():
        if key.lower() == "cookie" and value:
            return value
    return cookie or ""


def curl_command(result, cookie: str = "") -> str:
    """Reproducible curl command for one recorded exchange."""
    parts = ["curl -sk -i", f"-X {result.method}"]
    headers = getattr(result, "request_headers", None) or {}
    for key, value in headers.items():
        low = key.lower()
        if low in CURL_SKIP or low == "cookie":
            continue
        parts.append("-H " + shlex.quote(f"{key}: {value}"))
    cookie_value = _sent_cookie(result, cookie)
    if cookie_value:
        parts.append("-H " + shlex.quote("Cookie: " + cookie_value))
    body = getattr(result, "request_body", b"") or b""
    if body:
        parts.append("--data " + shlex.quote(body.decode("utf-8", "replace")))
    parts.append(shlex.quote(result.url))
    return " ".join(parts)


def simple_curl(method: str, url: str, cookie: str = "") -> str:
    parts = ["curl -sk -i", f"-X {(method or 'GET').upper()}"]
    if cookie:
        parts.append("-H " + shlex.quote("Cookie: " + cookie))
    parts.append(shlex.quote(url))
    return " ".join(parts)


def raw_request(result, cookie: str = "") -> str:
    parts = urlsplit(result.url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    lines = [f"{result.method} {target} HTTP/1.1", f"Host: {parts.netloc}"]
    headers = getattr(result, "request_headers", None) or {}
    seen = set()
    for key, value in headers.items():
        low = key.lower()
        if low in ("host", "accept-encoding", "connection", "content-length"):
            continue
        lines.append(f"{key}: {value}")
        seen.add(low)
    cookie_value = _sent_cookie(result, cookie)
    if cookie_value and "cookie" not in seen:
        lines.append("Cookie: " + cookie_value)
    body = getattr(result, "request_body", b"") or b""
    if body:
        lines += ["", body.decode("utf-8", "replace")[:2000]]
    return "\n".join(lines)


def raw_response(result, limit: int = 4000) -> str:
    lines = [f"HTTP/1.1 {result.status} {result.reason}".rstrip()]
    for key, value in (result.headers or {}).items():
        lines.append(f"{key}: {value}")
    lines += ["", (result.text or "")[:limit]]
    return "\n".join(lines)
