"""Crawler dengan cakupan dari dokumen, bukan dari host.

Tautan absolut ke host lain dipromosikan bila host itu benar-benar dipakai
aplikasi, yaitu bila ia muncul pada dua tautan ber-query. Tautan keluar
sekali lewat seperti situs pasaran tidak ikut, jadi cakupan tidak melebar.

Selain href dan src, diambil juga onclick, nilai option, dan URL di dalam
skrip, karena banyak rute hanya hidup di sana. Templat rute berisi kata
placeholder diisi dari nilai yang dipanen di halaman itu sendiri.

Setiap URL dicatat ke buku besar: dipakai, atau dilewati beserta alasannya.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from core.http_client import HttpClient
from core.poc_util import Endpoint, same_origin
from core.scope import Scope

TOKEN_HINTS = ("csrf", "token", "nonce", "_wpnonce", "authenticity", "xsrf")

IMAGE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
             ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".pdf", ".zip", ".gz")
ASSET_EXT = (".css", ".js")
CACHE_KEYS = ("v", "ver", "version", "ts", "_", "t")

APP_EXT = (".php", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".do", ".action")

THIRD_PARTY = ("google", "gstatic", "googleapis", "facebook", "fbcdn",
               "twitter", "cloudflare", "cdnjs", "jsdelivr", "unpkg",
               "doubleclick", "googletagmanager", "hotjar", "youtube")

VALUE_HINTS = ("pool", "market", "pasar", "pasaran", "shio", "kategori",
               "cat", "game", "jenis", "tipe", "type")
NUMERIC_HINTS = ("id", "p", "page", "halaman", "cat", "cat_id", "pasar",
                 "shio", "no", "nomor", "kode", "pool", "market", "result")

TEMPLATE_WORDS = ("pasar", "pasaran", "shio", "param", "id", "kode", "pool",
                  "market", "cat", "game")
NUMERIC_RANGE = 15
MAX_VALUES = 40
MAX_DEPTH = 3

LEDGER: List[dict] = []

BLOCK = re.compile("<script[^>]*>(.*?)</" + "script>", re.S | re.I)

ONCLICK_URL = re.compile(
    r"(?:location(?:\.href)?\s*=\s*|showdetil\(|loadData\(|open\(|go\(|"
    r"window\.open\()\s*['\"]([^'\"]{1,300})['\"]", re.I)
SCRIPT_URL = re.compile(
    r"(?:fetch\(|url\s*:\s*|action\s*:\s*|href\s*=\s*)\s*['\"]"
    r"((?:https?://|/)[^'\"\s<>]{1,300})['\"]", re.I)
QUOTED_PATH = re.compile(r"['\"]((?:https?://|/)[^'\"\s<>]{1,300})['\"]")
NUMERIC_TEXT = re.compile(r"\b\d{4,6}\b")


class _Parser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: List[str] = []
        self.forms: List[dict] = []
        self.values: List[str] = []
        self.templates: List[str] = []
        self.numbers: List[str] = []
        self._form: Optional[dict] = None
        self._select_hint = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag in ("a", "link") and attrs.get("href"):
            self.links.append(urljoin(self.base, attrs["href"]))
        if tag in ("script", "iframe") and attrs.get("src"):
            self.links.append(urljoin(self.base, attrs["src"]))
        for key in ("data-url", "data-href", "data-action", "data-src"):
            if attrs.get(key):
                self.links.append(urljoin(self.base, attrs[key]))

        onclick = attrs.get("onclick") or ""
        if onclick:
            for found in ONCLICK_URL.findall(onclick):
                if "/" in found or "?" in found:
                    self.links.append(urljoin(self.base, found))
                else:
                    self.values.append(found.strip())

        if tag == "select":
            hint = (attrs.get("name") or attrs.get("id") or "").lower()
            self._select_hint = hint if any(h in hint for h in VALUE_HINTS) else ""

        if tag == "option":
            value = (attrs.get("value") or "").strip()
            if value and self._select_hint:
                self.values.append(value)

        if tag == "form":
            self._form = {
                "action": urljoin(self.base, attrs.get("action") or self.base),
                "method": (attrs.get("method") or "GET").upper(),
                "enctype": attrs.get("enctype") or "",
                "fields": [],
                "has_token": False,
            }

        if tag in ("input", "textarea", "select") and self._form is not None:
            name = attrs.get("name")
            if name:
                self._form["fields"].append(name)
                if any(hint in name.lower() for hint in TOKEN_HINTS):
                    self._form["has_token"] = True
            if (attrs.get("type") or "").lower() == "file":
                self._form["enctype"] = "multipart/form-data"

    def handle_endtag(self, tag):
        if tag == "select":
            self._select_hint = ""
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def feed_script(self, text: str) -> None:
        for found in SCRIPT_URL.findall(text) + QUOTED_PATH.findall(text):
            self.links.append(urljoin(self.base, found))
        for found in QUOTED_PATH.findall(text):
            parts = [p for p in found.split("/") if p]
            if any(p.lower() in TEMPLATE_WORDS for p in parts):
                self.templates.append(found)

    def feed_text(self, text: str) -> None:
        for found in NUMERIC_TEXT.findall(text)[:MAX_VALUES]:
            self.numbers.append(found)


def _clean(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _worth_keeping(url: str) -> bool:
    path = urlsplit(url).path.lower()
    query = urlsplit(url).query
    if path.endswith(IMAGE_EXT):
        return False
    if path.endswith(ASSET_EXT):
        if not query:
            return False
        keys = {k for k, _ in parse_qsl(query, keep_blank_values=True)}
        return bool(keys - set(CACHE_KEYS))
    return True


def _template_urls(template: str, values: Dict[str, Set[str]]) -> List[str]:
    parts = template.split("/")
    pool: List[str] = list(values.get("option", ())) + list(values.get("number", ()))
    if not pool:
        return []
    slots = [i for i, part in enumerate(parts)
             if part and part.lower() in TEMPLATE_WORDS]
    if not slots:
        return []
    filled: List[str] = []
    for value in pool[:3]:
        copy = list(parts)
        for slot in slots:
            copy[slot] = value
        filled.append("/".join(copy))
    return filled


def crawl(client: HttpClient, base: str, max_pages: int = 40,
          allow_external: bool = False, scope: Optional[Scope] = None,
          seed_hosts=(), max_hosts: int = 5,
          ledger: Optional[List[dict]] = None) -> List[Endpoint]:
    """Kumpulkan endpoint, maksimal max_pages, dengan cakupan yang tumbuh
    hanya bila dokumen membuktikan host itu bagian dari aplikasi."""
    endpoints: List[Endpoint] = []
    seen: Set[str] = set()
    queued: Set[str] = set()
    queue: List[tuple] = []
    promoted: Dict[str, int] = {}
    values: Dict[str, Set[str]] = {"option": set(), "number": set()}

    base_host = urlsplit(base).netloc.lower()
    allowed: Set[str] = {base_host}
    for host in seed_hosts or ():
        if len(allowed) >= max_hosts:
            break
        host = (host or "").strip().lower()
        if host and host not in allowed:
            allowed.add(host)

    def log(url: str, status: str, reason: str = "") -> None:
        sink = LEDGER if ledger is None else ledger
        sink.append({"url": url, "status": status, "reason": reason})

    def third_party(url: str) -> bool:
        host = urlsplit(url).netloc.lower()
        return any(mark in host for mark in THIRD_PARTY)

    def note_host(url: str) -> None:
        host = urlsplit(url).netloc.lower()
        if not host or host in allowed or third_party(url):
            return
        parts = urlsplit(url)
        if not parts.query and not parts.path.lower().endswith(APP_EXT):
            return
        promoted[host] = promoted.get(host, 0) + 1

    def promote() -> None:
        while promoted and len(allowed) < max_hosts:
            host = max(promoted, key=promoted.get)
            if promoted.get(host, 0) < 2:
                return
            promoted.pop(host, None)
            allowed.add(host)
            log("https://" + host, "host", "dipromosikan dari dokumen")

    def in_scope(url: str) -> bool:
        host = urlsplit(url).netloc.lower()
        if scope is not None and scope.allows(url):
            return True
        if host in allowed:
            return True
        return bool(allow_external or same_origin(url, base))

    def add(url: str, **kw) -> None:
        url = _clean(url)
        note_host(url)
        if url in seen:
            return
        if not in_scope(url):
            log(url, "lewat", "host di luar cakupan")
            return
        if not _worth_keeping(url):
            log(url, "lewat", "aset statis tanpa parameter")
            return
        if len(endpoints) >= max_pages:
            log(url, "lewat", "batas halaman")
            return
        seen.add(url)
        params = [name for name, _ in
                  parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        endpoints.append(Endpoint(url=url, params=params, **kw))
        log(url, "pakai")

    def enqueue(url: str, depth: int) -> None:
        url = _clean(url)
        if url in queued or depth > MAX_DEPTH or len(queue) >= max_pages:
            return
        queued.add(url)
        queue.append((url, depth))

    add(base)
    enqueue(base, 0)

    while queue and len(endpoints) < max_pages:
        page, depth = queue.pop(0)
        res = client.get(page)
        if res.error or res.blocked:
            log(page, "lewat", "tidak terambil")
            continue
        if "html" not in (res.header("content-type") or ""):
            continue

        parser = _Parser(page)
        try:
            parser.feed(res.text)
            parser.close()
        except Exception:
            continue

        for script in BLOCK.findall(res.text):
            if len(script) > 20:
                parser.feed_script(script)
        parser.feed_text(res.text)

        for value in parser.values:
            if value and len(value) <= 60 and len(values["option"]) < MAX_VALUES:
                values["option"].add(value)
        for number in parser.numbers:
            if len(values["number"]) < MAX_VALUES:
                values["number"].add(number)

        for link in parser.links:
            add(link)
            if "?" in link and len(endpoints) < max_pages:
                enqueue(link, depth + 1)

        for template in parser.templates:
            for filled in _template_urls(urljoin(base, template), values):
                add(filled)

        for form in parser.forms:
            action = _clean(form["action"])
            if not in_scope(action):
                log(action, "lewat", "aksi form di luar cakupan")
                continue
            if form["method"] == "GET":
                add(action, params=form["fields"])
            else:
                endpoints.append(Endpoint(
                    url=action, method=form["method"],
                    form_fields=form["fields"], has_token=form["has_token"],
                    enctype=form["enctype"]))
                log(action, "pakai", "form " + form["method"])

        promote()

    _expand(endpoints, values, seen, max_pages,
            LEDGER if ledger is None else ledger)
    return endpoints


def _expand(endpoints: List[Endpoint], values: Dict[str, Set[str]],
            seen: Set[str], max_pages: int,
            ledger: Optional[List[dict]]) -> None:
    """Isi parameter numerik dengan nilai panen lalu rentang kecil."""
    pool: List[str] = list(values.get("option", ())) + list(values.get("number", ()))
    pool += [str(number) for number in range(1, NUMERIC_RANGE + 1)]

    for endpoint in list(endpoints):
        if len(endpoints) >= max_pages:
            return
        if not endpoint.params:
            continue
        if not any(hint in name.lower() for name in endpoint.params
                   for hint in NUMERIC_HINTS):
            continue
        parts = urlsplit(endpoint.url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        for value in pool:
            if len(endpoints) >= max_pages:
                return
            rebuilt = [(k, value if k in endpoint.params else v) for k, v in pairs]
            query = "&".join(f"{k}={v}" if v else k for k, v in rebuilt)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
            if url in seen:
                continue
            seen.add(url)
            endpoints.append(Endpoint(url=url, params=endpoint.params))
            if ledger is not None:
                ledger.append({"url": url, "status": "pakai",
                               "reason": "isi nilai parameter"})
