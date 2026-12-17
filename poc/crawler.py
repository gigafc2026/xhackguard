"""One-level crawler constrained by scope: links, query params, forms."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import List, Optional
from urllib.parse import urljoin, urlsplit, urlunsplit, parse_qsl

from core.http_client import HttpClient
from core.poc_util import Endpoint, same_origin
from core.scope import Scope

TOKEN_HINTS = ("csrf", "token", "nonce", "_wpnonce", "authenticity", "xsrf")
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff",
            ".woff2", ".ttf", ".mp4", ".mp3", ".pdf", ".zip", ".gz")


class _Parser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: List[str] = []
        self.forms: List[dict] = []
        self._form: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "link") and attrs.get("href"):
            self.links.append(urljoin(self.base, attrs["href"]))
        if tag in ("script", "iframe") and attrs.get("src"):
            self.links.append(urljoin(self.base, attrs["src"]))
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
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _clean(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def crawl(client: HttpClient, base: str, max_pages: int = 40,
          allow_external: bool = False,
          scope: Optional[Scope] = None) -> List[Endpoint]:
    """Collect endpoints one level deep.

    The queue is deduped separately from the endpoint list: a page that echoes
    another page (a proxy, a fetch endpoint) would otherwise enqueue the same
    URLs forever while the endpoint count never grows.
    """
    endpoints: List[Endpoint] = []
    seen = set()
    queued = set()

    def in_scope(url: str) -> bool:
        if scope is not None:
            return scope.allows(url)
        return allow_external or same_origin(url, base)

    def add(url: str, **kw) -> None:
        url = _clean(url)
        if url in seen or not in_scope(url):
            return
        if urlsplit(url).path.lower().endswith(SKIP_EXT):
            return
        seen.add(url)
        params = [name for name, _ in
                  parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        endpoints.append(Endpoint(url=url, params=params, **kw))

    queue: List[str] = []

    def enqueue(url: str) -> None:
        url = _clean(url)
        if url in queued or len(queue) >= max_pages:
            return
        queued.add(url)
        queue.append(url)

    add(base)
    enqueue(base)

    while queue and len(endpoints) < max_pages:
        page = queue.pop(0)
        res = client.get(page)
        if res.error or res.blocked or "html" not in res.header("content-type"):
            continue
        parser = _Parser(page)
        try:
            parser.feed(res.text)
        except Exception:
            continue
        for link in parser.links:
            if len(endpoints) >= max_pages:
                break
            add(link)
            if "?" in link:
                enqueue(link)
        for form in parser.forms:
            action = _clean(form["action"])
            if not in_scope(action):
                continue
            if form["method"] == "GET":
                add(action, params=form["fields"])
            else:
                endpoints.append(Endpoint(
                    url=action, method=form["method"], form_fields=form["fields"],
                    has_token=form["has_token"], enctype=form["enctype"]))
    return endpoints
