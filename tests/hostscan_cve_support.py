"""Fixtures, local feed HTTP server and cache helpers for CVE tests."""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan.cve.cache import CveCache  # noqa: E402
from hostscan.cve.feeds import (  # noqa: E402
    DEFAULT_EPSS_API,
    normalize_nvd_payload,
    parse_apache_advisories,
    parse_epss_payload,
    parse_kev_payload,
    parse_nginx_advisories,
)
from hostscan.cve.products import (  # noqa: E402
    APACHE_HTTPD,
    NGINX,
    OPENSSH,
)

CVE_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "hostscan" / "cve"


def fixture_path(name: str) -> Path:
    return CVE_FIXTURES / name


def load_bytes(name: str) -> bytes:
    return fixture_path(name).read_bytes()


def load_text(name: str) -> str:
    return fixture_path(name).read_text(encoding="utf-8")


def load_json(name: str):
    return json.loads(load_text(name))


def nvd_handler(query):
    criteria = (query.get("virtualMatchString") or [""])[0]
    if "openbsd:openssh" in criteria:
        return load_json("nvd_openbsd_openssh.json")
    if "f5:nginx" in criteria:
        return load_json("nvd_f5_nginx.json")
    if "apache:http_server" in criteria:
        return load_json("nvd_apache_http_server.json")
    return {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
            "vulnerabilities": []}


def epss_handler(query):
    requested = set(filter(None, (query.get("cve") or [""])[0].split(",")))
    payload = load_json("epss.json")
    filtered = dict(payload)
    filtered["data"] = [item for item in payload["data"]
                        if item["cve"] in requested]
    filtered["total"] = len(filtered["data"])
    return filtered


def feed_routes():
    return {
        "nvd": nvd_handler,
        "kev": load_json("kev.json"),
        "epss": epss_handler,
        "vendor/nginx": load_text("nginx_advisories.html"),
        "vendor/apache": load_json("apache_advisories.json"),
    }


class FeedHTTPServer:
    """Loopback HTTP server for feed download tests."""

    def __init__(self, routes=None, fail_paths=None):
        self.routes = dict(routes if routes is not None else feed_routes())
        self.fail_paths = set(fail_paths or [])
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path.lstrip("/")
                query = urllib.parse.parse_qs(parsed.query)
                headers = {key.lower(): value
                           for key, value in self.headers.items()}
                outer.requests.append(
                    {"path": path, "query": query, "headers": headers,
                     "raw_path": self.path})
                if path in outer.fail_paths:
                    body = b"fixture failure"
                    self.send_response(500)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                route = outer.routes.get(path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status = 200
                if callable(route):
                    result = route(query)
                else:
                    result = route
                if isinstance(result, tuple):
                    status, result = result[0], result[1]
                if isinstance(result, (dict, list)):
                    body = json.dumps(result).encode("utf-8")
                elif isinstance(result, str):
                    body = result.encode("utf-8")
                else:
                    body = bytes(result or b"")
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
            daemon=True)
        self._thread.start()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}/{path.lstrip('/')}"

    def sources(self):
        return {
            "nvd": self.url("nvd"),
            "kev": self.url("kev"),
            "epss": self.url("epss"),
            "vendor_nginx": self.url("vendor/nginx"),
            "vendor_apache_httpd": self.url("vendor/apache"),
        }

    def requests_for(self, path: str):
        path = path.lstrip("/")
        return [item for item in self.requests if item["path"] == path]

    def close(self):
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def prepare_cache(cache_dir, *, now: float = None,
                  vendor: bool = True) -> CveCache:
    """Write normalized fixture docs into a CveCache (offline test setup)."""
    stamp = float(now if now is not None else time.time())
    cache = CveCache(cache_dir)
    checked_ids = set()
    for ref, name in (
        (OPENSSH, "nvd_openbsd_openssh.json"),
        (NGINX, "nvd_f5_nginx.json"),
        (APACHE_HTTPD, "nvd_apache_http_server.json"),
    ):
        doc = normalize_nvd_payload(load_json(name), ref, fetched_at=stamp)
        cache.write_product(ref, doc)
        checked_ids.update(record["id"] for record in doc["cves"])
    kev_doc = parse_kev_payload(load_json("kev.json"), fetched_at=stamp)
    cache.write_kev(kev_doc)
    checked_ids.update(kev_doc["vulnerabilities"])
    entries = parse_epss_payload(load_json("epss.json"), fetched_at=stamp)
    checked_ids.update(entries)
    if vendor:
        nginx_adv = parse_nginx_advisories(load_text("nginx_advisories.html"))
        cache.write_vendor("nginx", {
            "source": "vendor_nginx", "source_url": "fixture://nginx",
            "fetched_at": stamp, "count": len(nginx_adv),
            "advisories": nginx_adv,
        })
        checked_ids.update(nginx_adv)
        apache_adv = parse_apache_advisories(load_json("apache_advisories.json"))
        cache.write_vendor("apache_httpd", {
            "source": "vendor_apache_httpd", "source_url": "fixture://apache",
            "fetched_at": stamp, "count": len(apache_adv),
            "advisories": apache_adv,
        })
        checked_ids.update(apache_adv)
    # Simulate a cache written after EPSS was checked for all known CVEs,
    # including CVEs without an EPSS row (e.g. CVE-2026-99999).
    checked = {cve: stamp for cve in sorted(checked_ids)}
    cache.write_epss({
        "source": "first_epss", "source_url": DEFAULT_EPSS_API,
        "fetched_at": stamp, "entries": entries, "checked": checked,
    })
    return cache
