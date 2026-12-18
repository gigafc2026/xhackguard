"""Credential store keyed by host.

The point is that you fill this in once per environment and then only type the
host. Matching runs from most to least specific: netloc with port, host alone,
then a ``*.domain`` wildcard. A hit fills login URL, fields, account A and
cookie, but only where the command line left them empty.

Secrets never appear in the log; only the matched key does.
"""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path
from typing import Dict, List
from urllib.parse import urljoin, urlsplit

VERSION = 1
FIELDS = ("user", "password", "cookie", "login_url", "login_fields")


class CredsError(Exception):
    """Raised when a store cannot be read."""


def load(path: str | Path) -> Dict[str, dict]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise CredsError(f"cannot read credential store: {exc}") from None
    except ValueError as exc:
        raise CredsError(f"credential store is not JSON: {exc}") from None
    if not isinstance(data, dict):
        raise CredsError("credential store is not a JSON object")
    if data.get("version") != VERSION:
        raise CredsError(f"unsupported credential store version: {data.get('version')}")
    hosts = data.get("hosts")
    if not isinstance(hosts, dict):
        raise CredsError("credential store has no hosts object")

    clean: Dict[str, dict] = {}
    for key, entry in hosts.items():
        if not isinstance(entry, dict):
            continue
        item = {name: entry[name] for name in FIELDS if name in entry}
        if item:
            clean[str(key).strip().lower()] = item
    return clean


def _host_parts(url: str):
    parts = urlsplit(url)
    return parts.netloc.lower(), (parts.hostname or "").lower()


def match(hosts: Dict[str, dict], url: str) -> dict:
    """Entry for this URL, or an empty dict."""
    netloc, host = _host_parts(url)
    if netloc and netloc in hosts:
        return hosts[netloc]
    if host and host in hosts:
        return hosts[host]
    for key, entry in hosts.items():
        if key.startswith("*.") and host and fnmatch.fnmatch(host, key):
            return entry
    return {}


def absolute(url: str, base: str) -> str:
    """Make a stored login path absolute against the target."""
    if not url:
        return ""
    if "://" in url:
        return url
    return urljoin(base, url)


def fields_of(entry: dict) -> List[str]:
    raw = entry.get("login_fields")
    if isinstance(raw, list):
        return [str(item) for item in raw if item]
    return []


def describe(entry: dict, key: str = "") -> str:
    """Short, secret-free summary for the log."""
    bits = []
    if entry.get("user"):
        bits.append("user")
    if entry.get("password"):
        bits.append("password")
    if entry.get("cookie"):
        bits.append("cookie")
    if entry.get("login_url"):
        bits.append("login url")
    joined = ", ".join(bits) or "empty entry"
    return f"{key or 'matched entry'} ({joined})"
