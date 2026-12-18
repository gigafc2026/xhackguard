"""HAR export and import.

Export turns the recorded exchanges into a HAR 1.2 file a browser or a proxy
viewer can open. Import takes URLs from a capture made elsewhere, so a session
that needed a real browser can seed a run without replaying the whole thing.

Import reads request URLs only; headers and bodies from the capture are not
replayed, because the cookie jar of the run is the one that counts.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

from core.poc_util import Endpoint

MAX_URLS = 200
MAX_PARAMS = 12


class HarError(Exception):
    """Raised when a capture cannot be read."""


@dataclass
class HarStats:
    entries: int = 0
    usable: int = 0
    duplicated: int = 0
    capped: int = 0


# --------------------------------------------------------------------------- #
# export
# --------------------------------------------------------------------------- #
def _entry(result) -> dict:
    request = getattr(result, "request", None)
    url = getattr(request, "url", None) or getattr(result, "url", "")
    method = getattr(request, "method", None) or getattr(result, "method", "GET")
    elapsed = float(getattr(result, "elapsed", 0.0) or 0.0) * 1000
    body = getattr(result, "body", b"") or b""
    headers = [{"name": k, "value": str(v)}
               for k, v in (getattr(result, "headers", {}) or {}).items()]

    return {
        "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "time": round(elapsed, 3),
        "request": {
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": headers,
            "queryString": [{"name": k, "value": v}
                            for k, v in _query(url).items()],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": int(getattr(result, "status", 0) or 0),
            "statusText": getattr(result, "reason", "") or "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": headers,
            "content": {
                "size": len(body),
                "mimeType": (getattr(result, "headers", {}) or {}).get(
                    "content-type", "application/octet-stream"),
                "text": body.decode("utf-8", "replace")[:20000],
            },
            "redirectURL": (getattr(result, "headers", {}) or {}).get("location", ""),
            "headersSize": -1,
            "bodySize": len(body),
        },
        "cache": {},
        "timings": {"send": 0, "wait": round(elapsed, 3), "receive": 0},
    }


def _query(url: str) -> Dict[str, str]:
    raw = urlsplit(url).query
    out: Dict[str, str] = {}
    for piece in raw.split("&"):
        if "=" in piece:
            key, value = piece.split("=", 1)
            out[key] = value
    return out


def build(records, target: str) -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "XHackGuard-PoC", "version": "1.1.0"},
            "pages": [{"startedDateTime": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "id": "run",
                "title": target}],
            "entries": [_entry(result) for result in records],
        }
    }


def write(path: str | Path, records, target: str) -> str:
    text = json.dumps(build(records, target), indent=2, ensure_ascii=False)
    Path(path).write_text(text, encoding="utf-8")
    return text


# --------------------------------------------------------------------------- #
# import
# --------------------------------------------------------------------------- #
def load_urls(path: str | Path, limit: int = MAX_URLS) -> Tuple[List[Endpoint], HarStats]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise HarError(f"cannot read capture: {exc}") from None
    except ValueError as exc:
        raise HarError(f"capture is not JSON: {exc}") from None

    entries = ((data or {}).get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise HarError("capture has no log.entries list")

    stats = HarStats()
    endpoints: List[Endpoint] = []
    seen = set()

    for entry in entries:
        stats.entries += 1
        request = (entry or {}).get("request") or {}
        raw = str(request.get("url") or "")
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            continue
        url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        key = (parts.netloc.lower(), parts.path or "/", parts.query)
        if key in seen:
            stats.duplicated += 1
            continue
        seen.add(key)

        params = [quote(name) for name in _query(url)][:MAX_PARAMS]
        endpoints.append(Endpoint(
            url=url, params=params,
            source_ref=f"{path}#{request.get('method', 'GET')}",
            note=str(request.get("method") or "GET")))
        stats.usable += 1
        if len(endpoints) >= limit:
            stats.capped = len(entries) - stats.entries
            break

    return endpoints, stats
