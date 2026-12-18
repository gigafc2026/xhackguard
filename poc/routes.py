"""
Static report -> live URL mapping
=================================

Reads a JSON report produced by ``--json``, opens each flagged source line and
extracts the route that encloses it plus the request parameter used there. The
result is a small list of concrete URLs, so PoC modules can test exactly the
places static analysis already suspects instead of crawling blindly.

Nothing here sends a request. Mapping is pure file work and fails soft: an
unreadable file, a missing route or a finding without a parameter simply
produces fewer endpoints.

When a finding sits in a script that carries no route annotation at all
(plain PHP, ASP, JSP and friends) the file path itself is the route, so the
relative path is used instead. That fallback never fires when an annotation
is present.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from core.poc_util import Endpoint

ROUTE_PATTERNS = [
    re.compile(r"""@\w+\.(?:route|get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\b(?:app|router|server|api|bp|blueprint)\.(?:get|post|put|delete|patch|all)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""Route::(?:get|post|put|delete|patch|any)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?['"]([^'"]+)['"]"""),
    re.compile(r"""\[Http(?:Get|Post|Put|Delete|Patch)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""^\s*(?:get|post|put|delete|patch)\s+['"]([^'"]+)['"]"""),
    re.compile(r"""\bpath\(\s*r?['"]([^'"]+)['"]"""),
    re.compile(r"""\burl\(\s*r?['"]([^'"]+)['"]"""),
]

PARAM_PATTERNS = [
    re.compile(r"""\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['"]([A-Za-z0-9_\-]+)['"]\s*\]"""),
    re.compile(r"""request\.(?:args|GET|form|POST|values)\.get\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""request\.(?:args|GET|form|POST|values)\[\s*['"]([^'"]+)['"]"""),
    re.compile(r"""req\.(?:query|params|body)\.([A-Za-z0-9_]+)"""),
    re.compile(r"""req\.(?:query|params|body)\[\s*['"]([^'"]+)['"]"""),
    re.compile(r"""request\.getParameter\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""Request\.(?:QueryString|Form|Params)\[\s*['"]([^'"]+)['"]"""),
    re.compile(r"""params\[:([A-Za-z0-9_]+)\]"""),
    re.compile(r"""r\.URL\.Query\(\)\.Get\(\s*['"]([^'"]+)['"]"""),
]

PATH_PARAM = re.compile(r"<(?:\w+:)?(\w+)>|:(\w+)|\{(\w+)\}")
SAFE_PARAM = re.compile(r"[^A-Za-z0-9_\-]+")
ROUTE_SEARCH_UP = 250

# Extensions the web server executes directly, so the file path is a route.
WEB_EXTENSIONS = {
    ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".phar",
    ".asp", ".aspx", ".ashx", ".asmx",
    ".jsp", ".jspx", ".do", ".action",
    ".cgi", ".pl", ".cfm", ".cfml",
    ".html", ".htm", ".shtml",
}

# Document-root directories that never appear in the public URL.
WEB_ROOT_SEGMENTS = {
    "public", "public_html", "www", "wwwroot", "htdocs",
    "web", "html", "site", "dist", "build", "static", "assets",
}


@dataclass
class MapStats:
    findings: int = 0
    mapped: int = 0
    derived: int = 0
    skipped_no_file: int = 0
    skipped_no_route: int = 0
    skipped_no_param: int = 0
    outside_root: int = 0


# --------------------------------------------------------------------------- #
# report reading
# --------------------------------------------------------------------------- #
def load_report(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("scan report is not a JSON object")
    return data


def iter_findings(report: dict) -> Iterable[dict]:
    flat = report.get("findings_flat")
    if isinstance(flat, list):
        for item in flat:
            if isinstance(item, dict):
                yield item
        return
    for result in report.get("results") or []:
        for item in (result or {}).get("findings") or []:
            if isinstance(item, dict):
                yield item


# --------------------------------------------------------------------------- #
# source access
# --------------------------------------------------------------------------- #
def _root_of(report: dict, override: Optional[str]) -> Optional[Path]:
    if override:
        path = Path(override)
        return path if path.is_dir() else path.parent
    target = Path(report.get("target") or "")
    if not target.exists():
        return None
    return target if target.is_dir() else target.parent


def _read_lines(root: Path, file: str) -> Optional[List[str]]:
    candidate = Path(file)
    if not candidate.is_absolute():
        candidate = root / file
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    if not resolved.is_file():
        return None
    try:
        return resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


# --------------------------------------------------------------------------- #
# extraction
# --------------------------------------------------------------------------- #
def _route_at(lines: Sequence[str], index: int) -> Optional[Tuple[str, int]]:
    start = max(0, index - ROUTE_SEARCH_UP)
    for pos in range(index, start - 1, -1):
        for pattern in ROUTE_PATTERNS:
            match = pattern.search(lines[pos])
            if match:
                return match.group(1), pos + 1
    for pos, line in enumerate(lines):
        for pattern in ROUTE_PATTERNS:
            match = pattern.search(line)
            if match:
                return match.group(1), pos + 1
    return None


def _derive_route(root: Path, file: str) -> Optional[str]:
    """Use the file path itself as the route for server-executed scripts."""
    candidate = Path(file)
    if not candidate.is_absolute():
        candidate = root / file
    try:
        rel = candidate.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    if rel.suffix.lower() not in WEB_EXTENSIONS:
        return None
    parts = [part for part in rel.parts if part not in ("", ".")]
    if not parts:
        return None
    while len(parts) > 1 and parts[0].lower() in WEB_ROOT_SEGMENTS:
        parts.pop(0)
    return "/" + "/".join(parts)


def _params_around(lines: Sequence[str], index: int, radius: int = 3) -> List[str]:
    found: List[str] = []
    for pos in range(max(0, index - radius), min(len(lines), index + radius + 1)):
        for pattern in PARAM_PATTERNS:
            for match in pattern.finditer(lines[pos]):
                name = match.group(1)
                if name and name not in found:
                    found.append(name)
    return found


def _concretise(route: str) -> Tuple[str, List[str]]:
    params: List[str] = []

    def replace(match: re.Match) -> str:
        name = match.group(1) or match.group(2) or match.group(3) or "id"
        name = SAFE_PARAM.sub("_", name).strip("_") or "id"
        if name not in params:
            params.append(name)
        return "1"

    path = PATH_PARAM.sub(replace, route)
    if not path.startswith("/"):
        path = "/" + path
    return path, params


def _origin(base_url: str) -> Tuple[str, str]:
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    prefix = parts.path.rstrip("/") if parts.path not in ("", "/") else ""
    return origin, prefix


def _compose(origin: str, prefix: str, path: str, params: Sequence[str]) -> str:
    url = f"{origin}{prefix}{path}"
    if params:
        query = "&".join(f"{quote(p)}=" for p in params)
        url = f"{url}?{query}"
    return url


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #
def map_report(report_path: str | Path, base_url: str, *,
               root_override: Optional[str] = None,
               limit: int = 200) -> Tuple[List[Endpoint], MapStats]:
    report = load_report(report_path)
    root = _root_of(report, root_override)
    origin, prefix = _origin(base_url)
    stats = MapStats()
    endpoints: List[Endpoint] = []
    seen: set = set()

    if root is None:
        raise FileNotFoundError(
            "scan target from the report is gone; pass --map-root")

    for finding in iter_findings(report):
        stats.findings += 1
        if len(endpoints) >= limit:
            break
        file = (finding.get("file") or "").strip()
        if not file:
            stats.skipped_no_file += 1
            continue
        lines = _read_lines(root, file)
        if lines is None:
            stats.outside_root += 1
            continue
        try:
            index = max(0, int(finding.get("line") or 1) - 1)
        except (TypeError, ValueError):
            index = 0
        if index >= len(lines):
            index = len(lines) - 1

        located = _route_at(lines, index)
        if located is None:
            derived = _derive_route(root, file)
            if derived is None:
                stats.skipped_no_route += 1
                continue
            route = derived
            route_line = index + 1
            stats.derived += 1
        else:
            route, route_line = located

        path, path_params = _concretise(route)
        params = _params_around(lines, index) or path_params
        if not params and not path_params:
            stats.skipped_no_param += 1
            continue

        url = _compose(origin, prefix, path, params)
        key = (url.split("?")[0], tuple(params))
        if key in seen:
            continue
        seen.add(key)
        endpoints.append(Endpoint(
            url=url, params=list(params),
            source_ref=f"{file}:{index + 1}",
            note=f"{finding.get('title', '')} (route line {route_line})"))
        stats.mapped += 1

    return endpoints, stats
