"""OpenAPI / Swagger document -> live URL mapping.

A spec is the best route list a target can hand you: every path, its parameters
and their locations, without crawling a thing. This module reads a JSON document
(OpenAPI 3 or Swagger 2), substitutes path templates, and returns endpoints with
their query parameter names.

Only JSON is supported. YAML needs a parser, and the project stays stdlib-only.

Nothing here sends a request. Anything outside the scope is dropped later by the
engine, not here.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit

from core.poc_util import Endpoint

SPEC_VERSION = 1
MAX_PARAMS = 12

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

TEMPLATE = re.compile(r"\{([^{}]+)\}")
SAFE_NAME = re.compile(r"[^A-Za-z0-9_\-]+")


class SpecError(Exception):
    """Raised when a document is not a usable spec."""


@dataclass
class SpecStats:
    paths: int = 0
    operations: int = 0
    mapped: int = 0
    skipped_no_path: int = 0
    capped: int = 0
    refs_missing: int = 0


def load_spec(path: str | Path) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise SpecError(f"cannot read spec: {exc}") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SpecError(f"spec is not JSON (YAML needs converting): {exc}") from None
    if not isinstance(data, dict):
        raise SpecError("spec is not a JSON object")
    if not isinstance(data.get("paths"), dict):
        raise SpecError("spec has no paths object")
    return data


def _prefix(spec: dict) -> str:
    """Base path from servers[0] or basePath, as a bare prefix."""
    servers = spec.get("servers")
    if isinstance(servers, list) and servers:
        raw = (servers[0] or {}).get("url") or ""
        parts = urlsplit(raw)
        path = parts.path if parts.netloc else raw
    else:
        path = spec.get("basePath") or ""
    path = "/" + str(path).strip("/") if str(path).strip("/") else ""
    return path


def _resolve(node: dict, spec: dict) -> dict:
    """Follow one level of local $ref, for parameter objects."""
    ref = node.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return node
    target: object = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(target, dict) or part not in target:
            return {}
        target = target[part]
    return target if isinstance(target, dict) else {}


def _params(operation: dict, path_item: dict, spec: dict,
            stats: SpecStats) -> List[str]:
    found: List[str] = []
    for holder in (path_item, operation):
        raw = holder.get("parameters")
        if not isinstance(raw, list):
            continue
        for item in raw:
            if not isinstance(item, dict):
                continue
            param = _resolve(item, spec)
            if not param:
                stats.refs_missing += 1
                continue
            if str(param.get("in") or "").lower() != "query":
                continue
            name = SAFE_NAME.sub("_", str(param.get("name") or "")).strip("_")
            if name and name not in found:
                found.append(name)
    return found[:MAX_PARAMS]


def _concretise(path: str) -> str:
    def replace(match: re.Match) -> str:
        name = SAFE_NAME.sub("_", match.group(1)).strip("_") or "id"
        return "1" if name else "1"

    out = TEMPLATE.sub(replace, path)
    return out if out.startswith("/") else "/" + out


def map_spec(path: str | Path, base_url: str, *,
             limit: int = 200) -> Tuple[List[Endpoint], SpecStats]:
    spec = load_spec(path)
    stats = SpecStats()
    endpoints: List[Endpoint] = []
    seen: set = set()

    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    prefix = _prefix(spec)

    for raw_path, item in (spec.get("paths") or {}).items():
        stats.paths += 1
        if len(endpoints) >= limit:
            stats.capped += 1
            continue
        if not isinstance(item, dict):
            item = _resolve(item, spec)
        if not item:
            stats.skipped_no_path += 1
            continue

        concrete = _concretise(str(raw_path))
        for method in METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            stats.operations += 1
            params = _params(operation, item, spec, stats)
            url = f"{origin}{prefix}{concrete}"
            if params:
                url += "?" + "&".join(f"{quote(name)}=" for name in params)
            key = (url.split("?")[0], tuple(params))
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(Endpoint(
                url=url, params=list(params),
                source_ref=f"{path}#{method}",
                note=f"{method.upper()} {raw_path}"))
            stats.mapped += 1
            if len(endpoints) >= limit:
                break

    return endpoints, stats
