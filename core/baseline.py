"""Baseline of accepted PoC findings.

A gate that fires on findings you have already accepted gets switched off
within a week. The baseline stores the fingerprint of every accepted finding
so a run can report, and gate on, only what is new.

The file is plain JSON, sorted, and diff-friendly, so a baseline update is a
reviewable commit rather than an opaque blob.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Sequence, Set

from .poc_api import finding_fingerprints

VERSION = 1
KEY = "fingerprints"
ITEMS = "items"
ITEM_FIELDS = ("title", "severity", "status", "confidence", "plugin_id",
               "url", "method", "param", "cwe", "owasp", "description")


class BaselineError(Exception):
    """Raised when a baseline file cannot be read."""


def load(path: str | Path) -> Set[str]:
    """Read a baseline. A missing file is an empty baseline."""
    file = Path(path)
    if not file.exists():
        return set()
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {exc}") from None
    except ValueError as exc:
        raise BaselineError(f"baseline is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise BaselineError("baseline is not a JSON object")
    version = data.get("version")
    if version != VERSION:
        raise BaselineError(f"unsupported baseline version: {version}")
    prints = data.get(KEY)
    if not isinstance(prints, list):
        raise BaselineError("baseline has no fingerprint list")
    return {str(item) for item in prints if item}


def load_items(path: str | Path) -> dict:
    """Metadata stored beside the fingerprints, keyed by fingerprint."""
    file = Path(path)
    if not file.exists():
        return {}
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {exc}") from None
    except ValueError as exc:
        raise BaselineError(f"baseline is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise BaselineError("baseline is not a JSON object")
    if data.get("version") != VERSION:
        raise BaselineError(f"unsupported baseline version: {data.get('version')}")
    items = data.get(ITEMS)
    out = {}
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict) and item.get("fingerprint"):
                out[str(item["fingerprint"])] = item
    return out


def item_from_finding(finding) -> dict:
    """Compact metadata kept in the baseline for a resolved finding."""
    out = {"fingerprint": finding.fingerprint()}
    for name in ITEM_FIELDS:
        value = getattr(finding, name, "")
        if hasattr(value, "value"):
            value = value.value
        out[name] = value or ""
    return out


def save(path: str | Path, prints: Iterable[str], target: str = "",
         details: dict | None = None) -> None:
    payload = {
        "version": VERSION,
        "target": target,
        "fingerprints": sorted(set(prints)),
    }
    if details:
        payload[ITEMS] = sorted(
            (dict(item) for item in details.values()),
            key=lambda item: str(item.get("fingerprint", "")))
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    Path(path).write_text(text, encoding="utf-8")


def new_only(findings: Sequence, known: Set[str]) -> List[object]:
    """Findings whose fingerprints are not in the baseline."""
    return [f for f in findings if not (finding_fingerprints(f) & known)]


def merge(known: Set[str], findings: Iterable) -> Set[str]:
    """Baseline plus the fingerprints of these findings."""
    out = set(known)
    for finding in findings:
        out.update(finding_fingerprints(finding))
    return out


def stale(known: Set[str], findings: Iterable) -> Set[str]:
    """Baseline entries no longer produced by the target."""
    live = set()
    for finding in findings:
        live.update(finding_fingerprints(finding))
    return known - live
