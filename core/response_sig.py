"""Response normalisation and soft-404 detection.

Many targets answer 200 with a friendly page for every path that does not
exist. A module that only checks "did it return 200" then reports the whole
internet. This module reduces a response to a signature with the volatile parts
removed, so a probe can be compared against a known-missing path.

Short pages need a second rule: a similarity ratio collapses when the text is
only a sentence or two, so a short reference also matches by containment.
Nothing here sends a request; the engine probes once per run.
"""

from __future__ import annotations

import hashlib
import re
from typing import Tuple

MAX_TEXT = 20000
MATCH_THRESHOLD = 0.92
CONTAIN_LIMIT = 400

_WS = re.compile(r"\s+")
_TAG = re.compile(r"<[^>]*>")
_NUM = re.compile(r"\b\d+\b")
_HEX = re.compile(r"\b[0-9a-f]{8,}\b")
_UA = re.compile(r"\b(?:mozilla|chrome|safari|edge|gecko)/[\w.\-]+", re.I)


def normalize(text: str) -> str:
    """Strip markup, numbers, tokens and case so two pages can be compared."""
    if not text:
        return ""
    flat = _TAG.sub(" ", text)
    flat = _HEX.sub("#", flat)
    flat = _NUM.sub("#", flat)
    flat = _UA.sub("ua", flat)
    flat = _WS.sub(" ", flat).strip().lower()
    return flat[:MAX_TEXT]


def digest(text: str) -> str:
    return hashlib.sha1(normalize(text).encode("utf-8", "replace")).hexdigest()


def length_bucket(size: int) -> int:
    return size // 64


def similarity(left: str, right: str) -> float:
    from difflib import SequenceMatcher
    a = normalize(left)
    b = normalize(right)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def signature(result) -> Tuple[int, int, str]:
    text = getattr(result, "text", "") or ""
    return (getattr(result, "status", 0) or 0,
            length_bucket(len(text)),
            digest(text))


class Soft404:
    """A known-missing path, remembered so look-alike responses are ignored."""

    def __init__(self, status: int = 0, text: str = "", url: str = ""):
        self.status = status
        self.text = text
        self.url = url

    @classmethod
    def from_result(cls, result) -> "Soft404":
        return cls(getattr(result, "status", 0) or 0,
                   getattr(result, "text", "") or "",
                   getattr(result, "url", "") or "")

    @property
    def usable(self) -> bool:
        return self.status in (200, 301, 302, 400, 404, 410, 500)

    def looks_like(self, result, threshold: float = MATCH_THRESHOLD) -> bool:
        """True when result is indistinguishable from the missing path."""
        if not self.usable or result is None:
            return False
        if getattr(result, "blocked", False) or getattr(result, "error", ""):
            return False
        if (getattr(result, "status", 0) or 0) != self.status:
            return False

        base = normalize(self.text)
        probe = normalize(getattr(result, "text", "") or "")
        if not base:
            return not probe
        if base == probe:
            return True
        if len(base) < CONTAIN_LIMIT and base in probe:
            return True
        return similarity(base, probe) >= threshold

    def describe(self) -> str:
        return (f"{self.status} on {self.url or 'probe path'} "
                f"({len(self.text)} bytes)")


def is_soft(soft, result, threshold: float = MATCH_THRESHOLD) -> bool:
    """Convenience wrapper that tolerates a missing Soft404."""
    return bool(soft) and soft.looks_like(result, threshold)
