"""Small version comparison helpers for CVE range matching.

Handles versions such as ``8.9p1`` (OpenSSH), ``1.24.0`` (nginx) and
``2.4.57`` (Apache). Tokens are compared as numbers when they are digits, so
``2.4.57`` is newer than ``2.4.9``.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

_TOKEN_RE = re.compile(r"\d+|[a-z]+", re.IGNORECASE)
_BRANCH_RE = re.compile(r"^[vV]?(\d+)\.(\d+)")


def version_tokens(text: str) -> List[Tuple[int, object]]:
    """Split a version into comparable tokens, or raise ValueError."""
    value = str(text or "").strip().lower()
    if not value:
        raise ValueError("empty version")
    if len(value) > 1 and value[0] == "v" and value[1].isdigit():
        value = value[1:]
    tokens: List[Tuple[int, object]] = []
    for match in _TOKEN_RE.finditer(value):
        token = match.group(0)
        if token.isdigit():
            tokens.append((0, int(token)))
        else:
            tokens.append((1, token))
    if not tokens:
        raise ValueError(f"unparseable version: {text!r}")
    return tokens


def compare_versions(left: str, right: str) -> int:
    """Return -1, 0 or 1. Raises ValueError for empty/unparseable input."""
    a = version_tokens(left)
    b = version_tokens(right)
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def version_sort_key(text: str) -> tuple:
    """Sort key for max()/sorted() over version strings."""
    return tuple(version_tokens(text))


def version_branch(text: str) -> Optional[Tuple[int, int]]:
    """Major.minor branch of a version (e.g. 1.30.8 -> (1, 30))."""
    match = _BRANCH_RE.match(str(text or "").strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def safe_compare(left, right) -> Optional[int]:
    """compare_versions that returns None instead of raising."""
    try:
        return compare_versions(str(left), str(right))
    except (TypeError, ValueError):
        return None
