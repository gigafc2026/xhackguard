"""Compare a probe response against a baseline response.

Every differential module asks the same question in a different accent: did the
response change because of *my* input, or because the page always looks like
this? This module answers it once, so sql i, lfi, redirect and their relatives
do not each reinvent a threshold.

The verdict is deliberately blunt. ``different`` and ``structural`` are the
only interesting outcomes, and ``soft`` beats both: a probe that lands on the
missing-page template proves nothing, however different it looks.

Tokens are collected for everything except ``identical`` and ``same``, because
an error signature usually arrives as a small edit inside an otherwise
unchanged page.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

from . import response_sig

IDENTICAL = 0.999
SAME = 0.995
SIMILAR = 0.9
LENGTH_JUMP = 0.25
MAX_TOKENS = 40
MIN_TOKEN = 3

_TOKEN = re.compile(r"[a-z][a-z0-9_.-]{%d,}" % (MIN_TOKEN - 1))


@dataclass
class Diff:
    """How a probe response differs from its baseline."""

    status_changed: bool = False
    similarity: float = 1.0
    length_delta: int = 0
    soft: bool = False
    verdict: str = "same"
    new_tokens: List[str] = field(default_factory=list)
    lost_tokens: List[str] = field(default_factory=list)

    @property
    def interesting(self) -> bool:
        """True when the change is worth a finding."""
        if self.soft:
            return False
        return self.verdict in ("different", "structural")

    def describe(self) -> str:
        bits = [f"verdict={self.verdict}",
                f"similarity={self.similarity:.3f}",
                f"delta={self.length_delta:+d}"]
        if self.status_changed:
            bits.append("status changed")
        if self.soft:
            bits.append("matches the missing-page template")
        if self.new_tokens:
            bits.append("new: " + ", ".join(self.new_tokens[:6]))
        return "; ".join(bits)


def _tokens(text: str) -> set:
    return set(_TOKEN.findall(response_sig.normalize(text)))


def compare(baseline, probe, soft=None,
            soft_threshold: float = 0.92) -> Diff:
    """Classify the difference between a baseline and a probe response."""
    diff = Diff()
    if baseline is None or probe is None:
        diff.verdict = "different"
        return diff

    base_text = getattr(baseline, "text", "") or ""
    probe_text = getattr(probe, "text", "") or ""
    base_status = getattr(baseline, "status", 0) or 0
    probe_status = getattr(probe, "status", 0) or 0

    diff.status_changed = base_status != probe_status
    diff.length_delta = len(probe_text) - len(base_text)

    if getattr(probe, "blocked", False) or getattr(probe, "error", ""):
        diff.verdict = "different"
        return diff

    diff.soft = response_sig.is_soft(soft, probe, soft_threshold)
    if diff.soft:
        diff.verdict = "soft"
        return diff

    diff.similarity = response_sig.similarity(base_text, probe_text)
    if diff.similarity >= IDENTICAL:
        diff.verdict = "identical"
    elif diff.status_changed:
        diff.verdict = "structural"
    elif abs(diff.length_delta) > max(32, len(base_text) * LENGTH_JUMP):
        diff.verdict = "structural"
    elif diff.similarity >= SAME:
        diff.verdict = "same"
    elif diff.similarity >= SIMILAR:
        diff.verdict = "similar"
    else:
        diff.verdict = "different"

    if diff.verdict not in ("identical", "same"):
        base_tokens = _tokens(base_text)
        probe_tokens = _tokens(probe_text)
        diff.new_tokens = sorted(probe_tokens - base_tokens)[:MAX_TOKENS]
        diff.lost_tokens = sorted(base_tokens - probe_tokens)[:MAX_TOKENS]
    return diff


def tokens_only_in(probe, baseline, limit: int = MAX_TOKENS) -> List[str]:
    """Words the probe introduced, for error-signature matching."""
    if probe is None or baseline is None:
        return []
    fresh = _tokens(getattr(probe, "text", "") or "") - \
        _tokens(getattr(baseline, "text", "") or "")
    return sorted(fresh)[:limit]
