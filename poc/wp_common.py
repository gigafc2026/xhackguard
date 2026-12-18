"""Shared gate for the WordPress modules.

The fingerprint writes ``_cms``. When it is present, the platform decides. When
it is absent, the only reason to run a WordPress module is that the operator
asked for it by name, which the engine records as ``explicit_plugins``.

Keeping the rule in one place stops the five modules from drifting apart.
"""

from __future__ import annotations

from core.poc_api import PocContext

WORD = "wordpress"
MIN_SCORE = 2


def wanted(ctx: PocContext) -> bool:
    """True when a WordPress module should spend requests."""
    cms = ctx.config.get("_cms") or {}
    if cms:
        return cms.get("name") == WORD and cms.get("score", 0) >= MIN_SCORE
    return bool(ctx.config.get("explicit_plugins"))
