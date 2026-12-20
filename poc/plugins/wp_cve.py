"""Version to CVE lookup for WordPress, from a committed table.

Hardened so nothing can raise at import: every path and every lookup happens
inside run(), and the WordPress gate is imported defensively. A missing or
unreadable table is a log line, never a traceback.

The claim never exceeds LIKELY. A banner is not a patch level - security
plugins mask it, distros backport silently, and a readme can be older than the
install. An entry matches when the version sits at or above ``introduced`` and
below ``fixed_in``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

try:
    from poc import wp_common
except Exception:  # gate is optional; the fallback below is enough
    wp_common = None

PARTS = re.compile(r"\d+")
RELATIVE = Path("data") / "wp_versions.json"


def _wanted(ctx) -> bool:
    """True when this module should spend a request budget."""
    if wp_common is not None:
        try:
            return wp_common.wanted(ctx)
        except Exception:
            pass
    cms = ctx.config.get("_cms") or {}
    if cms:
        return cms.get("name") == "wordpress" and cms.get("score", 0) >= 2
    return bool(ctx.config.get("explicit_plugins"))


def _version(text):
    """Three-part version tuple, or None when the banner is unusable."""
    if not text:
        return None
    found = PARTS.findall(str(text))
    if not found:
        return None
    numbers = [int(part) for part in found[:3]]
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def _candidates() -> list:
    """Places the table may live, most likely first, without duplicates."""
    here = Path(__file__).resolve()
    roots = []
    for depth in (2, 1, 0):
        try:
            roots.append(here.parents[depth])
        except IndexError:
            continue
    roots.append(Path.cwd())
    out = []
    for root in roots:
        path = root / RELATIVE
        if path not in out:
            out.append(path)
    return out


def _load():
    """Parsed table and a reason when it is empty. Never raises."""
    reason = "no candidate path"
    for path in _candidates():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            reason = f"{path}: {exc.__class__.__name__}"
            continue
        if not text.strip():
            reason = f"{path}: file is empty"
            continue
        try:
            data = json.loads(text)
        except ValueError as exc:
            reason = f"{path}: {exc}"
            continue
        if not isinstance(data, dict) or not data.get("entries"):
            reason = f"{path}: no entries"
            continue
        return data, ""
    return {}, reason


class WpCve(PocPlugin):
    id = "poc.wp_cve"
    name = "WordPress version to CVE"
    description = "Matches the banner version against a committed CVE table."
    version = "1.0.1"
    order = 54
    needs = ()

    def run(self, ctx: PocContext) -> None:
        if not _wanted(ctx):
            return

        raw = (ctx.config.get("_cms") or {}).get("version") or ""
        current = _version(raw)
        if current is None:
            ctx.log("wp_cve: no usable version in the banner")
            return

        data, reason = _load()
        entries = data.get("entries") or []
        if not entries:
            ctx.log(f"wp_cve: table missing or empty ({reason})")
            return

        hits = []
        for entry in entries:
            low = _version(entry.get("introduced", ""))
            high = _version(entry.get("fixed_in", ""))
            if low is None or high is None:
                continue
            if low <= current < high:
                hits.append(entry)
        if not hits:
            return

        updated = data.get("updated", "unknown")
        listed = "; ".join(f"{h.get('id')} ({h.get('note', '')})" for h in hits)
        ctx.emit(
            title=f"WordPress {raw} has {len(hits)} known issue(s) in the table",
            severity=Severity.MEDIUM, status=Status.LIKELY, confidence="medium",
            category="poc.wp_cve", url=ctx.target, method="GET",
            evidence=f"banner version: {raw}\ntable updated: {updated}\n"
                     f"entries: {listed}",
            description=f"The exposed banner claims {raw}, which falls inside "
                        f"{len(hits)} table entr(y/ies): {listed}. The table is a "
                        f"hand-maintained sample dated {updated}; it is not an "
                        "advisory feed and the version is not a verified patch "
                        "level.",
            impact="An unpatched core lets a public exploit land without any "
                   "plugin being involved. Confirm the exact build before filing.",
            remediation="Update core to the newest release, then re-check with "
                        "--poc-only poc.wp_cve to confirm the banner moved.",
            cwe="CWE-1104", owasp="A06:2021",
            tags=["wordpress", "cve", "outdated"],
            extra={"cms_version": raw, "table_updated": updated})
