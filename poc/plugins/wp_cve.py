"""Version to CVE lookup for WordPress, from a committed table.

No network call: data/wp_versions.json ships with the repo, and its update date
is printed in every finding so the staleness is visible rather than implied.

The claim never exceeds LIKELY. A banner is not a patch level - security plugins
mask it, distros backport silently, and a readme can be older than the install.
An entry matches when the reported version sits at or above ``introduced`` and
below ``fixed_in``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

TABLE = Path(__file__).resolve().parents[2] / "data" / "wp_versions.json"
PARTS = re.compile(r"\d+")


def _version(text: str):
    """Three-part version tuple, or None when the banner is unusable."""
    if not text:
        return None
    found = PARTS.findall(text)
    if not found:
        return None
    numbers = [int(part) for part in found[:3]]
    while len(numbers) < 3:
        numbers.append(0)
    return tuple(numbers)


def _load(path: Path = TABLE) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


class WpCve(PocPlugin):
    id = "poc.wp_cve"
    name = "WordPress version to CVE"
    description = "Matches the banner version against a committed CVE table."
    version = "1.0.0"
    order = 54
    needs = ()

    def run(self, ctx: PocContext) -> None:
        cms = ctx.config.get("_cms") or {}
        if cms.get("name") != "wordpress" or cms.get("score", 0) < 2:
            return

        raw = cms.get("version") or ""
        current = _version(raw)
        if current is None:
            ctx.log("wp_cve: no usable version in the banner")
            return

        data = _load()
        entries = data.get("entries") or []
        if not entries:
            ctx.log("wp_cve: table missing or empty")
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
