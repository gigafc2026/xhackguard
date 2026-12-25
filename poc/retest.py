"""Retest status against a previous baseline.

Every live finding is marked ``baru`` when its fingerprint was absent from the
baseline, or ``masih ada`` when it was already there. A baseline entry is
marked ``hilang`` only when the module that produced it completed in this run,
so a partial run (``--poc-only``, a failed module, or a module cut short by the
budget) never reports findings from other modules as resolved. The baseline
file is written by ``core.baseline`` and may also carry compact metadata so a
resolved entry still renders a readable title and location.
"""

from __future__ import annotations

from core.poc_api import (PocFinding, RETEST_EXISTING, RETEST_NEW,
                          RETEST_RESOLVED, Status, finding_fingerprints)
from core.plugin_api import Severity


def ran_modules(report) -> set:
    """Modules that completed in this run, so their absence means resolved."""
    done = set()
    for result in getattr(report, "results", []) or []:
        if not getattr(result, "ok", True):
            continue
        note = str(getattr(result, "note", "") or "")
        if note.startswith("budget"):
            continue
        plugin_id = str(getattr(result, "plugin_id", "") or "")
        if plugin_id:
            done.add(plugin_id)
    return done


def _finding_from_item(item: dict, fingerprint: str) -> PocFinding:
    try:
        severity = Severity.parse(item.get("severity"))
    except Exception:
        severity = Severity.INFO
    try:
        status = Status(str(item.get("status") or "observed"))
    except ValueError:
        status = Status.OBSERVED
    return PocFinding(
        title=str(item.get("title") or "Baseline finding " + fingerprint),
        severity=severity,
        status=status,
        confidence=str(item.get("confidence") or "low"),
        plugin_id=str(item.get("plugin_id") or "baseline"),
        url=str(item.get("url") or ""),
        method=str(item.get("method") or "GET"),
        param=str(item.get("param") or ""),
        cwe=str(item.get("cwe") or ""),
        owasp=str(item.get("owasp") or ""),
        description=str(item.get("description") or ""),
        retest=RETEST_RESOLVED,
    )


def apply(report, known, details: dict | None = None, modules=None):
    """Mark report findings and build ``report.resolved`` from the baseline."""
    details = details or {}
    known = set(known or ())
    completed = ran_modules(report) if modules is None else set(modules)
    living = set()
    for finding in report.findings:
        prints = finding_fingerprints(finding)
        living.update(prints)
        finding.retest = (RETEST_EXISTING if prints & known
                          else RETEST_NEW)
    resolved = []
    for fingerprint in sorted(known - living):
        item = details.get(fingerprint) or {}
        plugin_id = str(item.get("plugin_id") or "")
        if not plugin_id or plugin_id not in completed:
            continue
        resolved.append(_finding_from_item(item, fingerprint))
    report.resolved = resolved
    return report
