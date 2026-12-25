"""
PoC exporters
=============

HTML for people, SARIF for CI. Both take a :class:`PocReport`; SARIF is the one
that matters operationally, because ``--fail-on`` can gate a pipeline on it.

A PoC finding has no file and line, so the artifact location is the URL.
"""

from __future__ import annotations

import html as _html
import json
import time
from pathlib import Path
from typing import Dict, List, Optional

from core.poc_api import PocFinding, PocReport, Status
from core.plugin_api import Severity

from .report import redact_enabled, redact_text, sanitized_finding

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                  Severity.LOW, Severity.INFO]
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}


def gating_findings(report: PocReport, fail_on: str) -> List[PocFinding]:
    """Confirmed findings at or above ``fail_on``."""
    if fail_on == "none":
        return []
    floor = SEVERITY_RANK.get(fail_on, 3)
    return [f for f in report.findings
            if f.status == Status.CONFIRMED
            and SEVERITY_RANK[f.severity.value] >= floor]


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
def export_poc_html(report: PocReport, path: Optional[str] = None,
                    redact=None) -> str:
    e = _html.escape
    enabled = redact_enabled(redact)
    counts = report.counts()
    status_counts = report.status_counts()

    cards = "".join(
        f'<div class="card" style="border-left-color:{sev.color}">'
        f'<div class="num" style="color:{sev.color}">{counts.get(sev.value, 0)}</div>'
        f'<div class="label">{sev.value}</div></div>'
        for sev in SEVERITY_ORDER)

    rows = []
    for original in report.sorted_findings():
        finding = sanitized_finding(original, enabled)
        extra = finding.extra if isinstance(finding.extra, dict) else {}
        parent = str(extra.get("follow_of") or "")
        parent_title = str(extra.get("follow_of_title") or parent)
        follow_badge = (" <span class=\"followup\">follow-up</span>"
                        if parent else "")
        follow_line = (f'<p><b>Follow-up dari</b> {e(parent_title)} '
                       f'<code>{e(parent)}</code></p>'
                       if parent else "")
        evidence = (f'<pre>{e(finding.evidence[:4000])}</pre>'
                    if finding.evidence else "")
        curl = (f'<p><b>Curl</b></p><pre>{e(finding.curl[:3000])}</pre>'
                if finding.curl else "")
        request = (f'<p><b>Request</b></p><pre>{e(finding.request[:3000])}</pre>'
                   if finding.request else "")
        response = (f'<p><b>Response</b></p><pre>{e(finding.response[:3000])}</pre>'
                    if finding.response else "")
        rows.append(f"""
<details class="finding">
  <summary>
    <span class="badge" style="background:{finding.severity.color}">
      {e(finding.severity.value)}</span>
    <span class="status">{e(finding.status.value)}</span>{follow_badge}
    <span class="title">{e(finding.title)}</span>
    <code class="loc">{e(finding.location())}</code>
  </summary>
  <div class="body">
    <p><b>Retest</b> {e(finding.retest or '-')} &middot;
       <b>Confidence</b> {e(finding.confidence)} &middot;
       <b>CWE</b> {e(finding.cwe or '-')} &middot;
       <b>OWASP</b> {e(finding.owasp or '-')} &middot;
       <b>Module</b> <code>{e(finding.plugin_id)}</code></p>
    {follow_line}
    <p>{e(finding.description)}</p>
    <p><b>Impact</b> {e(finding.impact)}</p>
    {curl}
    {request}
    {response}
    {evidence}
    <p><b>Remediation</b> {e(finding.remediation)}</p>
  </div>
</details>""")
    resolved_rows = "".join(
        f'<p class="resolved">[{e(f.severity.value)}] <b>{e(f.title)}</b> '
        f'<code>{e(f.location())}</code> - retest: hilang '
        f'(module <code>{e(f.plugin_id)}</code>)</p>'
        for f in (sanitized_finding(item, enabled)
                  for item in report.resolved))
    resolved_html = ("<h2>Hilang (tidak muncul lagi)</h2>" + resolved_rows
                     if resolved_rows else "")
    retest_counts = report.retest_counts()

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XHackGuard PoC - {e(report.target)}</title>
<style>
 :root {{ color-scheme: light dark; }}
 body {{ font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
        margin: 0; padding: 32px; background: #f6f7f9; color: #1b2430; }}
 h1 {{ font-size: 22px; margin: 0 0 4px; }}
 .sub {{ color: #5a6b7b; font-size: 13px; }}
 .cards {{ display: flex; gap: 10px; margin: 18px 0; }}
 .card {{ background: #fff; border: 1px solid #e2e6ea; border-left: 5px solid #888;
          border-radius: 6px; padding: 12px 20px; min-width: 92px; }}
 .num {{ font-size: 24px; font-weight: 700; }}
 .label {{ font-size: 11px; text-transform: uppercase; color: #5a6b7b; }}
 details {{ background: #fff; border: 1px solid #e2e6ea; border-radius: 6px;
            margin: 8px 0; }}
 summary {{ cursor: pointer; padding: 10px 14px; display: flex; gap: 10px;
            flex-wrap: wrap; align-items: center; }}
 .badge {{ color: #fff; font-size: 11px; font-weight: 700; padding: 2px 7px;
           border-radius: 3px; text-transform: uppercase; }}
 .status {{ font-size: 11px; text-transform: uppercase; color: #5a6b7b; }}
 .followup {{ font-size: 10px; font-weight: 700; text-transform: uppercase;
              color: #8a5a00; background: #ffe2a8; padding: 2px 6px;
              border-radius: 3px; }}
 .title {{ font-weight: 600; flex: 1 1 280px; }}
 .loc {{ font-size: 12px; color: #5a6b7b; }}
 .body {{ padding: 0 16px 14px; }}
 pre {{ background: #1e2530; color: #d7e0ea; padding: 12px; border-radius: 6px;
        overflow-x: auto; font-size: 12px; }}
 @media (prefers-color-scheme: dark) {{
   body {{ background: #12161c; color: #e3e9f0; }}
   details, .card {{ background: #1a2028; border-color: #2a323d; }}
 }}
</style></head><body>
<h1>XHackGuard PoC report</h1>
<div class="sub">Target <code>{e(redact_text(report.target, enabled))}</code> &middot;
 profile {e(redact_text(report.profile, enabled))} &middot; {report.requests} requests &middot;
 {report.endpoints} endpoints &middot; {status_counts.get('confirmed', 0)} confirmed &middot;
 retest: baru {retest_counts['baru']}, masih ada {retest_counts['masih ada']},
 hilang {retest_counts['hilang']}</div>
<div class="cards">{cards}</div>
{''.join(rows) if rows else '<p>No findings.</p>'}
{resolved_html}
<p class="sub">A PoC confirms behaviour, not full exploitability. Re-test after the fix.</p>
</body></html>"""
    if path:
        Path(path).write_text(doc, encoding="utf-8")
    return doc


# --------------------------------------------------------------------------- #
# SARIF 2.1.0
# --------------------------------------------------------------------------- #
def _sarif_properties(finding: PocFinding) -> dict:
    props = {
        "severity": finding.severity.value,
        "status": finding.status.value,
        "retest": finding.retest,
        "confidence": finding.confidence,
        "cwe": finding.cwe,
        "owasp": finding.owasp,
        "param": finding.param,
    }
    extra = finding.extra if isinstance(finding.extra, dict) else {}
    parent = str(extra.get("follow_of") or "")
    if parent:
        props["followUp"] = True
        props["followUpOf"] = parent
        props["followUpOfTitle"] = str(extra.get("follow_of_title") or "")
        props["followAction"] = str(extra.get("follow_action") or "")
    return props


def export_poc_sarif(report: PocReport, path: Optional[str] = None,
                     redact=None) -> str:
    enabled = redact_enabled(redact)
    rules: Dict[str, dict] = {}
    results: List[dict] = []

    for original in report.sorted_findings():
        finding = sanitized_finding(original, enabled)
        rule_id = original.plugin_id or "poc"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": original.plugin_id.replace(".", "").title() or "Poc",
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": (finding.description or finding.title)[:900]},
                "defaultConfiguration": {"level": SARIF_LEVEL[finding.severity]},
                "help": {"text": finding.remediation or "Review the finding."},
                "properties": {"tags": [finding.category, finding.cwe]},
            }
        results.append({
            "ruleId": rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": f"{finding.title} [{finding.status.value}] - "
                                f"{finding.remediation}".strip()},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": redact_text(original.url or report.target,
                                           enabled),
                    },
                }
            }],
            "partialFingerprints": {
                "xhackguard-poc/v1": original.fingerprint()},
            "properties": _sarif_properties(finding),
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "XHackGuard-PoC",
                "informationUri": "https://github.com/gigafc2026/xhackguard",
                "version": report.app_version,
                "rules": list(rules.values()),
            }},
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }],
            "properties": {
                "target": redact_text(report.target, enabled),
                "profile": redact_text(report.profile, enabled),
                "requests": report.requests,
                "retest": report.retest_counts(),
            },
        }],
    }
    text = json.dumps(sarif, indent=2, ensure_ascii=False)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text
