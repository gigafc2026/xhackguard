"""
Report exporters
================

Four output formats, each for a different consumer:

* **JSON**     - machine readable, feeds your own dashboards or diffing between
                 runs (stable field names, one object per finding).
* **Markdown** - drop into a PR comment, a ticket or a docs page.
* **HTML**     - self-contained single file for a client/stakeholder. No external
                 assets, so it opens anywhere including an air-gapped machine.
* **SARIF**    - what GitHub code scanning, Azure DevOps and most CI security
                 tabs ingest. Use this to gate a pull request.

Every exporter takes a :class:`core.plugin_api.ScanReport` and returns a string
(or writes it, if a path is given).

Attack method and patch text live in ``finding.extra`` under ``attack`` and
``patch``; the engine fills them. Every format that renders a finding body
shows both next to the evidence.
"""

from __future__ import annotations

import html as _html
import json
import time
from pathlib import Path
from typing import Dict, List, Optional

from core.plugin_api import Finding, ScanReport, Severity

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEVERITY_LABEL = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}
SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}

MAX_BLOCK = 4000


def _extra(f: Finding, key: str) -> str:
    """Attack/patch text for a finding, or an empty string."""
    extra = getattr(f, "extra", None)
    if not isinstance(extra, dict):
        return ""
    return str(extra.get(key) or "").strip()


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def export_json(report: ScanReport, path: Optional[str] = None,
                indent: int = 2) -> str:
    data = report.to_dict()
    data["findings_flat"] = [f.to_dict() for f in report.sorted_findings()]
    text = json.dumps(data, indent=indent, ensure_ascii=False, default=str)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def export_markdown(report: ScanReport, path: Optional[str] = None,
                    include_evidence: bool = True) -> str:
    counts = report.counts()
    findings = report.sorted_findings()
    generated = time.strftime("%Y-%m-%d %H:%M:%S")

    lines: List[str] = []
    lines.append(f"# XHackGuard Security Report")
    lines.append("")
    lines.append(f"- **Target:** `{report.target}`")
    lines.append(f"- **Generated:** {generated}")
    lines.append(f"- **Files scanned:** {report.files_scanned}")
    lines.append(f"- **Duration:** {report.duration:.1f}s")
    lines.append(f"- **Findings:** {len(findings)}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in SEVERITY_ORDER:
        lines.append(f"| {SEVERITY_LABEL[sev]} | {counts.get(sev.value, 0)} |")
    lines.append("")

    risky = counts.get("critical", 0) + counts.get("high", 0)
    if risky:
        lines.append(f"> **{risky} high-priority finding(s) require action before release.**")
    else:
        lines.append("> No critical or high findings were reported in this scan.")
    lines.append("")

    # per-plugin overview
    lines.append("## Checks run")
    lines.append("")
    lines.append("| Plugin | ID | Findings | Time | Status |")
    lines.append("|---|---|---|---|---|")
    for r in report.results:
        status = "ok" if r.ok else ("cancelled" if r.cancelled else "error")
        lines.append(f"| {r.plugin_name} | `{r.plugin_id}` "
                     f"| {len(r.findings)} | {r.duration:.2f}s | {status} |")
    lines.append("")

    for sev in SEVERITY_ORDER:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        lines.append(f"## {SEVERITY_LABEL[sev]} ({len(group)})")
        lines.append("")
        for i, f in enumerate(group, start=1):
            lines.append(f"### {i}. {f.title}")
            lines.append("")
            lines.append(f"- **Location:** `{f.location()}`")
            lines.append(f"- **Category:** {f.category}")
            if f.cwe:
                lines.append(f"- **CWE:** {f.cwe}")
            if f.owasp:
                lines.append(f"- **OWASP:** {f.owasp}")
            lines.append(f"- **Confidence:** {f.confidence}")
            lines.append(f"- **Plugin:** `{f.plugin_id}`")
            lines.append("")
            if f.description:
                lines.append(f"**Description**  \n{f.description}")
                lines.append("")
            if f.impact:
                lines.append(f"**Impact**  \n{f.impact}")
                lines.append("")
            if include_evidence and f.evidence:
                lines.append("**Evidence**")
                lines.append("")
                lines.append("```")
                lines.append(f.evidence.strip()[:MAX_BLOCK])
                lines.append("```")
                lines.append("")
            attack = _extra(f, "attack")
            if attack:
                lines.append("**Attack method**")
                lines.append("")
                lines.append("```")
                lines.append(attack[:MAX_BLOCK])
                lines.append("```")
                lines.append("")
            patch = _extra(f, "patch")
            if patch:
                lines.append("**Patch**")
                lines.append("")
                lines.append("```")
                lines.append(patch[:MAX_BLOCK])
                lines.append("```")
                lines.append("")
            if f.remediation:
                lines.append(f"**Remediation**  \n{f.remediation}")
                lines.append("")
            if f.references:
                lines.append("**References**")
                for ref in f.references:
                    lines.append(f"- {ref}")
                lines.append("")
            lines.append("---")
            lines.append("")

    errors = [r for r in report.results if not r.ok and not r.cancelled]
    if errors:
        lines.append("## Plugin errors")
        lines.append("")
        for r in errors:
            lines.append(f"- **{r.plugin_name}**")
            lines.append("```")
            lines.append((r.error or "unknown error")[:1500])
            lines.append("```")
        lines.append("")

    lines.append("_Generated by XHackGuard. Static analysis only: "
                 "confirm each finding by hand before acting on it._")
    text = "\n".join(lines)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
def export_html(report: ScanReport, path: Optional[str] = None) -> str:
    counts = report.counts()
    findings = report.sorted_findings()
    generated = time.strftime("%d %b %Y, %H:%M")
    e = _html.escape

    cards = []
    for sev in SEVERITY_ORDER:
        n = counts.get(sev.value, 0)
        cards.append(
            f'<div class="card" style="border-left-color:{sev.color}">'
            f'<div class="card-num" style="color:{sev.color}">{n}</div>'
            f'<div class="card-label">{SEVERITY_LABEL[sev]}</div></div>'
        )

    rows = []
    for sev in SEVERITY_ORDER:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        rows.append(
            f'<h2 class="sev-h" style="border-color:{sev.color}">'
            f'{SEVERITY_LABEL[sev]} <span class="count">{len(group)}</span></h2>'
        )
        for f in group:
            evidence = ""
            if f.evidence:
                evidence = f'<pre class="evidence">{e(f.evidence.strip()[:MAX_BLOCK])}</pre>'
            attack = _extra(f, "attack")
            attack_html = ""
            if attack:
                attack_html = (f'<h4>Attack method</h4>'
                               f'<pre class="evidence attack">{e(attack[:MAX_BLOCK])}</pre>')
            patch = _extra(f, "patch")
            patch_html = ""
            if patch:
                patch_html = (f'<h4>Patch</h4>'
                              f'<pre class="evidence patch">{e(patch[:MAX_BLOCK])}</pre>')
            refs = ""
            if f.references:
                refs = "<ul>" + "".join(
                    f'<li><a href="{e(r)}" rel="noopener noreferrer">{e(r)}</a></li>'
                    for r in f.references) + "</ul>"
            rows.append(f"""
<details class="finding">
  <summary>
    <span class="badge" style="background:{sev.color}">{SEVERITY_LABEL[sev]}</span>
    <span class="title">{e(f.title)}</span>
    <code class="loc">{e(f.location())}</code>
  </summary>
  <div class="body">
    <table class="meta">
      <tr><th>Location</th><td><code>{e(f.location())}</code></td></tr>
      <tr><th>Category</th><td>{e(f.category)}</td></tr>
      <tr><th>CWE</th><td>{e(f.cwe or '-')}</td></tr>
      <tr><th>OWASP</th><td>{e(f.owasp or '-')}</td></tr>
      <tr><th>Confidence</th><td>{e(f.confidence)}</td></tr>
      <tr><th>Detected by</th><td><code>{e(f.plugin_id)}</code></td></tr>
    </table>
    <h4>Description</h4><p>{e(f.description)}</p>
    <h4>Impact</h4><p>{e(f.impact)}</p>
    {('' if not evidence else '<h4>Evidence</h4>' + evidence)}
    {attack_html}
    {patch_html}
    <h4>Remediation</h4><p>{e(f.remediation)}</p>
    {('' if not refs else '<h4>References</h4>' + refs)}
  </div>
</details>""")

    plugin_rows = "".join(
        f"<tr><td>{e(r.plugin_name)}</td><td><code>{e(r.plugin_id)}</code></td>"
        f"<td>{len(r.findings)}</td><td>{r.duration:.2f}s</td>"
        f"<td class=\"{'ok' if r.ok else 'err'}\">"
        f"{'ok' if r.ok else ('cancelled' if r.cancelled else 'error')}</td></tr>"
        for r in report.results
    )
    errors_html = ""
    errs = [r for r in report.results if not r.ok and not r.cancelled]
    if errs:
        errors_html = "<h2>Plugin errors</h2>" + "".join(
            f"<details class='finding'><summary>{e(r.plugin_name)}</summary>"
            f"<pre class='evidence'>{e((r.error or '')[:2000])}</pre></details>"
            for r in errs)

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XHackGuard report - {e(report.target)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         margin: 0; padding: 32px; background: #f6f7f9; color: #1b2430; line-height: 1.55; }}
  h1 {{ font-size: 24px; margin: 0 0 4px; }}
  h2 {{ font-size: 18px; margin: 32px 0 12px; padding-left: 10px; border-left: 4px solid #888; }}
  h2 .count {{ color: #6b7785; font-weight: 400; font-size: 14px; }}
  h4 {{ margin: 16px 0 6px; font-size: 13px; text-transform: uppercase;
        letter-spacing: .04em; color: #5a6b7b; }}
  .head {{ margin-bottom: 24px; }}
  .sub {{ color: #5a6b7b; font-size: 13px; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 20px 0 8px; }}
  .card {{ background: #fff; border: 1px solid #e2e6ea; border-left: 5px solid #888;
           border-radius: 6px; padding: 14px 22px; min-width: 110px; }}
  .card-num {{ font-size: 26px; font-weight: 700; line-height: 1.1; }}
  .card-label {{ font-size: 12px; color: #5a6b7b; text-transform: uppercase; letter-spacing: .05em; }}
  details.finding {{ background: #fff; border: 1px solid #e2e6ea; border-radius: 6px;
                     margin: 8px 0; overflow: hidden; }}
  details.finding > summary {{ cursor: pointer; padding: 12px 16px; display: flex;
      gap: 10px; align-items: center; flex-wrap: wrap; list-style: none; }}
  details.finding > summary::-webkit-details-marker {{ display: none; }}
  details.finding[open] > summary {{ border-bottom: 1px solid #e2e6ea; background: #fbfcfd; }}
  .badge {{ color: #fff; font-size: 11px; font-weight: 700; padding: 3px 8px;
            border-radius: 3px; text-transform: uppercase; letter-spacing: .04em; }}
  .title {{ font-weight: 600; flex: 1 1 320px; }}
  .loc {{ font-size: 12px; color: #5a6b7b; background: #f1f3f5; padding: 3px 6px; border-radius: 3px; }}
  .body {{ padding: 4px 16px 16px; }}
  table.meta {{ border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
  table.meta th {{ text-align: left; color: #5a6b7b; padding: 4px 16px 4px 0;
                   font-weight: 600; vertical-align: top; }}
  table.meta td {{ padding: 4px 0; }}
  pre.evidence {{ background: #1e2530; color: #d7e0ea; padding: 12px 14px; border-radius: 6px;
                  overflow-x: auto; font-size: 12.5px; line-height: 1.45;
                  font-family: "Cascadia Mono", Consolas, "SF Mono", monospace; }}
  pre.attack {{ background: #14202b; border-left: 3px solid #1f6feb; }}
  pre.patch {{ background: #14231a; border-left: 3px solid #2f855a; }}
  code {{ font-family: "Cascadia Mono", Consolas, monospace; font-size: 12.5px; }}
  table.plugins {{ border-collapse: collapse; width: 100%; background: #fff;
                   border: 1px solid #e2e6ea; border-radius: 6px; font-size: 13px; }}
  table.plugins th, table.plugins td {{ padding: 8px 12px; text-align: left;
                   border-bottom: 1px solid #eef1f4; }}
  table.plugins th {{ background: #f8fafb; font-size: 12px; text-transform: uppercase;
                      letter-spacing: .04em; color: #5a6b7b; }}
  .ok {{ color: #2f855a; }} .err {{ color: #b3001b; }}
  .foot {{ margin-top: 40px; padding-top: 16px; border-top: 1px solid #e2e6ea;
           color: #6b7785; font-size: 12px; }}
  a {{ color: #1f6feb; }}
  @media (prefers-color-scheme: dark) {{
    body {{ background: #12161c; color: #e3e9f0; }}
    .card, details.finding, table.plugins {{ background: #1a2028; border-color: #2a323d; }}
    table.plugins th {{ background: #1f2731; }}
    .loc {{ background: #232b35; color: #9aa7b5; }}
    .sub, .foot, h4, table.meta th, .card-label {{ color: #93a1b0; }}
  }}
</style>
</head>
<body>
<div class="head">
  <h1>XHackGuard Security Report</h1>
  <div class="sub">
    Target <code>{e(report.target)}</code> ·
    {report.files_scanned} files ·
    {report.duration:.1f}s ·
    generated {generated}
  </div>
  <div class="cards">{''.join(cards)}</div>
</div>
{''.join(rows) if rows else '<p>No findings were reported.</p>'}
<h2>Checks run</h2>
<table class="plugins">
  <tr><th>Plugin</th><th>Version</th><th>Findings</th><th>Time</th><th>Status</th></tr>
  {plugin_rows}
</table>
{errors_html}
<div class="foot">
  Generated by XHackGuard. Static analysis only - confirm each finding manually
  before acting on it. Re-scan after remediation to verify.
</div>
</body>
</html>"""
    if path:
        Path(path).write_text(doc, encoding="utf-8")
    return doc


# --------------------------------------------------------------------------- #
# SARIF 2.1.0
# --------------------------------------------------------------------------- #
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}


def export_sarif(report: ScanReport, path: Optional[str] = None) -> str:
    """SARIF 2.1.0 - consumed by GitHub code scanning / Azure DevOps."""
    rules: Dict[str, dict] = {}
    results: List[dict] = []

    for f in report.sorted_findings():
        rule_id = f"{f.plugin_id}:{f.category}"
        attack = _extra(f, "attack")
        patch = _extra(f, "patch")
        help_text = f.remediation or "Review the finding."
        if attack:
            help_text = f"{help_text}\n\nHow to verify:\n{attack}"
        if patch:
            help_text = f"{help_text}\n\nPatch:\n{patch}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": (f.category.replace(" ", "").title() or "Finding"),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": (f.description or f.title)[:1000]},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "help": {
                    "text": help_text[:MAX_BLOCK],
                    "markdown": help_text[:MAX_BLOCK],
                },
                "properties": {
                    "tags": [f.category, f.cwe] + list(f.tags or []),
                    "security-severity": _security_severity(f.severity),
                },
            }

        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": (f.file or report.target).replace("\\", "/")},
            }
        }
        if f.line:
            loc["physicalLocation"]["region"] = {
                "startLine": max(1, f.line),
                **({"startColumn": max(1, f.column)} if f.column else {}),
            }
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title} - {f.remediation or ''}".strip()},
            "locations": [loc],
            "partialFingerprints": {"xhackguard/v1": f.fingerprint()},
            "properties": {
                "severity": f.severity.value,
                "confidence": f.confidence,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "attack": attack[:MAX_BLOCK],
                "patch": patch[:MAX_BLOCK],
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "XHackGuard",
                    "informationUri": "https://github.com/",
                    "version": report.app_version,
                    "rules": list(rules.values()),
                }
            },
            "originalUriBaseIds": {
                "SRCROOT": {"uri": Path(report.target).as_uri() + "/"
                            if Path(report.target).is_dir() else ""}
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }],
        }],
    }
    text = json.dumps(sarif, indent=2, ensure_ascii=False)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


def _security_severity(sev: Severity) -> str:
    return {"critical": "9.5", "high": "8.0", "medium": "5.5",
            "low": "3.0", "info": "0.0"}[sev.value]


EXPORTERS = {
    "json": ("JSON", "*.json", export_json),
    "md": ("Markdown", "*.md", export_markdown),
    "html": ("HTML", "*.html", export_html),
    "sarif": ("SARIF", "*.sarif", export_sarif),
}
