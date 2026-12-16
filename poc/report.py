"""Artifact index and machine-readable PoC report writers."""

from __future__ import annotations

import json
import time
from pathlib import Path

from core.poc_api import PocReport


def write_json(report: PocReport, path: Path) -> None:
    path.write_text(json.dumps(report.to_dict(), indent=2, default=str),
                    encoding="utf-8")


def write_markdown(report: PocReport, path: Path) -> None:
    counts = report.counts()
    lines = [
        "# XHackGuard PoC report", "",
        f"- Target: `{report.target}`",
        f"- Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Requests: {report.requests}",
        f"- Endpoints: {report.endpoints}",
        f"- Artifacts: `{report.artifacts_dir or '-'}`", "",
        "| Severity | Count |", "|---|---|",
    ]
    for key, value in counts.items():
        lines.append(f"| {key} | {value} |")
    lines += ["", "> A PoC confirms behaviour, not full exploitability. "
                  "Re-test after the fix.", ""]
    for finding in report.sorted_findings():
        lines += [
            f"## [{finding.status.value.upper()}] {finding.title}", "",
            f"- Severity: **{finding.severity.value}**",
            f"- Confidence: {finding.confidence}",
            f"- Request: `{finding.location()}`",
            f"- CWE: {finding.cwe or '-'} / OWASP: {finding.owasp or '-'}",
            f"- Module: `{finding.plugin_id}`", "",
            finding.description, "",
            f"**Impact**  \n{finding.impact}", "",
        ]
        if finding.evidence:
            lines += ["**Evidence**", "", "```", finding.evidence[:3000], "```", ""]
        lines += [f"**Remediation**  \n{finding.remediation}", ""]
        if finding.artifacts:
            lines.append("**Artifacts**")
            for art in finding.artifacts:
                lines.append(f"- `{art}`")
            lines.append("")
        lines.append("---")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_index(report: PocReport, folder: Path) -> None:
    base = Path(report.artifacts_dir or folder)
    rows = ["# PoC artifacts", "", f"Target: `{report.target}`", ""]
    for finding in report.sorted_findings():
        rows.append(f"## {finding.title}")
        rows.append(f"{finding.location()} - {finding.status.value}")
        for art in finding.artifacts:
            try:
                rel = Path(art).relative_to(base)
            except ValueError:
                rel = Path(art).name
                rows.append(f"- `{art}`")
                continue
            rows.append(f"- [{rel.name}]({rel.as_posix()})")
        rows.append("")
    (base / "index.md").write_text("\n".join(rows), encoding="utf-8")