"""Artifact index and machine-readable PoC report writers."""

from __future__ import annotations

import json
import time
from pathlib import Path

from core.poc_api import PocFinding, PocReport, PocResult, Status
from core.plugin_api import Severity


def _follow_of(finding) -> str:
    extra = getattr(finding, "extra", None)
    if not isinstance(extra, dict):
        return ""
    return str(extra.get("follow_of") or "")


def _follow_title(finding) -> str:
    extra = getattr(finding, "extra", None)
    if not isinstance(extra, dict):
        return ""
    return str(extra.get("follow_of_title") or extra.get("follow_of") or "")


def write_json(report: PocReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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
    retest = report.retest_counts()
    lines += ["", f"- Retest: baru {retest['baru']}, masih ada "
                  f"{retest['masih ada']}, hilang {retest['hilang']}",
              "", "> A PoC confirms behaviour, not full exploitability. "
                  "Re-test after the fix.", ""]
    for finding in report.sorted_findings():
        mark = " [follow-up]" if _follow_of(finding) else ""
        lines += [
            f"## [{finding.status.value.upper()}]{mark} {finding.title}", "",
            f"- Severity: **{finding.severity.value}**",
            f"- Confidence: {finding.confidence}",
            f"- Retest: **{finding.retest or '-'}**",
            f"- Request: `{finding.location()}`",
            f"- CWE: {finding.cwe or '-'} / OWASP: {finding.owasp or '-'}",
            f"- Module: `{finding.plugin_id}`", "",
        ]
        if _follow_of(finding):
            lines += [f"- Follow-up dari: {_follow_title(finding)} "
                      f"(`{_follow_of(finding)}`)", ""]
        lines += [
            finding.description, "",
            f"**Impact**  \n{finding.impact}", "",
        ]
        if finding.curl:
            lines += ["**Curl**", "", "```sh", finding.curl[:3000], "```", ""]
        if finding.request:
            lines += ["**Request**", "", "```http", finding.request[:3000],
                      "```", ""]
        if finding.response:
            lines += ["**Response**", "", "```http", finding.response[:3000],
                      "```", ""]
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
    if report.resolved:
        lines += ["## Hilang (tidak muncul lagi)", ""]
        for finding in report.resolved:
            lines.append(
                f"- [{finding.severity.value}] {finding.title} - "
                f"{finding.location()} (module `{finding.plugin_id}`)")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_index(report: PocReport, folder: Path) -> None:
    base = Path(report.artifacts_dir or folder)
    rows = ["# PoC artifacts", "", f"Target: `{report.target}`", ""]
    for finding in report.sorted_findings():
        rows.append(f"## {finding.title}")
        retest = f" [{finding.retest}]" if finding.retest else ""
        mark = " [follow-up]" if _follow_of(finding) else ""
        rows.append(f"{finding.location()} - {finding.status.value}{retest}{mark}")
        if _follow_of(finding):
            rows.append(f"Follow-up dari: {_follow_title(finding)}")
        for art in finding.artifacts:
            try:
                rel = Path(art).relative_to(base)
            except ValueError:
                rel = Path(art).name
                rows.append(f"- `{art}`")
                continue
            rows.append(f"- [{rel.name}]({rel.as_posix()})")
        rows.append("")
    base.mkdir(parents=True, exist_ok=True)
    (base / "index.md").write_text("\n".join(rows), encoding="utf-8")


def sync_reports(report: PocReport, folder, exports: bool = False) -> None:
    """Rewrite every report file in the artifact folder after a follow-up.

    JSON, Markdown and index.md are always written. HTML and SARIF are written
    when ``exports`` is true or when the files already exist in the folder.
    """
    target = Path(folder)
    target.mkdir(parents=True, exist_ok=True)
    write_json(report, target / "poc-report.json")
    write_markdown(report, target / "poc-report.md")
    write_index(report, target)
    try:
        from . import exporters
    except Exception:
        return
    html_path = target / "poc-report.html"
    if exports or html_path.is_file():
        exporters.export_poc_html(report, str(html_path))
    sarif_path = target / "poc-report.sarif"
    if exports or sarif_path.is_file():
        exporters.export_poc_sarif(report, str(sarif_path))


def finding_from_dict(item) -> PocFinding | None:
    """Rebuild a PocFinding from a poc-report.json entry."""
    if not isinstance(item, dict):
        return None
    try:
        severity = Severity.parse(item.get("severity"))
    except Exception:
        severity = Severity.INFO
    try:
        status = Status(str(item.get("status") or "observed"))
    except ValueError:
        status = Status.OBSERVED

    def texts(name):
        value = item.get(name) or []
        return [str(entry) for entry in value] if isinstance(value, list) else []

    extra = item.get("extra")
    return PocFinding(
        title=str(item.get("title") or ""),
        severity=severity,
        status=status,
        confidence=str(item.get("confidence") or ""),
        category=str(item.get("category") or "poc"),
        url=str(item.get("url") or ""),
        param=str(item.get("param") or ""),
        method=str(item.get("method") or "GET"),
        evidence=str(item.get("evidence") or ""),
        request=str(item.get("request") or ""),
        response=str(item.get("response") or ""),
        curl=str(item.get("curl") or ""),
        retest=str(item.get("retest") or ""),
        description=str(item.get("description") or ""),
        impact=str(item.get("impact") or ""),
        remediation=str(item.get("remediation") or ""),
        cwe=str(item.get("cwe") or ""),
        owasp=str(item.get("owasp") or ""),
        plugin_id=str(item.get("plugin_id") or ""),
        artifacts=texts("artifacts"),
        tags=texts("tags"),
        references=texts("references"),
        extra={str(k): v for k, v in extra.items()}
        if isinstance(extra, dict) else {},
    )


def report_from_dict(data) -> PocReport:
    """Rebuild a PocReport from the JSON written by write_json."""
    if not isinstance(data, dict):
        raise ValueError("report is not a JSON object")
    report = PocReport(target=str(data.get("target") or ""))
    for name in ("started_at", "finished_at"):
        try:
            if data.get(name) is not None:
                setattr(report, name, float(data[name]))
        except (TypeError, ValueError):
            pass
    for name in ("requests", "blocked", "cached", "retried", "endpoints",
                 "mapped"):
        try:
            if data.get(name) is not None:
                setattr(report, name, int(data[name]))
        except (TypeError, ValueError):
            pass
    for name in ("artifacts_dir", "profile", "scan_report", "login",
                 "login_b", "login_source", "app_version"):
        if data.get(name) is not None:
            setattr(report, name, str(data[name]))
    report.resumed = bool(data.get("resumed"))
    skipped = data.get("skipped")
    if isinstance(skipped, list):
        report.skipped = [str(entry) for entry in skipped]
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        result = PocResult(
            plugin_id=str(item.get("plugin_id") or ""),
            plugin_name=str(item.get("plugin_name") or ""),
            ok=bool(item.get("ok", True)),
            error=str(item.get("error") or ""),
            duration=float(item.get("duration") or 0.0),
            requests=int(item.get("requests") or 0),
            note=str(item.get("note") or ""),
        )
        for entry in item.get("findings") or []:
            finding = finding_from_dict(entry)
            if finding is not None:
                result.findings.append(finding)
        report.results.append(result)
    for entry in data.get("resolved") or []:
        finding = finding_from_dict(entry)
        if finding is not None:
            report.resolved.append(finding)
    return report


def load_json(path) -> PocReport:
    """Read a poc-report.json file back into a PocReport."""
    data = json.loads(Path(path).read_text("utf-8"))
    return report_from_dict(data)
