"""JSON and Markdown report writers for the external host scanner."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import HOST_SCAN_NAME, HOST_SCAN_VERSION
from .models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    HostScanReport,
    iso_utc,
)
from .httpcheck import (
    cookie_summary as http_cookie_summary,
    fingerprint_summary as http_fingerprint_summary,
)
from .tlscheck import certificate_summary

FAIL_ON_LEVELS = ("kev", "critical", "high", "medium", "low", "any")
FAIL_ON_CHOICES = ("none",) + FAIL_ON_LEVELS
_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_INFO_URI = "https://github.com/gigafc2026/xhackguard"
_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
}


def write_json(report: HostScanReport, path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False,
                         default=str)
    target.write_text(payload + "\n", encoding="utf-8")


def _cell(value: Any, limit: int = 180) -> str:
    text = " ".join(str(value or "").split())
    text = text.replace("|", "\\|")
    return text if len(text) <= limit else text[:limit - 1] + "..."


def _service_cells(service) -> tuple:
    if service is None:
        return "-", "-", "-", "-"
    software = service.software or "-"
    return (_cell(service.name or "unknown"), _cell(software),
            service.confidence, service.version_confidence)


def _evidence_block(evidence: str) -> list:
    text = (evidence or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return []
    text = text[:1200]
    return ["```text", text, "```", ""]


def _md_url(url: str) -> str:
    return (str(url or "").strip().replace(" ", "%20")
            .replace("(", "%28").replace(")", "%29"))


def _md_link(label: str, url: str) -> str:
    return f"[{_cell(label, 80)}]({_md_url(url)})"


def _fmt_float(value: Any, digits: int = 3) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "-"


def _cve_section(report: HostScanReport) -> list:
    """Markdown lines for the CVE matching section (stage 2)."""
    data = report.cve_summary
    if not data:
        return []
    totals = data.get("totals") or {}
    by_conf = totals.get("by_confidence") or {}
    lines = [
        "## CVE matches",
        "",
        f"- Offline cache only: {'yes' if data.get('offline') else 'no'}",
        f"- Cache: `{data.get('cache_dir') or '-'}` "
        f"(max age {data.get('max_age_hours', 0)}h)",
        f"- Services checked: {totals.get('services_checked', 0)} of "
        f"{totals.get('services_seen', 0)}; with matches: "
        f"{totals.get('services_with_matches', 0)}",
        f"- CVE matches: {totals.get('matched_cves', 0)} "
        f"({totals.get('unique_cves', 0)} unique); confidence high "
        f"{by_conf.get('high', 0)}, medium {by_conf.get('medium', 0)}, "
        f"low {by_conf.get('low', 0)}",
        f"- CISA KEV: {totals.get('kev', 0)}; EPSS: "
        f"{totals.get('epss', 0)}; suppressed by vendor advisory: "
        f"{totals.get('suppressed_by_vendor', 0)}",
        "",
    ]
    feeds = data.get("feeds") or {}
    if feeds:
        lines += [
            "| Feed | Status | Records | Fetched | Note |",
            "|---|---|---|---|---|",
        ]
        for key, feed in feeds.items():
            feed = feed or {}
            lines.append(
                f"| {_cell(key)} | {_cell(feed.get('status'))} | "
                f"{feed.get('count', 0)} | "
                f"{_cell(feed.get('fetched_at')) or '-'} | "
                f"{_cell(feed.get('error'))} |")
        lines.append("")
    warnings = data.get("warnings") or []
    if warnings:
        lines += ["**Feed warnings**", ""]
        lines += [f"- {_cell(warning, 300)}" for warning in warnings]
        lines.append("")

    rendered_any = False
    for host in report.hosts:
        cve_ports = [port for port in host.ports if port.cve is not None]
        if not cve_ports:
            continue
        rendered_any = True
        heading = f"### {host.host}"
        if host.ip != host.host:
            heading += f" ({host.ip})"
        lines += [heading, ""]
        for port in cve_ports:
            assessment = port.cve
            label = port.service.label if port.service else "unknown"
            if not assessment.checked:
                lines.append(
                    f"- `{port.port}/tcp` {label}: **not checked** - "
                    f"{_cell(assessment.reason, 300)}")
                lines.append("")
                continue
            if not assessment.matches:
                lines.append(
                    f"- `{port.port}/tcp` {label}: **0 matches** - "
                    f"{_cell(assessment.reason, 300)}")
                lines.append("")
                continue
            lines += [
                f"#### {port.port}/tcp {label} - "
                f"{len(assessment.matches)} CVE match(es)",
                "",
                f"- Product: `{assessment.product}` version "
                f"`{assessment.version}`",
                f"- Data sources: {', '.join(assessment.sources) or '-'}",
                f"- Summary: {_cell(assessment.reason, 300)}",
                "",
            ]
            for match in assessment.matches:
                badges = []
                if match.kev:
                    badges.append("CISA KEV")
                if match.epss:
                    badges.append(
                        f"EPSS {_fmt_float(match.epss.get('score'))}")
                if match.cvss_score is not None:
                    score = f"CVSS {match.cvss_score:g}"
                    if match.cvss_severity:
                        score += f" {match.cvss_severity}"
                    badges.append(score)
                title = f"##### {match.cve_id} - confidence "
                title += match.confidence
                if badges:
                    title += " - " + " / ".join(badges)
                lines += [title, ""]
                if match.description:
                    lines += [match.description, ""]
                lines.append(
                    f"- Confidence: **{match.confidence}** - "
                    + "; ".join(match.confidence_reasons))
                if match.cvss_score is not None:
                    cvss_line = f"- CVSS: {match.cvss_score:g}"
                    if match.cvss_severity:
                        cvss_line += f" {match.cvss_severity}"
                    if match.cvss_version:
                        cvss_line += f" (v{match.cvss_version})"
                    lines.append(cvss_line)
                if match.cwes:
                    lines.append(f"- CWE: {', '.join(match.cwes)}")
                if match.match_sources:
                    lines.append(
                        f"- Matched by: {', '.join(match.match_sources)}")
                if match.kev:
                    lines.append(
                        f"- CISA KEV: added "
                        f"{match.kev.get('date_added') or '-'}, due "
                        f"{match.kev.get('due_date') or '-'}, ransomware: "
                        f"{match.kev.get('ransomware') or '-'}")
                    if match.kev.get("required_action"):
                        lines.append(
                            "- Required action: "
                            + _cell(match.kev["required_action"], 300))
                if match.epss:
                    lines.append(
                        f"- EPSS: {_fmt_float(match.epss.get('score'))} "
                        f"(percentile "
                        f"{_fmt_float(match.epss.get('percentile'))}, date "
                        f"{match.epss.get('date') or '-'})")
                advisories = [item for item in (match.vendor_advisories or [])
                              if item.get("url")]
                if advisories:
                    links = [
                        _md_link(item.get("source") or item.get("title")
                                 or "vendor advisory", item.get("url"))
                        for item in advisories
                    ]
                    lines.append("- Vendor advisory: " + ", ".join(links))
                if match.nvd_url:
                    lines.append(
                        f"- NVD: {_md_link(match.cve_id, match.nvd_url)}")
                lines.append("")
    if not rendered_any:
        lines += [
            "No open ports with service probes were available for CVE "
            "matching.", ""]
    if data.get("method"):
        lines += [f"_{data['method']}_", ""]
    return lines


def _fmt_num(value: Any) -> str:
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "-"


_STATUS_LABELS = {
    "observed": "observed",
    "unknown": "unknown",
    "not_applicable": "not applicable",
}


def _entry_paths_section(report: HostScanReport) -> list:
    """Markdown lines for Jalur Masuk (entry paths)."""
    paths = report.entry_paths
    if paths is None:
        return []
    summary = report.entry_summary or {}
    totals = summary.get("totals") or {}
    by_conf = totals.get("by_confidence") or {}
    by_kind = summary.get("by_kind") or {}
    lines = [
        "## Jalur Masuk",
        "",
        _cell(summary.get("note") or (
            "Attacker-view entry paths from external scan evidence, CVE "
            "data, and exposure rules; no exploitation was performed."), 500),
        "",
        f"- Paths: {totals.get('paths', len(paths))}; findings: "
        f"{totals.get('findings', 0)}; confidence high "
        f"{by_conf.get('high', 0)}, medium {by_conf.get('medium', 0)}, low "
        f"{by_conf.get('low', 0)}; CISA KEV {totals.get('kev', 0)}",
        f"- Findings by source: CVE {by_kind.get('cve', 0)}, exposure "
        f"{by_kind.get('exposure', 0)}",
    ]
    baseline = report.baseline if isinstance(report.baseline, dict) else {}
    if baseline:
        lines.append(
            "- Accepted by baseline/exclusions: "
            f"{baseline.get('accepted_count', 0)} (excluded from Jalur "
            "Masuk and fail-on)")
    lines.append("")
    if not paths:
        lines += [
            "No services with CVE matches or exposure findings were "
            "available for entry path cards.", ""]
        return lines
    for path in paths:
        heading = f"### Jalur Masuk {path.get('rank', '?')}: {path.get('host')}"
        if path.get("ip") and path.get("ip") != path.get("host"):
            heading += f" ({path.get('ip')})"
        heading += (
            f" - {path.get('port')}/{path.get('protocol', 'tcp')} "
            f"{path.get('service')} [confidence: {path.get('confidence')}]")
        lines += [heading, ""]
        visible = path.get("visible") or {}
        lines += [
            "#### 1. Visible from the internet",
            "",
            f"- Summary: {_cell(visible.get('summary'), 400)}",
            f"- Endpoint: `{visible.get('endpoint') or '-'}`",
            f"- Service: {_cell(path.get('service'))} (service confidence: "
            f"{visible.get('service_confidence', '-')}; version confidence: "
            f"{visible.get('version_confidence', '-')})",
        ]
        if visible.get("observed_at"):
            lines.append(f"- Observed at: {visible.get('observed_at')}")
        if visible.get("reason"):
            lines.append(
                f"- Probe reason: {_cell(visible.get('reason'), 300)}")
        if visible.get("banner"):
            lines.append(
                f"- Banner/header evidence: "
                f"{_cell(visible.get('banner'), 400)}")
        tls = visible.get("tls") or {}
        if isinstance(tls, dict) and tls:
            lines += _tls_markdown_lines(tls)
        http_audit = visible.get("http") or {}
        if isinstance(http_audit, dict) and http_audit:
            lines += _http_markdown_lines(http_audit)
        lines.append("")
        for finding in path.get("findings") or []:
            cve_id = (finding.get("cve_id") or finding.get("title")
                      or "Exposure finding")
            finding_heading = (
                f"#### {cve_id} - finding confidence: "
                f"{finding.get('confidence', 'low')}")
            if finding.get("rank") is not None:
                finding_heading += f" (rank {finding.get('rank')})"
            lines += [finding_heading, ""]
            entry_point = finding.get("entry_point") or {}
            lines += [
                "##### 2. Entry point",
                "",
                f"- Status: {_cell(entry_point.get('status') or 'candidate')}",
                f"- Target: `{entry_point.get('target') or '-'}`",
                f"- Summary: {_cell(entry_point.get('summary'), 400)}",
            ]
            if entry_point.get("advisory_focus"):
                lines.append(
                    "- Advisory focus: "
                    f"{_cell(entry_point.get('advisory_focus'), 220)}")
            if entry_point.get("note"):
                lines.append(
                    f"- Note: {_cell(entry_point.get('note'), 300)}")
            lines += ["", "##### 3. Conditions for success", ""]
            for condition in finding.get("conditions") or []:
                status = condition.get("status") or "unknown"
                label = _STATUS_LABELS.get(status, status)
                lines.append(
                    f"- **{label}**: {_cell(condition.get('text'), 320)}")
            lines.append("")
            impact = finding.get("impact") or {}
            lines += [
                "##### 4. Impact",
                "",
                _cell(impact.get("summary")
                      or "No impact description is available.", 700),
                "",
            ]
            if impact.get("cvss_score") is not None:
                cvss = f"- CVSS: {_fmt_num(impact.get('cvss_score'))}"
                if impact.get("cvss_severity"):
                    cvss += f" {impact.get('cvss_severity')}"
                if impact.get("cvss_version"):
                    cvss += f" (v{impact.get('cvss_version')})"
                if impact.get("cvss_vector"):
                    cvss += f" - `{impact.get('cvss_vector')}`"
                lines.append(cvss)
            if impact.get("cwes"):
                lines.append(
                    f"- CWE: {', '.join(impact.get('cwes') or [])}")
            kev = impact.get("kev") or {}
            if isinstance(kev, dict) and kev:
                kev_bits = []
                if kev.get("date_added"):
                    kev_bits.append(f"added {kev['date_added']}")
                if kev.get("due_date"):
                    kev_bits.append(f"due {kev['due_date']}")
                if kev.get("ransomware"):
                    kev_bits.append(f"ransomware: {kev['ransomware']}")
                lines.append(
                    "- CISA KEV: "
                    + (_cell(", ".join(kev_bits), 240) if kev_bits
                       else "listed"))
            epss = impact.get("epss") or {}
            if isinstance(epss, dict) and epss:
                lines.append(
                    f"- EPSS: {_fmt_float(epss.get('score'))} "
                    f"(percentile {_fmt_float(epss.get('percentile'))}, "
                    f"date {epss.get('date') or '-'})")
            if impact.get("basis"):
                lines.append(
                    "- Basis: "
                    + _cell("; ".join(impact.get("basis") or []), 300))
            if impact.get("note"):
                lines.append(f"- Note: {_cell(impact.get('note'), 300)}")
            lines += ["", "##### 5. Safe evidence", ""]
            for item in finding.get("safe_evidence") or []:
                label = item.get("label") or item.get("kind") or "evidence"
                if item.get("kind") == "link" and item.get("url"):
                    lines.append(
                        f"- **{_cell(label, 100)}**: "
                        f"{_md_link(item.get('url'), item.get('url'))}")
                else:
                    lines.append(
                        f"- **{_cell(label, 100)}**: "
                        f"{_cell(item.get('value'), 500)}")
            lines.append("")
            remediation = finding.get("remediation") or {}
            lines += ["##### 6. Remediation", ""]
            for title, key in (("Permanent fix", "permanent"),
                               ("Temporary mitigation", "mitigation"),
                               ("Verify after fix", "verify")):
                values = remediation.get(key) or []
                if not values:
                    continue
                lines += [f"**{title}**", ""]
                lines += [f"- {_cell(value, 400)}" for value in values]
                lines.append("")
            sources = [str(url) for url in (remediation.get("sources") or [])
                       if url]
            if sources:
                links = ", ".join(_md_link(url, url) for url in sources)
                lines.append(f"- Sources: {links}")
            if remediation.get("note"):
                lines.append(
                    f"- Note: {_cell(remediation.get('note'), 300)}")
            lines.append("")
    return lines


def _tls_markdown_lines(tls: Dict[str, Any],
                        prefix: str = "- ") -> List[str]:
    if not isinstance(tls, dict) or not tls:
        return []
    lines: List[str] = []
    tls_text = " / ".join(
        str(item) for item in (
            tls.get("version"), tls.get("cipher"),
            tls.get("alpn")) if item)
    if tls_text:
        lines.append(f"{prefix}TLS: {_cell(tls_text, 240)}")
    certificate = tls.get("certificate")
    if isinstance(certificate, dict) and certificate:
        lines.append(
            f"{prefix}TLS certificate: "
            f"{_cell(certificate_summary(certificate), 500)}")
    weak = [str(item) for item in (tls.get("weak_protocols") or [])
            if item]
    if weak:
        lines.append(
            f"{prefix}Weak TLS protocols: {_cell(', '.join(weak), 200)}")
    checks = tls.get("checks")
    if isinstance(checks, list):
        for check in checks:
            if not isinstance(check, dict):
                continue
            check_id = _cell(check.get("id") or "check", 40)
            status = _cell(check.get("status") or "unknown", 20)
            detail = _cell(check.get("detail"), 300)
            lines.append(
                f"{prefix}TLS check {check_id}: **{status}** - {detail}")
    return lines


def _http_markdown_lines(http: Dict[str, Any],
                         prefix: str = "- ") -> List[str]:
    if not isinstance(http, dict) or not http:
        return []
    lines: List[str] = []
    scheme = str(http.get("scheme") or "http").upper()
    status = http.get("status")
    bits = [f"{scheme} {status}" if status else scheme]
    if http.get("title"):
        bits.append(f"title: {_cell(http.get('title'), 200)}")
    if scheme == "HTTP":
        if http.get("https_redirect"):
            bits.append(
                "redirect to HTTPS: "
                f"{_cell(http.get('redirect_location'), 200)}")
        elif http.get("redirect_location"):
            bits.append(
                f"redirect: {_cell(http.get('redirect_location'), 200)} "
                "(not HTTPS)")
        else:
            bits.append("no redirect to HTTPS")
    lines.append(f"{prefix}HTTP: {_cell('; '.join(bits), 400)}")
    fingerprints = http_fingerprint_summary(http.get("fingerprints"))
    if fingerprints:
        lines.append(
            f"{prefix}Version fingerprint: {_cell(fingerprints, 400)}")
    cookies = http_cookie_summary(http.get("cookies"))
    if cookies:
        lines.append(f"{prefix}Cookies: {_cell(cookies, 400)}")
    checks = http.get("checks")
    if isinstance(checks, list):
        for check in checks:
            if not isinstance(check, dict):
                continue
            check_id = _cell(check.get("id") or "check", 40)
            status_text = _cell(check.get("status") or "unknown", 20)
            detail = _cell(check.get("detail"), 300)
            lines.append(
                f"{prefix}HTTP check {check_id}: **{status_text}** - "
                f"{detail}")
    return lines


def _baseline_section(report: HostScanReport) -> list:
    """Markdown lines for accepted baseline and exception findings."""
    data = report.baseline if isinstance(report.baseline, dict) else {}
    if not data:
        return []
    accepted = data.get("accepted") or []
    unmatched = data.get("unmatched") or []
    lines = [
        "## Baseline and exclusions",
        "",
        f"- Accepted findings: {data.get('accepted_count', len(accepted))} "
        f"(excluded from Jalur Masuk and fail-on)",
        f"- Exception entries: {data.get('entries', 0)}; unmatched entries: "
        f"{data.get('unmatched_count', len(unmatched))}",
    ]
    for source in data.get("sources") or []:
        if not isinstance(source, dict):
            continue
        lines.append(
            f"- Source {_cell(source.get('type') or '-')}: "
            f"`{source.get('path') or '-'}` "
            f"({source.get('entries', 0)} entr"
            f"{'y' if source.get('entries') == 1 else 'ies'})")
    lines.append("")
    if not accepted:
        lines += ["No baseline or exclusion entry matched a finding.", ""]
    else:
        lines += [
            "| Endpoint | Service | Finding | Confidence | Source | Reason |",
            "|---|---|---|---|---|---|",
        ]
        for item in accepted:
            if not isinstance(item, dict):
                continue
            finding = (item.get("title") or item.get("cve_id")
                       or item.get("rule") or "Finding")
            source = _cell(item.get("source") or "-")
            if item.get("source_file"):
                source += f" ({_cell(item.get('source_file'), 80)})"
            lines.append(
                f"| {_cell(item.get('endpoint'))} | "
                f"{_cell(item.get('service'))} | {_cell(finding)} | "
                f"{_cell(item.get('confidence'))} | {source} | "
                f"{_cell(item.get('reason'), 300)} |")
        lines.append("")
    if unmatched:
        lines += ["**Unmatched exception entries**", ""]
        for entry in unmatched:
            if not isinstance(entry, dict):
                continue
            lines.append(
                f"- `{entry.get('rule')}` host={entry.get('host')} "
                f"port={entry.get('port')} protocol={entry.get('protocol')} "
                f"({_cell(entry.get('source'))})")
        lines.append("")
    return lines


def write_markdown(report: HostScanReport, path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    finish = report.finished_at or 0.0
    duration = max(0.0, finish - report.started_at) if finish else 0.0
    counts = report.confidence_counts()
    with_open = sum(1 for host in report.hosts if host.ports)
    lines = [
        "# XHackGuard host scan report",
        "",
        f"- Target: `{report.target}`",
        f"- Scope: {report.scope_summary or '-'}",
        f"- Generated: {iso_utc(finish) if finish else '-'}",
        f"- Duration: {duration:.1f}s",
        f"- Rate limit: {report.rate:g} connection(s)/s"
        + (f", jitter {report.jitter:g}s" if report.jitter else ""),
        f"- Timeout: {report.timeout:g}s",
        f"- Ports per host: {len(report.ports)}",
        f"- Connections: {report.connections}",
        "",
        "## Summary",
        "",
        "| Hosts | With open ports | Ports scanned | Open ports | High | Medium | Low |",
        "|---|---|---|---|---|---|---|",
        f"| {len(report.hosts)} | {with_open} | {report.ports_scanned} | "
        f"{report.open_ports} | {counts.get(CONFIDENCE_HIGH, 0)} | "
        f"{counts.get(CONFIDENCE_MEDIUM, 0)} | "
        f"{counts.get(CONFIDENCE_LOW, 0)} |",
        "",
        "Confidence is about the service label: **high** means the protocol "
        "answered with matching evidence, **medium** means partial evidence, "
        "and **low** means a standard-port hint only.",
        "",
    ]
    if report.scope_rules:
        lines += ["### Scope rules", ""]
        lines += [f"- `{rule}`" for rule in report.scope_rules]
        lines.append("")
    if report.skipped_hosts:
        lines += [f"### Skipped by scope ({len(report.skipped_hosts)})", ""]
        lines += [f"- `{item}`" for item in report.skipped_hosts[:100]]
        if len(report.skipped_hosts) > 100:
            lines.append(f"- ... and {len(report.skipped_hosts) - 100} more")
        lines.append("")

    lines += ["## Hosts", ""]
    for host in report.hosts:
        heading = f"### {host.host}"
        if host.ip != host.host:
            heading += f" ({host.ip})"
        lines += [
            heading,
            "",
            f"- Open: {len(host.ports)} &middot; closed: {host.closed} "
            f"&middot; filtered: {host.filtered}",
        ]
        if host.errors:
            lines.append("- Errors: " + "; ".join(_cell(err, 160)
                                                 for err in host.errors))
        lines.append("")
        if not host.ports:
            lines += ["No open TCP ports found in the scanned set.", ""]
            continue
        lines += [
            "| Port | Service | Product / version | Confidence | Version confidence | Reason |",
            "|---|---|---|---|---|---|",
        ]
        for port in host.ports:
            name, software, confidence, version_confidence = _service_cells(
                port.service)
            reason = port.service.reason if port.service else "not probed"
            lines.append(
                f"| {port.port}/tcp | {name} | {software} | "
                f"**{confidence}** | {version_confidence} | {_cell(reason)} |")
        lines.append("")
        for port in host.ports:
            service = port.service
            if service is None:
                continue
            lines += [
                f"#### {port.port}/tcp {service.name or 'unknown'} "
                f"(confidence: {service.confidence})",
                "",
                f"- Reason: {_cell(service.reason, 400)}",
            ]
            if service.tls:
                lines += _tls_markdown_lines(service.tls)
            http_audit = (service.details.get("http")
                          if isinstance(service.details, dict) else None)
            if isinstance(http_audit, dict) and http_audit:
                lines += _http_markdown_lines(http_audit)
            for key in ("selected_protocol", "failure_code", "smb_dialect",
                        "smb_security_mode", "ssh_protocol", "software"):
                value = service.details.get(key) if service.details else None
                if value not in (None, ""):
                    lines.append(f"- {key}: {_cell(value)}")
            lines.append("")
            if service.evidence:
                lines += ["**Evidence**", ""] + _evidence_block(service.evidence)
        lines.append("")

    if report.cve_summary:
        lines += _cve_section(report)

    if report.entry_paths is not None:
        lines += _entry_paths_section(report)

    if report.baseline is not None:
        lines += _baseline_section(report)

    if report.notes:
        lines += ["## Notes", ""]
        lines += [f"- {note}" for note in report.notes]
        lines.append("")
    target.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- #
# Standalone HTML report and CSV inventory
# --------------------------------------------------------------------------- #
INVENTORY_COLUMNS = (
    "host", "ip", "port", "protocol", "state", "service", "product",
    "version", "confidence", "version_confidence",
    "tls", "tls_version", "tls_certificate_subject",
    "tls_certificate_issuer", "tls_certificate_not_after",
    "tls_certificate_expired", "tls_issues",
    "http_status", "http_title", "http_https_redirect",
    "http_missing_security_headers", "http_cookies", "http_fingerprints",
    "http_issues", "cve_count", "cve_ids", "entry_path_rank",
    "entry_path_confidence", "top_finding",
)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _port_int(value: Any):
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _inventory_path_map(payload: Dict[str, Any]) -> Dict[tuple, Dict[str, Any]]:
    mapping: Dict[tuple, Dict[str, Any]] = {}
    for path in payload.get("entry_paths") or []:
        if not isinstance(path, dict):
            continue
        key = (
            str(path.get("host") or ""),
            str(path.get("ip") or ""),
            _port_int(path.get("port")),
            str(path.get("protocol") or "tcp").lower(),
        )
        mapping[key] = path
    return mapping


def inventory_rows(payload: Dict[str, Any]) -> List[Dict[str, str]]:
    """One CSV inventory row per open port in a report dictionary."""
    data = payload if isinstance(payload, dict) else {}
    paths = _inventory_path_map(data)
    rows: List[Dict[str, str]] = []
    for host in data.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        host_name = str(host.get("host") or "")
        ip = str(host.get("ip") or "")
        for port_entry in host.get("ports") or []:
            if not isinstance(port_entry, dict):
                continue
            port = port_entry.get("port")
            protocol = str(port_entry.get("protocol") or "tcp").lower()
            service = (port_entry.get("service")
                       if isinstance(port_entry.get("service"), dict) else {})
            tls = (service.get("tls")
                   if isinstance(service.get("tls"), dict) else {})
            certificate = (tls.get("certificate")
                           if isinstance(tls.get("certificate"), dict) else {})
            tls_issues = [
                str(item.get("rule") or item.get("title") or "")
                for item in tls.get("issues") or []
                if isinstance(item, dict)
                and (item.get("rule") or item.get("title"))]
            details = (service.get("details")
                       if isinstance(service.get("details"), dict) else {})
            http_audit = (details.get("http")
                          if isinstance(details.get("http"), dict) else {})
            security = (http_audit.get("security_headers")
                        if isinstance(http_audit.get("security_headers"),
                                      dict) else {})
            http_issues = [
                str(item.get("rule") or item.get("title") or "")
                for item in http_audit.get("issues") or []
                if isinstance(item, dict)
                and (item.get("rule") or item.get("title"))]
            assessment = (port_entry.get("cve")
                          if isinstance(port_entry.get("cve"), dict) else {})
            matches = [item for item in assessment.get("matches") or []
                       if isinstance(item, dict)]
            cve_ids = [str(item.get("cve_id")) for item in matches
                       if item.get("cve_id")]
            path = paths.get((host_name, ip, _port_int(port), protocol), {})
            findings = (path.get("findings")
                        if isinstance(path.get("findings"), list) else [])
            top = (findings[0] if findings and isinstance(findings[0], dict)
                   else {})
            scheme = str(http_audit.get("scheme") or "").lower()
            if not http_audit:
                redirect_cell = ""
            elif scheme == "https":
                redirect_cell = "n/a"
            else:
                redirect_cell = ("yes" if http_audit.get("https_redirect")
                                 else "no")
            expired = ("" if "expired" not in certificate
                       else ("yes" if certificate.get("expired") else "no"))
            rows.append({
                "host": host_name,
                "ip": ip,
                "port": "" if port is None else str(port),
                "protocol": protocol,
                "state": str(port_entry.get("state") or "open"),
                "service": str(service.get("label")
                               or service.get("name") or ""),
                "product": str(service.get("product") or ""),
                "version": str(service.get("version") or ""),
                "confidence": str(service.get("confidence") or ""),
                "version_confidence": str(
                    service.get("version_confidence") or ""),
                "tls": "yes" if tls else "no",
                "tls_version": str(tls.get("version") or ""),
                "tls_certificate_subject": str(
                    certificate.get("subject") or ""),
                "tls_certificate_issuer": str(
                    certificate.get("issuer") or ""),
                "tls_certificate_not_after": str(
                    certificate.get("not_after") or ""),
                "tls_certificate_expired": expired,
                "tls_issues": "; ".join(tls_issues),
                "http_status": ("" if http_audit.get("status") in (None, "")
                                else str(http_audit.get("status"))),
                "http_title": str(http_audit.get("title") or ""),
                "http_https_redirect": redirect_cell,
                "http_missing_security_headers": "; ".join(
                    str(item) for item in security.get("missing") or []
                    if item),
                "http_cookies": http_cookie_summary(
                    http_audit.get("cookies")),
                "http_fingerprints": http_fingerprint_summary(
                    http_audit.get("fingerprints")),
                "http_issues": "; ".join(http_issues),
                "cve_count": str(len(matches)),
                "cve_ids": "; ".join(cve_ids),
                "entry_path_rank": ("" if path.get("rank") in (None, "")
                                    else str(path.get("rank"))),
                "entry_path_confidence": str(path.get("confidence") or ""),
                "top_finding": str(top.get("cve_id") or top.get("title")
                                   or ""),
            })
    return rows


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def render_csv(payload: Dict[str, Any]) -> str:
    """Return the CSV inventory text for a host scan report dictionary."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(INVENTORY_COLUMNS)
    for row in inventory_rows(payload):
        writer.writerow([_csv_safe(row.get(column, ""))
                         for column in INVENTORY_COLUMNS])
    return buffer.getvalue()


def write_csv(report: Any, path) -> None:
    """Write the CSV inventory for a HostScanReport or payload dict."""
    payload = (report.to_dict() if isinstance(report, HostScanReport)
               else report)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="") as handle:
        handle.write(render_csv(payload))


_HTML_STYLE = """
:root { color-scheme: light dark; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
  Roboto, Arial, sans-serif; line-height: 1.5; background: #f5f7fa;
  color: #18212b; }
.page { max-width: 1100px; margin: 0 auto; padding: 24px 20px 48px; }
header { margin-bottom: 20px; }
.eyebrow { margin: 0; text-transform: uppercase; letter-spacing: .08em;
  font-size: 12px; color: #5b6b7b; }
h1 { margin: 4px 0 6px; font-size: 28px; }
h2 { margin: 28px 0 10px; font-size: 21px; border-bottom: 1px solid #ccd6e0;
  padding-bottom: 4px; }
h3 { margin: 20px 0 6px; font-size: 17px; }
h4 { margin: 16px 0 6px; font-size: 15px; }
h5 { margin: 12px 0 4px; font-size: 13px; text-transform: uppercase;
  letter-spacing: .05em; color: #45576a; }
p { margin: 6px 0; }
.muted { color: #5b6b7b; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 12px 0; }
.card-metric { background: #fff; border: 1px solid #d4dde6; border-radius: 6px;
  padding: 10px 14px; min-width: 120px; }
.card-metric strong { display: block; font-size: 20px; }
.card-metric span { font-size: 12px; color: #5b6b7b; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 14px;
  background: #fff; font-size: 13px; }
th, td { border: 1px solid #d4dde6; padding: 5px 8px; text-align: left;
  vertical-align: top; }
th { background: #e9eff5; font-weight: 600; }
code { background: #e9eff5; padding: 1px 4px; border-radius: 3px;
  font-size: 12px; word-break: break-word; }
pre { background: #101820; color: #e6edf3; padding: 10px; border-radius: 5px;
  overflow-x: auto; font-size: 12px; white-space: pre-wrap; }
details { background: #fff; border: 1px solid #d4dde6; border-radius: 6px;
  margin: 8px 0; padding: 8px 12px; }
summary { cursor: pointer; font-weight: 600; }
.badge { display: inline-block; padding: 1px 7px; border-radius: 10px;
  font-size: 11px; background: #e1e9f1; }
.badge.issue { background: #ffe1df; color: #8a1c17; }
.badge.ok { background: #dff3e4; color: #1c5c2b; }
.badge.not_applicable { background: #eceff3; color: #465566; }
.finding { background: #fff; border: 1px solid #d4dde6; border-radius: 6px;
  padding: 12px 14px; margin: 10px 0; }
ul { margin: 4px 0 8px; padding-left: 22px; }
a { color: #1b5fa8; }
@media (prefers-color-scheme: dark) {
  body { background: #0e141a; color: #e6edf3; }
  .eyebrow, .muted, .card-metric span, h5 { color: #93a1b0; }
  .card-metric, table, details, .finding { background: #151d26;
    border-color: #2a3745; }
  th { background: #1d2833; }
  th, td { border-color: #2a3745; }
  h2 { border-color: #2a3745; }
  code { background: #1d2833; }
  a { color: #7cb7ff; }
  .badge { background: #243140; }
  .badge.issue { background: #4a1f1c; color: #ffb4ad; }
  .badge.ok { background: #1c3a25; color: #a9e6b8; }
}
"""


def _html(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _html_table(headers: List[str], rows: List[List[str]]) -> List[str]:
    parts = ["<table><thead><tr>"]
    parts += [f"<th>{_html(cell)}</th>" for cell in headers]
    parts.append("</tr></thead><tbody>")
    for row in rows:
        parts.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in row)
                     + "</tr>")
    parts.append("</tbody></table>")
    return parts


def _html_lists(items: Any) -> List[str]:
    values = [str(item) for item in items or [] if str(item or "").strip()]
    if not values:
        return []
    return ["<ul>"] + [f"<li>{_html(item)}</li>" for item in values] + ["</ul>"]


def _html_link(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    if text.lower().startswith(("http://", "https://")):
        return (f'<a href="{_html(text)}" rel="noopener noreferrer">'
                f"{_html(text)}</a>")
    return _html(text)


def _html_status_badge(status: Any) -> str:
    value = str(status or "unknown")
    css = value if value in ("ok", "issue", "not_applicable") else ""
    return f'<span class="badge {_html(css)}">{_html(value)}</span>'


def _html_tls_block(tls: Any) -> List[str]:
    if not isinstance(tls, dict) or not tls:
        return []
    parts = ['<div class="subblock">', "<h5>TLS</h5>"]
    base = " / ".join(str(item) for item in (
        tls.get("version"), tls.get("cipher"), tls.get("alpn")) if item)
    if base:
        parts.append(f"<p>TLS: {_html(base)}</p>")
    certificate = tls.get("certificate")
    if isinstance(certificate, dict) and certificate:
        parts.append(
            "<p>TLS certificate: "
            f"<code>{_html(certificate_summary(certificate))}</code></p>")
    weak = [str(item) for item in tls.get("weak_protocols") or [] if item]
    if weak:
        parts.append(
            f"<p>Weak TLS protocols: {_html(', '.join(weak))}</p>")
    checks = tls.get("checks")
    if isinstance(checks, list) and checks:
        rows = []
        for check in checks:
            if not isinstance(check, dict):
                continue
            rows.append([
                _html(check.get("id") or "check"),
                _html_status_badge(check.get("status")),
                _html(check.get("detail")),
            ])
        parts += _html_table(["TLS check", "Status", "Detail"], rows)
    parts.append("</div>")
    return parts


def _html_http_block(http: Any) -> List[str]:
    if not isinstance(http, dict) or not http:
        return []
    parts = ['<div class="subblock">', "<h5>HTTP</h5>"]
    scheme = str(http.get("scheme") or "http").upper()
    status = http.get("status")
    bits = [f"{scheme} {status}" if status else scheme]
    if http.get("title"):
        bits.append(f"title: {http.get('title')}")
    if scheme == "HTTP":
        if http.get("https_redirect"):
            bits.append(
                f"redirect to HTTPS: {http.get('redirect_location') or ''}")
        elif http.get("redirect_location"):
            bits.append(
                f"redirect: {http.get('redirect_location')} (not HTTPS)")
        else:
            bits.append("no redirect to HTTPS")
    parts.append(f"<p>HTTP: {_html('; '.join(bits))}</p>")
    fingerprints = http_fingerprint_summary(http.get("fingerprints"))
    if fingerprints:
        parts.append(f"<p>Version fingerprint: {_html(fingerprints)}</p>")
    cookies = http_cookie_summary(http.get("cookies"))
    if cookies:
        parts.append(f"<p>Cookies: {_html(cookies)}</p>")
    checks = http.get("checks")
    if isinstance(checks, list) and checks:
        rows = []
        for check in checks:
            if not isinstance(check, dict):
                continue
            rows.append([
                _html(check.get("id") or "check"),
                _html_status_badge(check.get("status")),
                _html(check.get("detail")),
            ])
        parts += _html_table(["HTTP check", "Status", "Detail"], rows)
    parts.append("</div>")
    return parts


def _html_finding(finding: Dict[str, Any]) -> List[str]:
    title = (finding.get("cve_id") or finding.get("title")
             or "Exposure finding")
    heading = (f"{title} - finding confidence: "
               f"{finding.get('confidence') or 'low'}")
    if finding.get("rank") is not None:
        heading += f" (rank {finding.get('rank')})"
    parts = ['<div class="finding">', f"<h4>{_html(heading)}</h4>"]
    entry_point = (finding.get("entry_point")
                   if isinstance(finding.get("entry_point"), dict) else {})
    parts.append("<h5>Entry point</h5>")
    parts.append(
        f"<p>Status: {_html(entry_point.get('status') or 'candidate')}; "
        f"target: <code>{_html(entry_point.get('target') or '-')}</code></p>")
    if entry_point.get("summary"):
        parts.append(f"<p>{_html(entry_point.get('summary'))}</p>")
    if entry_point.get("advisory_focus"):
        parts.append(
            f"<p>Advisory focus: {_html(entry_point.get('advisory_focus'))}</p>")
    if entry_point.get("note"):
        parts.append(f"<p class=\"muted\">{_html(entry_point.get('note'))}</p>")
    conditions = [item for item in finding.get("conditions") or []
                  if isinstance(item, dict)]
    if conditions:
        parts.append("<h5>Conditions for success</h5>")
        rows = []
        for item in conditions:
            status = str(item.get("status") or "unknown")
            label = _STATUS_LABELS.get(status, status)
            rows.append([_html(label), _html(item.get("text"))])
        parts += _html_table(["Status", "Condition"], rows)
    impact = (finding.get("impact")
              if isinstance(finding.get("impact"), dict) else {})
    parts.append("<h5>Impact</h5>")
    parts.append(
        f"<p>{_html(impact.get('summary') or 'No impact description is available.')}</p>")
    if impact.get("cvss_score") is not None:
        cvss = f"CVSS {_fmt_num(impact.get('cvss_score'))}"
        if impact.get("cvss_severity"):
            cvss += f" {impact.get('cvss_severity')}"
        if impact.get("cvss_vector"):
            cvss += f" ({impact.get('cvss_vector')})"
        parts.append(f"<p>{_html(cvss)}</p>")
    if impact.get("cwes"):
        parts.append(
            f"<p>CWE: {_html(', '.join(str(item) for item in impact['cwes']))}</p>")
    kev = impact.get("kev")
    if isinstance(kev, dict) and kev:
        bits = []
        if kev.get("date_added"):
            bits.append(f"added {kev['date_added']}")
        if kev.get("due_date"):
            bits.append(f"due {kev['due_date']}")
        if kev.get("ransomware"):
            bits.append(f"ransomware: {kev['ransomware']}")
        parts.append(
            "<p>CISA KEV: "
            + _html(", ".join(bits) if bits else "listed") + "</p>")
    epss = impact.get("epss")
    if isinstance(epss, dict) and epss:
        parts.append(
            f"<p>EPSS: {_fmt_float(epss.get('score'))} "
            f"(percentile {_fmt_float(epss.get('percentile'))})</p>")
    if impact.get("basis"):
        parts.append("<p>Basis:</p>")
        parts += _html_lists(impact.get("basis"))
    if impact.get("note"):
        parts.append(f"<p class=\"muted\">{_html(impact.get('note'))}</p>")
    evidence = [item for item in finding.get("safe_evidence") or []
                if isinstance(item, dict)]
    if evidence:
        parts.append("<h5>Safe evidence</h5>")
        rows = []
        for item in evidence:
            label = str(item.get("label") or item.get("kind") or "evidence")
            value = (item.get("url") if item.get("kind") == "link"
                     else item.get("value"))
            if item.get("kind") == "link" and item.get("url"):
                rendered = _html_link(item.get("url"))
            else:
                rendered = _html(value)
            rows.append([_html(label), rendered])
        parts += _html_table(["Evidence", "Value"], rows)
    remediation = (finding.get("remediation")
                   if isinstance(finding.get("remediation"), dict) else {})
    if remediation:
        parts.append("<h5>Remediation</h5>")
        for label, key in (("Permanent fix", "permanent"),
                           ("Temporary mitigation", "mitigation"),
                           ("Verify after fix", "verify")):
            values = remediation.get(key) or []
            if not values:
                continue
            parts.append(f"<p><strong>{_html(label)}</strong></p>")
            parts += _html_lists(values)
        sources = [str(url) for url in (remediation.get("sources") or [])
                   if str(url or "").strip()]
        if sources:
            parts.append("<p>Sources: " + ", ".join(
                _html_link(url) for url in sources) + "</p>")
        if remediation.get("note"):
            parts.append(
                f"<p class=\"muted\">{_html(remediation.get('note'))}</p>")
    parts.append("</div>")
    return parts


def render_html(payload: Dict[str, Any]) -> str:
    """Return a standalone HTML report for a host scan dictionary."""
    data = payload if isinstance(payload, dict) else {}
    target = str(data.get("target") or "-")
    generated = str(data.get("generated_at") or "-")
    duration = data.get("duration")
    scope = data.get("scope") if isinstance(data.get("scope"), dict) else {}
    settings = (data.get("settings")
                if isinstance(data.get("settings"), dict) else {})
    totals = data.get("totals") if isinstance(data.get("totals"), dict) else {}
    confidence = (totals.get("confidence")
                  if isinstance(totals.get("confidence"), dict) else {})
    hosts = [item for item in data.get("hosts") or []
             if isinstance(item, dict)]
    entry_paths = [item for item in data.get("entry_paths") or []
                   if isinstance(item, dict)]
    entry_summary = (data.get("entry_summary")
                     if isinstance(data.get("entry_summary"), dict) else {})
    entry_totals = (entry_summary.get("totals")
                    if isinstance(entry_summary.get("totals"), dict) else {})
    entry_by_kind = (entry_summary.get("by_kind")
                     if isinstance(entry_summary.get("by_kind"), dict) else {})
    cve_summary = data.get("cve") if isinstance(data.get("cve"), dict) else {}
    baseline = (data.get("baseline")
                if isinstance(data.get("baseline"), dict) else {})
    notes = [str(note) for note in data.get("notes") or [] if note]

    parts: List[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{_html(HOST_SCAN_NAME)} - {_html(target)}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        '<main class="page">',
        "<header>",
        f'<p class="eyebrow">{_html(HOST_SCAN_NAME)} '
        f"{_html(HOST_SCAN_VERSION)}</p>",
        f"<h1>Host Scan: {_html(target)}</h1>",
        f'<p class="muted">Generated {_html(generated)}'
        + (f" &middot; duration {_html(duration)}s"
           if duration is not None else "") + "</p>",
        "</header>",
    ]

    parts.append("<h2>Summary</h2>")
    parts.append('<div class="cards">')
    for value, label in (
            (totals.get("hosts", len(hosts)), "Hosts"),
            (totals.get("open_ports", 0), "Open ports"),
            (totals.get("ports_scanned", 0), "Ports scanned"),
            (entry_totals.get("findings", 0), "Jalur Masuk findings"),
            (cve_summary.get("totals", {}).get("matched_cves", 0)
             if isinstance(cve_summary.get("totals"), dict) else 0,
             "CVE matches"),
            (baseline.get("accepted_count", 0), "Accepted findings")):
        parts.append(
            f'<div class="card-metric"><strong>{_html(value)}</strong>'
            f"<span>{_html(label)}</span></div>")
    parts.append("</div>")
    summary_rows = [
        [_html("Target"), _html(target)],
        [_html("Scope"), _html(scope.get("summary") or "-")],
        [_html("Confidence"), _html(
            f"high {confidence.get('high', 0)}, "
            f"medium {confidence.get('medium', 0)}, "
            f"low {confidence.get('low', 0)}")],
        [_html("Settings"), _html(
            f"ports={len(settings.get('ports') or [])}; "
            f"rate={settings.get('rate', '-')}/s; "
            f"timeout={settings.get('timeout', '-')}s; "
            f"workers={settings.get('workers', '-')}; "
            f"max_hosts={settings.get('max_hosts', '-')}")],
        [_html("Jalur Masuk"), _html(
            f"paths {entry_totals.get('paths', len(entry_paths))}; "
            f"findings {entry_totals.get('findings', 0)} "
            f"(CVE {entry_by_kind.get('cve', 0)}, "
            f"exposure {entry_by_kind.get('exposure', 0)}); "
            f"KEV {entry_totals.get('kev', 0)}")],
    ]
    scope_rules = [str(rule) for rule in scope.get("rules") or [] if rule]
    if scope_rules:
        summary_rows.append([_html("Scope rules"), _html("; ".join(scope_rules))])
    parts += _html_table(["Item", "Value"], summary_rows)

    parts.append("<h2>Hosts</h2>")
    if not hosts:
        parts.append('<p class="muted">No hosts were scanned.</p>')
    for host in hosts:
        name = str(host.get("host") or host.get("ip") or "-")
        ip = str(host.get("ip") or "-")
        heading = name if name == ip else f"{name} ({ip})"
        parts.append(f"<h3>{_html(heading)}</h3>")
        counts = (host.get("counts")
                  if isinstance(host.get("counts"), dict) else {})
        parts.append(
            f'<p class="muted">Open: {_html(counts.get("open", 0))} '
            f"&middot; closed: {_html(counts.get('closed', 0))} "
            f"&middot; filtered: {_html(counts.get('filtered', 0))}</p>")
        errors = [str(item) for item in host.get("errors") or [] if item]
        if errors:
            parts.append("<p>Errors: " + _html("; ".join(errors)) + "</p>")
        ports = [item for item in host.get("ports") or []
                 if isinstance(item, dict)]
        if not ports:
            parts.append(
                '<p class="muted">No open TCP ports found in the scanned set.</p>')
            continue
        rows = []
        for port_entry in ports:
            service = (port_entry.get("service")
                       if isinstance(port_entry.get("service"), dict) else None)
            if service is None:
                rows.append([
                    _html(f"{port_entry.get('port', '?')}/"
                          f"{port_entry.get('protocol') or 'tcp'}"),
                    _html(port_entry.get("state") or "open"),
                    _html("- not probed -"), _html("-"), _html("-"),
                    _html("-"), _html("not probed")])
                continue
            product_version = " ".join(str(item) for item in (
                service.get("product"), service.get("version")) if item)
            rows.append([
                _html(f"{port_entry.get('port', '?')}/"
                      f"{port_entry.get('protocol') or 'tcp'}"),
                _html(port_entry.get("state") or "open"),
                _html(service.get("label") or service.get("name")
                      or "unknown"),
                _html(product_version or "-"),
                _html(service.get("confidence") or "-"),
                _html(service.get("version_confidence") or "-"),
                _html(service.get("reason") or "-"),
            ])
        parts += _html_table(
            ["Port", "State", "Service", "Product / version",
             "Confidence", "Version confidence", "Reason"], rows)
        for port_entry in ports:
            service = (port_entry.get("service")
                       if isinstance(port_entry.get("service"), dict) else None)
            if service is None:
                continue
            port_label = (f"{port_entry.get('port', '?')}/"
                          f"{port_entry.get('protocol') or 'tcp'}")
            service_text = (service.get("label") or service.get("name")
                            or "unknown")
            parts.append(
                f"<details><summary>{_html(port_label)} "
                f"{_html(service_text)} "
                f"(confidence: {_html(service.get('confidence') or '-')})"
                "</summary>")
            if service.get("reason"):
                parts.append(f"<p>Reason: {_html(service.get('reason'))}</p>")
            parts += _html_tls_block(service.get("tls"))
            details = (service.get("details")
                       if isinstance(service.get("details"), dict) else {})
            parts += _html_http_block(details.get("http"))
            if service.get("evidence"):
                parts.append("<h5>Evidence</h5>")
                parts.append(f"<pre>{_html(service.get('evidence'))}</pre>")
            parts.append("</details>")

    if cve_summary:
        parts.append("<h2>CVE matches</h2>")
        cve_totals = (cve_summary.get("totals")
                      if isinstance(cve_summary.get("totals"), dict) else {})
        cve_conf = (cve_totals.get("by_confidence")
                    if isinstance(cve_totals.get("by_confidence"),
                                  dict) else {})
        cve_rows = [
            [_html("Offline cache only"),
             _html("yes" if cve_summary.get("offline") else "no")],
            [_html("Cache"), _html(
                f"{cve_summary.get('cache_dir') or '-'} "
                f"(max age {cve_summary.get('max_age_hours', 0)}h)")],
            [_html("Services checked"), _html(
                f"{cve_totals.get('services_checked', 0)} of "
                f"{cve_totals.get('services_seen', 0)}; with matches: "
                f"{cve_totals.get('services_with_matches', 0)}")],
            [_html("CVE matches"), _html(
                f"{cve_totals.get('matched_cves', 0)} "
                f"({cve_totals.get('unique_cves', 0)} unique); confidence "
                f"high {cve_conf.get('high', 0)}, "
                f"medium {cve_conf.get('medium', 0)}, "
                f"low {cve_conf.get('low', 0)}")],
            [_html("CISA KEV / EPSS"), _html(
                f"KEV {cve_totals.get('kev', 0)}; "
                f"EPSS {cve_totals.get('epss', 0)}; suppressed by vendor "
                f"advisory: {cve_totals.get('suppressed_by_vendor', 0)}")],
        ]
        parts += _html_table(["Item", "Value"], cve_rows)
        feeds = cve_summary.get("feeds")
        if isinstance(feeds, dict) and feeds:
            feed_rows = []
            for key, feed in feeds.items():
                feed = feed if isinstance(feed, dict) else {}
                feed_rows.append([
                    _html(key), _html(feed.get("status") or "-"),
                    _html(feed.get("count", 0)),
                    _html(feed.get("fetched_at") or "-"),
                    _html(feed.get("error") or "")])
            parts += _html_table(
                ["Feed", "Status", "Records", "Fetched", "Note"],
                feed_rows)
        warnings = [str(item) for item in cve_summary.get("warnings") or []
                    if item]
        if warnings:
            parts.append("<h4>Feed warnings</h4>")
            parts += _html_lists(warnings)
        for host in hosts:
            cve_ports = [item for item in host.get("ports") or []
                         if isinstance(item, dict)
                         and isinstance(item.get("cve"), dict)]
            if not cve_ports:
                continue
            host_name = str(host.get("host") or host.get("ip") or "-")
            ip = str(host.get("ip") or "")
            label = (host_name if not ip or ip == host_name
                     else f"{host_name} ({ip})")
            parts.append(f"<h3>{_html(label)}</h3>")
            for port_entry in cve_ports:
                assessment = port_entry["cve"]
                service = (port_entry.get("service")
                           if isinstance(port_entry.get("service"), dict)
                           else {})
                service_text = (service.get("label") or service.get("name")
                                or "unknown")
                port_heading = (f"{port_entry.get('port', '?')}/"
                                f"{port_entry.get('protocol') or 'tcp'} "
                                f"{service_text}")
                matches = [item for item in assessment.get("matches") or []
                           if isinstance(item, dict)]
                if not assessment.get("checked"):
                    parts.append(
                        f'<p><strong>{_html(port_heading)}</strong>: '
                        f"not checked - {_html(assessment.get('reason'))}</p>")
                    continue
                if not matches:
                    reason = str(assessment.get("reason") or "")
                    parts.append(
                        f'<p><strong>{_html(port_heading)}</strong>: '
                        f"0 matches"
                        + (f" - {_html(reason)}" if reason else "") + "</p>")
                    continue
                parts.append(
                    f'<h4>{_html(port_heading)}: {len(matches)} '
                    f"match(es) [{_html(assessment.get('display_product') or assessment.get('product') or '-')} "
                    f"{_html(assessment.get('version') or '')}]</h4>")
                match_rows = []
                for match in matches:
                    kev = match.get("kev")
                    epss = match.get("epss")
                    flags = []
                    if isinstance(kev, dict) and kev:
                        flags.append("CISA KEV")
                    if isinstance(epss, dict) and epss.get("score") is not None:
                        flags.append(f"EPSS {_fmt_float(epss.get('score'))}")
                    cvss = "-"
                    if match.get("cvss_score") is not None:
                        cvss = _fmt_num(match.get("cvss_score"))
                        if match.get("cvss_severity"):
                            cvss += f" {match.get('cvss_severity')}"
                    match_rows.append([
                        _html(match.get("cve_id") or "CVE"),
                        _html(match.get("confidence") or "-"),
                        _html(cvss),
                        _html(", ".join(flags) or "-"),
                        _html(match.get("description") or ""),
                    ])
                parts += _html_table(
                    ["CVE", "Confidence", "CVSS", "Flags", "Description"],
                    match_rows)
        if not any(isinstance(port.get("cve"), dict)
                   for host in hosts for port in host.get("ports") or []
                   if isinstance(port, dict)):
            parts.append('<p class="muted">No CVE assessments in hosts.</p>')

    parts.append("<h2>Jalur Masuk</h2>")
    note = entry_summary.get("note")
    if note:
        parts.append(f'<p class="muted">{_html(note)}</p>')
    parts.append(
        f'<p>Paths: {_html(entry_totals.get("paths", len(entry_paths)))}; '
        f"findings: {_html(entry_totals.get('findings', 0))}; "
        f"CVE {_html(entry_by_kind.get('cve', 0))}, "
        f"exposure {_html(entry_by_kind.get('exposure', 0))}</p>")
    if baseline:
        parts.append(
            f"<p>Accepted by baseline/exclusions: "
            f"{_html(baseline.get('accepted_count', 0))} (excluded from "
            "Jalur Masuk and fail-on)</p>")
    if not entry_paths:
        parts.append(
            '<p class="muted">No services with CVE matches or exposure '
            "findings were available for entry path cards.</p>")
    for path in entry_paths:
        heading = (f"Jalur Masuk {path.get('rank', '?')}: "
                   f"{path.get('host') or '-'}")
        if path.get("ip") and path.get("ip") != path.get("host"):
            heading += f" ({path.get('ip')})"
        heading += (f" - {path.get('port', '?')}/"
                    f"{path.get('protocol') or 'tcp'} "
                    f"{path.get('service') or '-'} "
                    f"[confidence: {path.get('confidence') or '-'}]")
        parts.append(f'<article class="card"><h3>{_html(heading)}</h3>')
        visible = (path.get("visible")
                   if isinstance(path.get("visible"), dict) else {})
        if visible.get("summary"):
            parts.append(f"<p>{_html(visible.get('summary'))}</p>")
        if visible.get("endpoint"):
            parts.append(
                f"<p>Endpoint: <code>{_html(visible.get('endpoint'))}</code>"
                + (f" &middot; observed {_html(visible.get('observed_at'))}"
                   if visible.get("observed_at") else "") + "</p>")
        if visible.get("reason"):
            parts.append(
                f"<p>Probe reason: {_html(visible.get('reason'))}</p>")
        if visible.get("banner"):
            parts.append(
                f"<p>Banner/header evidence: {_html(visible.get('banner'))}</p>")
        parts += _html_tls_block(visible.get("tls"))
        parts += _html_http_block(visible.get("http"))
        for finding in path.get("findings") or []:
            if isinstance(finding, dict):
                parts += _html_finding(finding)
        parts.append("</article>")

    if baseline:
        parts.append("<h2>Baseline and exclusions</h2>")
        accepted = [item for item in baseline.get("accepted") or []
                    if isinstance(item, dict)]
        unmatched = [item for item in baseline.get("unmatched") or []
                     if isinstance(item, dict)]
        parts.append(
            f"<p>Accepted findings: {_html(baseline.get('accepted_count', len(accepted)))} "
            f"(excluded from Jalur Masuk and fail-on); exception entries: "
            f"{_html(baseline.get('entries', 0))}; unmatched entries: "
            f"{_html(baseline.get('unmatched_count', len(unmatched)))}</p>")
        sources = [item for item in baseline.get("sources") or []
                   if isinstance(item, dict)]
        if sources:
            parts.append("<h4>Sources</h4>")
            rows = [[
                _html(item.get("type") or "-"),
                _html(item.get("path") or "-"),
                _html(item.get("entries", 0)),
            ] for item in sources]
            parts += _html_table(["Type", "Path", "Entries"], rows)
        if accepted:
            rows = []
            for item in accepted:
                source = str(item.get("source") or "-")
                if item.get("source_file"):
                    source += f": {item.get('source_file')}"
                label = (item.get("title") or item.get("cve_id")
                         or item.get("rule") or "finding")
                rows.append([
                    _html(item.get("endpoint") or "-"),
                    _html(label),
                    _html(item.get("confidence") or "-"),
                    _html(source),
                    _html(item.get("reason") or "-"),
                ])
            parts += _html_table(
                ["Endpoint", "Finding", "Confidence", "Source", "Reason"],
                rows)
        if unmatched:
            parts.append("<h4>Unmatched entries</h4>")
            rows = [[
                _html(item.get("rule") or "-"),
                _html(item.get("host") or "*"),
                _html(item.get("port") if item.get("port") is not None
                      else "*"),
                _html(item.get("reason") or ""),
                _html(item.get("source") or "-"),
            ] for item in unmatched]
            parts += _html_table(
                ["Rule", "Host", "Port", "Reason", "Source"], rows)

    if notes:
        parts.append("<h2>Notes</h2>")
        parts += _html_lists(notes)

    parts += ["</main>", "</body>", "</html>"]
    return "\n".join(parts) + "\n"


def write_html(report: Any, path) -> None:
    """Write the standalone HTML report for a HostScanReport or payload."""
    payload = (report.to_dict() if isinstance(report, HostScanReport)
               else report)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(payload), encoding="utf-8")


def write_zip(path: Any, members: Any) -> None:
    """Write a ZIP bundle from (archive name, text or bytes) pairs."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    items = members.items() if isinstance(members, dict) else members
    with zipfile.ZipFile(target, "w",
                         compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in items:
            raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
            info = zipfile.ZipInfo(str(name))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, raw)


# --------------------------------------------------------------------------- #
# SARIF and fail thresholds
# --------------------------------------------------------------------------- #
def _number(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _string_list(value: Any) -> List[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item).strip() for item in value if str(item).strip()]


def _cvss_severity(score: Any) -> str:
    number = _number(score)
    if number is None or number <= 0:
        return ""
    if number >= 9.0:
        return "critical"
    if number >= 7.0:
        return "high"
    if number >= 4.0:
        return "medium"
    return "low"


def _finding_severity(finding: Dict[str, Any]) -> str:
    impact = finding.get("impact")
    if not isinstance(impact, dict):
        return ""
    severity = str(impact.get("cvss_severity") or "").strip().lower()
    if severity in _SEVERITY_ORDER:
        return severity
    return _cvss_severity(impact.get("cvss_score"))


def _finding_matches(finding: Dict[str, Any], threshold: str) -> bool:
    impact = finding.get("impact")
    if not isinstance(impact, dict):
        impact = {}
    if threshold == "any":
        return True
    if threshold == "kev":
        return bool(impact.get("kev"))
    rank = _SEVERITY_ORDER.get(threshold, 0)
    severity = _finding_severity(finding)
    return _SEVERITY_ORDER.get(severity, 0) >= rank > 0


def evaluate_fail_on(payload: Dict[str, Any], fail_on: str) -> Dict[str, Any]:
    """Count findings that meet the selected fail threshold."""
    threshold = str(fail_on or "").strip().lower()
    if threshold in ("", "none"):
        threshold = ""
    elif threshold not in FAIL_ON_LEVELS:
        raise ValueError(
            "fail-on must be one of: none, " + ", ".join(FAIL_ON_LEVELS))
    hits = 0
    total = 0
    for path in payload.get("entry_paths") or []:
        for finding in path.get("findings") or []:
            if finding.get("accepted") or finding.get("suppression"):
                continue
            total += 1
            if threshold and _finding_matches(finding, threshold):
                hits += 1
    return {
        "threshold": threshold,
        "exceeded": bool(threshold and hits > 0),
        "hits": hits,
        "total_findings": total,
    }


def _finding_rule_id(finding: Dict[str, Any]) -> str:
    cve_id = str(finding.get("cve_id") or "").strip()
    if cve_id:
        return cve_id
    rule_key = str(finding.get("rule") or "").strip() or "exposure"
    return f"hostscan:exposure:{rule_key}"


def _finding_title(finding: Dict[str, Any]) -> str:
    cve_id = str(finding.get("cve_id") or "").strip()
    if cve_id:
        return cve_id
    return str(finding.get("title") or _finding_rule_id(finding)).strip()


def _finding_kind(finding: Dict[str, Any]) -> str:
    return "exposure" if finding.get("kind") == "exposure" else "cve"


def _finding_impact(finding: Dict[str, Any]) -> Dict[str, Any]:
    impact = finding.get("impact")
    return impact if isinstance(impact, dict) else {}


def _finding_security_severity(finding: Dict[str, Any],
                               severity: str) -> str:
    score = _number(_finding_impact(finding).get("cvss_score"))
    if score is not None and score > 0:
        return f"{score:.1f}"
    return _SECURITY_SEVERITY.get(severity, "")


def _finding_help(finding: Dict[str, Any]) -> str:
    parts: List[str] = []
    remediation = finding.get("remediation")
    if isinstance(remediation, dict):
        for label, key in (("Permanent fix", "permanent"),
                           ("Temporary mitigation", "mitigation"),
                           ("Verify after fix", "verify")):
            items = _string_list(remediation.get(key))
            if items:
                parts.append(label + ":\n" + "\n".join(
                    f"- {item}" for item in items))
        note = str(remediation.get("note") or "").strip()
        if note:
            parts.append(note)
    entry = finding.get("entry_point")
    if isinstance(entry, dict):
        note = str(entry.get("note") or "").strip()
        if note:
            parts.append("Note: " + note)
    return "\n\n".join(parts) or "Review the finding."


def _endpoint_label(path: Dict[str, Any]) -> str:
    host = str(path.get("host") or path.get("ip") or "unknown").strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = path.get("port")
    protocol = str(path.get("protocol") or "tcp").strip().lower()
    return f"{host}:{port}/{protocol}"


def _artifact_uri(path: Dict[str, Any]) -> str:
    host = str(path.get("host") or path.get("ip") or "unknown").strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = path.get("port")
    protocol = str(path.get("protocol") or "tcp").strip().lower()
    return f"hostscan://{host}/{port}/{protocol}"


def _finding_message(finding: Dict[str, Any], path: Dict[str, Any]) -> str:
    endpoint = _endpoint_label(path)
    service = str(path.get("service") or "service").strip()
    confidence = str(finding.get("confidence") or "unknown").strip()
    cve_id = str(finding.get("cve_id") or "").strip()
    if cve_id:
        summary = str(_finding_impact(finding).get("summary") or "").strip()
        text = (f"{cve_id} matches {service} on {endpoint} "
                f"(finding confidence: {confidence}).")
        if summary:
            text += " " + summary
    else:
        title = _finding_title(finding)
        text = (f"{title} on {endpoint} ({service}) - "
                f"finding confidence: {confidence}.")
    return text[:2000]


def _sarif_level(finding: Dict[str, Any], severity: str) -> str:
    if severity in _SARIF_LEVEL:
        return _SARIF_LEVEL[severity]
    if _finding_kind(finding) == "exposure":
        confidence = str(finding.get("confidence") or "").strip().lower()
        return "note" if confidence == "low" else "warning"
    return "warning"


def _fingerprint(rule_id: str, path: Dict[str, Any]) -> str:
    seed = "|".join(str(value) for value in (
        path.get("host") or "", path.get("ip") or "", path.get("port") or "",
        str(path.get("protocol") or "tcp").lower(), rule_id))
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def _rule_from_finding(finding: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    severity = _finding_severity(finding)
    impact = _finding_impact(finding)
    kind = _finding_kind(finding)
    level = _sarif_level(finding, severity)
    title = _finding_title(finding)
    description = (str(impact.get("summary") or "").strip()
                   or str((finding.get("entry_point") or {}).get("summary")
                          or "").strip()
                   or title)
    help_text = _finding_help(finding)[:4000]
    cwes = _string_list(impact.get("cwes"))
    tags = ["hostscan", kind] + cwes
    if impact.get("kev"):
        tags.append("kev")
    name = title if title.startswith("CVE-") else "".join(
        word.capitalize() for word in title.split()) or "Exposure"
    properties: Dict[str, Any] = {
        "tags": tags,
        "severity": severity or ("exposure" if kind == "exposure" else "unknown"),
    }
    security = _finding_security_severity(finding, severity)
    if security:
        properties["security-severity"] = security
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": title[:200]},
        "fullDescription": {"text": description[:1000]},
        "defaultConfiguration": {"level": level},
        "help": {"text": help_text, "markdown": help_text},
        "properties": properties,
    }


def _result_from_finding(finding: Dict[str, Any], path: Dict[str, Any],
                         rule_id: str) -> Dict[str, Any]:
    severity = _finding_severity(finding)
    impact = _finding_impact(finding)
    kind = _finding_kind(finding)
    cve_id = str(finding.get("cve_id") or "").strip()
    endpoint = _endpoint_label(path)
    host = str(path.get("host") or path.get("ip") or "").strip()
    ip = str(path.get("ip") or "").strip()
    protocol = str(path.get("protocol") or "tcp").strip().lower()
    properties: Dict[str, Any] = {
        "kind": kind,
        "confidence": str(finding.get("confidence") or ""),
        "severity": severity or "",
        "host": host,
        "ip": ip,
        "port": path.get("port"),
        "protocol": protocol,
        "service": str(path.get("service") or ""),
        "entry_path_rank": path.get("rank"),
        "finding_rank": finding.get("rank"),
        "kev": bool(impact.get("kev")),
    }
    if cve_id:
        properties["cve_id"] = cve_id
    cwes = _string_list(impact.get("cwes"))
    if cwes:
        properties["cwes"] = cwes
    score = _number(impact.get("cvss_score"))
    if score is not None:
        properties["cvss_score"] = score
    cvss_severity = str(impact.get("cvss_severity") or "").strip()
    if cvss_severity:
        properties["cvss_severity"] = cvss_severity
    epss = impact.get("epss")
    if isinstance(epss, dict):
        epss_score = _number(epss.get("score"))
        if epss_score is not None:
            properties["epss_score"] = epss_score
    entry = finding.get("entry_point")
    if isinstance(entry, dict) and entry.get("target"):
        properties["target"] = str(entry.get("target"))
    logical_name = endpoint
    return {
        "ruleId": rule_id,
        "level": _sarif_level(finding, severity),
        "message": {"text": _finding_message(finding, path)},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _artifact_uri(path)},
            },
            "logicalLocations": [{
                "name": logical_name,
                "kind": "resource",
            }],
        }],
        "partialFingerprints": {
            "xhackguard/hostscan/v1": _fingerprint(rule_id, path),
        },
        "properties": properties,
    }


def _accepted_sarif_result(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Build a suppressed SARIF result for one accepted finding."""
    finding = item.get("finding")
    if not isinstance(finding, dict) or not finding:
        return None
    rule_id = _finding_rule_id(finding)
    path = {
        "host": item.get("host") or "",
        "ip": item.get("ip") or "",
        "port": item.get("port"),
        "protocol": item.get("protocol") or "tcp",
        "service": item.get("service") or "",
        "rank": item.get("entry_path_rank"),
    }
    result = _result_from_finding(finding, path, rule_id)
    suppression = (finding.get("suppression")
                   if isinstance(finding.get("suppression"), dict) else {})
    reason = str(suppression.get("reason") or item.get("reason")
                 or "Accepted in baseline or exceptions").strip()
    source = str(suppression.get("source") or item.get("source") or "")
    supp = {"kind": "external", "justification": reason[:1000]}
    if source or item.get("source_file"):
        supp["properties"] = {}
        if source:
            supp["properties"]["source"] = source
        if item.get("source_file"):
            supp["properties"]["source_file"] = str(item.get("source_file"))
    result["suppressions"] = [supp]
    result["properties"]["accepted"] = True
    if source:
        result["properties"]["baseline_source"] = source
    return result


def build_sarif(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 document from a host scan report dictionary."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for path in payload.get("entry_paths") or []:
        for finding in path.get("findings") or []:
            rule_id = _finding_rule_id(finding)
            if rule_id not in rules:
                rules[rule_id] = _rule_from_finding(finding, rule_id)
            results.append(_result_from_finding(finding, path, rule_id))
    active_count = len(results)
    baseline = payload.get("baseline")
    accepted = (baseline.get("accepted")
                if isinstance(baseline, dict) else None)
    accepted_count = 0
    for item in accepted or []:
        if not isinstance(item, dict):
            continue
        finding = item.get("finding")
        if not isinstance(finding, dict) or not finding:
            continue
        rule_id = _finding_rule_id(finding)
        if rule_id not in rules:
            rules[rule_id] = _rule_from_finding(finding, rule_id)
        result = _accepted_sarif_result(item)
        if result is None:
            continue
        results.append(result)
        accepted_count += 1
    invocation: Dict[str, Any] = {"executionSuccessful": True}
    generated = str(payload.get("generated_at") or "").strip()
    if generated:
        invocation["endTimeUtc"] = generated
    run_properties: Dict[str, Any] = {
        "target": str(payload.get("target") or ""),
        "total_findings": active_count,
    }
    if accepted_count:
        run_properties["accepted_findings"] = accepted_count
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": str(payload.get("tool") or HOST_SCAN_NAME),
                    "informationUri": _SARIF_INFO_URI,
                    "version": HOST_SCAN_VERSION,
                    "rules": list(rules.values()),
                },
            },
            "results": results,
            "invocations": [invocation],
            "properties": run_properties,
        }],
    }


def render_sarif(payload: Dict[str, Any]) -> str:
    """Return the SARIF JSON text for a host scan report dictionary."""
    return json.dumps(build_sarif(payload), indent=2, ensure_ascii=False) + "\n"


def write_sarif(report: Any, path) -> None:
    """Write a SARIF 2.1.0 report for a HostScanReport or payload dict."""
    payload = (report.to_dict() if isinstance(report, HostScanReport)
               else report)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_sarif(payload), encoding="utf-8")
