"""JSON and Markdown report writers for the external host scanner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    HostScanReport,
    iso_utc,
)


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
        "",
    ]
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
            tls_text = " / ".join(
                str(item) for item in (
                    tls.get("version"), tls.get("cipher"),
                    tls.get("alpn")) if item)
            if tls_text:
                lines.append(f"- TLS: {_cell(tls_text, 240)}")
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
                tls = service.tls
                tls_text = " / ".join(
                    str(item) for item in (
                        tls.get("version"), tls.get("cipher"),
                        tls.get("alpn")) if item)
                if tls_text:
                    lines.append(f"- TLS: {tls_text}")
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

    if report.notes:
        lines += ["## Notes", ""]
        lines += [f"- {note}" for note in report.notes]
        lines.append("")
    target.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
