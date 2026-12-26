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

    if report.notes:
        lines += ["## Notes", ""]
        lines += [f"- {note}" for note in report.notes]
        lines.append("")
    target.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
