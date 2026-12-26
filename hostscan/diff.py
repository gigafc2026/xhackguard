"""Compare two host scan JSON reports (old -> new).

The diff mode only reads existing reports. It makes no network requests and
does not scan or change any target.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import REPORT_FORMAT
from .report import _HTML_STYLE, write_zip as write_zip_bundle

TOOL_NAME = "XHackGuard Host Scan Diff"
DIFF_FORMAT = "hostscan-diff/1"

SERVICE_FIELDS = ("name", "product", "version", "confidence",
                  "version_confidence")
CVE_FIELDS = ("confidence", "confidence_reasons", "cvss_score",
              "cvss_severity", "cvss_vector", "cvss_version", "cwes",
              "match_sources", "vendor_advisories", "nvd_url")
KEV_FIELDS = ("name", "vendor", "product", "date_added", "due_date",
              "required_action", "ransomware", "notes")
EPSS_FIELDS = ("score", "percentile", "date")

# Section key, display label and describe_entry() kind for each diff area.
DIFF_AREAS = (
    ("ports", "Ports", "port"),
    ("services", "Services", "service"),
    ("cves", "CVE", "cve"),
    ("kev", "KEV", "kev"),
    ("epss", "EPSS", "epss"),
)

DIFF_NOTE = (
    "Port changes track endpoint state and the exposed service label. "
    "Service changes track name, product, version and confidence. CVE "
    "changes track match metadata only; CISA KEV and EPSS changes are "
    "tracked separately, including for added or removed CVEs.")


class DiffError(ValueError):
    """A report could not be loaded or compared."""


def load_report(path) -> Dict[str, Any]:
    """Load and validate one hostscan-report/1 JSON file."""
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise DiffError(f"cannot read {target}: {reason}") from None
    try:
        data = json.loads(text)
    except (ValueError, UnicodeError) as exc:
        raise DiffError(f"invalid JSON in {target}: {exc}") from None
    if not isinstance(data, dict):
        raise DiffError(f"{target}: report root must be a JSON object")
    fmt = data.get("format")
    if fmt != REPORT_FORMAT:
        raise DiffError(
            f"{target}: unsupported report format {fmt!r}; expected "
            f"{REPORT_FORMAT!r}")
    if not isinstance(data.get("hosts", []), list):
        raise DiffError(f"{target}: 'hosts' must be a list")
    return data


def _endpoint(ip: str, port: int) -> str:
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _port_int(value: Any) -> Optional[int]:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _number(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def _text_list(value: Any, *, sort: bool = False) -> List[str]:
    items: List[str] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _text(item)
            if text and text not in items:
                items.append(text)
    if sort:
        items.sort()
    return items


def _advisory_urls(value: Any) -> List[str]:
    urls: List[str] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if not isinstance(item, dict):
                continue
            url = _text(item.get("url"))
            if url and url not in urls:
                urls.append(url)
    urls.sort()
    return urls


def _service_label(service: Any) -> str:
    if not isinstance(service, dict):
        return ""
    label = _text(service.get("label"))
    if label:
        return label
    name = _text(service.get("name")) or "unknown"
    software = _text(service.get("software"))
    if not software:
        software = " ".join(
            part for part in (_text(service.get("product")),
                              _text(service.get("version"))) if part)
    return " ".join(part for part in (name, software) if part)


def _service_snapshot(service: Any) -> Optional[Dict[str, str]]:
    if not isinstance(service, dict):
        return None
    return {
        "label": _service_label(service),
        "name": _text(service.get("name")),
        "product": _text(service.get("product")),
        "version": _text(service.get("version")),
        "confidence": _text(service.get("confidence")),
        "version_confidence": _text(service.get("version_confidence")),
    }


def _kev_snapshot(kev: Any) -> Optional[Dict[str, str]]:
    if not isinstance(kev, dict) or not kev:
        return None
    return {field: _text(kev.get(field)) for field in KEV_FIELDS}


def _epss_snapshot(epss: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(epss, dict) or not epss:
        return None
    return {
        "score": _number(epss.get("score")),
        "percentile": _number(epss.get("percentile")),
        "date": _text(epss.get("date")),
    }


def _finding_snapshot(host: str, ip: str, port: int, protocol: str,
                      endpoint: str, service_label: str, cve_id: str,
                      match: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "endpoint": endpoint,
        "service": service_label,
        "cve_id": cve_id,
        "confidence": _text(match.get("confidence")),
        "confidence_reasons": _text_list(match.get("confidence_reasons")),
        "cvss_score": _number(match.get("cvss_score")),
        "cvss_severity": _text(match.get("cvss_severity")),
        "cvss_vector": _text(match.get("cvss_vector")),
        "cvss_version": _text(match.get("cvss_version")),
        "cwes": _text_list(match.get("cwes"), sort=True),
        "match_sources": _text_list(match.get("match_sources"), sort=True),
        "vendor_advisories": _advisory_urls(match.get("vendor_advisories")),
        "nvd_url": _text(match.get("nvd_url")),
        "kev": _kev_snapshot(match.get("kev")),
        "epss": _epss_snapshot(match.get("epss")),
    }


def _collect(report: Dict[str, Any]):
    ports: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
    services: Dict[Tuple[str, str, int, str], Dict[str, str]] = {}
    findings: Dict[Tuple[str, str, int, str, str], Dict[str, Any]] = {}
    hosts = report.get("hosts")
    if not isinstance(hosts, list):
        hosts = []
    for host_entry in hosts:
        if not isinstance(host_entry, dict):
            continue
        ip = _text(host_entry.get("ip"))
        host = _text(host_entry.get("host")) or ip
        if not ip:
            ip = host
        if not host or not ip:
            continue
        port_entries = host_entry.get("ports")
        if not isinstance(port_entries, list):
            continue
        for port_entry in port_entries:
            if not isinstance(port_entry, dict):
                continue
            port = _port_int(port_entry.get("port"))
            if port is None:
                continue
            protocol = _text(port_entry.get("protocol")).lower() or "tcp"
            key = (host, ip, port, protocol)
            endpoint = f"{_endpoint(ip, port)}/{protocol}"
            service_raw = port_entry.get("service")
            service = _service_snapshot(service_raw)
            service_label = _service_label(service_raw)
            ports[key] = {
                "host": host,
                "ip": ip,
                "port": port,
                "protocol": protocol,
                "endpoint": endpoint,
                "state": _text(port_entry.get("state")) or "open",
                "service_label": service_label,
                "service": service,
            }
            if service is not None:
                services[key] = service
            cve = port_entry.get("cve")
            matches = cve.get("matches") if isinstance(cve, dict) else None
            if not isinstance(matches, list):
                continue
            for match in matches:
                if not isinstance(match, dict):
                    continue
                cve_id = _text(match.get("cve_id"))
                if not cve_id:
                    continue
                finding_key = key + (cve_id,)
                findings[finding_key] = _finding_snapshot(
                    host, ip, port, protocol, endpoint, service_label,
                    cve_id, match)
    return ports, services, findings


def _diff_fields(old: Dict[str, Any], new: Dict[str, Any],
                 fields, prefix: str = "") -> List[Dict[str, Any]]:
    changes: List[Dict[str, Any]] = []
    for field in fields:
        before = old.get(field)
        after = new.get(field)
        if before != after:
            changes.append({"field": prefix + field,
                            "old": before, "new": after})
    return changes


def _port_changes(old: Dict[str, Any],
                  new: Dict[str, Any]) -> List[Dict[str, Any]]:
    changes: List[Dict[str, Any]] = []
    if old["state"] != new["state"]:
        changes.append({"field": "state", "old": old["state"],
                        "new": new["state"]})
    old_service = old.get("service")
    new_service = new.get("service")
    if old_service is None or new_service is None:
        if (old_service is None) != (new_service is None):
            changes.append({
                "field": "service",
                "old": old.get("service_label") or "",
                "new": new.get("service_label") or "",
            })
        return changes
    for change in _diff_fields(old_service, new_service, SERVICE_FIELDS):
        changes.append({
            "field": "service." + change["field"],
            "old": change["old"],
            "new": change["new"],
        })
    return changes


def _port_entry(snap: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "host": snap["host"],
        "ip": snap["ip"],
        "port": snap["port"],
        "protocol": snap["protocol"],
        "endpoint": snap["endpoint"],
        "state": snap["state"],
        "service": snap.get("service_label") or "",
    }


def _service_entry(key: Tuple[str, str, int, str],
                   service: Dict[str, str]) -> Dict[str, Any]:
    host, ip, port, protocol = key
    return {
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": protocol,
        "endpoint": f"{_endpoint(ip, port)}/{protocol}",
        "service": service.get("label") or "",
        "service_name": service.get("name") or "",
        "product": service.get("product") or "",
        "version": service.get("version") or "",
        "confidence": service.get("confidence") or "",
        "version_confidence": service.get("version_confidence") or "",
    }


def _finding_base(snap: Dict[str, Any]) -> Dict[str, Any]:
    epss = snap.get("epss")
    epss_score = epss.get("score") if isinstance(epss, dict) else None
    return {
        "host": snap["host"],
        "ip": snap["ip"],
        "port": snap["port"],
        "protocol": snap["protocol"],
        "endpoint": snap["endpoint"],
        "service": snap.get("service") or "",
        "cve_id": snap["cve_id"],
        "confidence": snap.get("confidence") or "",
        "cvss_score": snap.get("cvss_score"),
        "cvss_severity": snap.get("cvss_severity") or "",
        "kev": snap.get("kev") is not None,
        "epss": epss_score,
    }


def _counts(added: int, removed: int, changed: int,
            unchanged: int) -> Dict[str, int]:
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def _report_meta(report: Dict[str, Any], path: Any) -> Dict[str, str]:
    return {
        "path": str(path or ""),
        "target": _text(report.get("target")),
        "generated_at": _text(report.get("generated_at")),
    }


def _compare_ports(old_ports, new_ports):
    old_keys = set(old_ports)
    new_keys = set(new_ports)
    added = [_port_entry(new_ports[key]) for key in sorted(new_keys - old_keys)]
    removed = [_port_entry(old_ports[key]) for key in sorted(old_keys - new_keys)]
    changed = []
    unchanged = 0
    for key in sorted(old_keys & new_keys):
        changes = _port_changes(old_ports[key], new_ports[key])
        if changes:
            changed.append({**_port_entry(new_ports[key]),
                            "changes": changes})
        else:
            unchanged += 1
    return added, removed, changed, unchanged


def _compare_services(old_services, new_services):
    old_keys = set(old_services)
    new_keys = set(new_services)
    added = [_service_entry(key, new_services[key])
             for key in sorted(new_keys - old_keys)]
    removed = [_service_entry(key, old_services[key])
               for key in sorted(old_keys - new_keys)]
    changed = []
    unchanged = 0
    for key in sorted(old_keys & new_keys):
        changes = _diff_fields(old_services[key], new_services[key],
                               SERVICE_FIELDS)
        if changes:
            changed.append({
                **_service_entry(key, new_services[key]),
                "changes": changes,
            })
        else:
            unchanged += 1
    return added, removed, changed, unchanged


def _compare_findings(old_findings, new_findings):
    old_keys = set(old_findings)
    new_keys = set(new_findings)
    added = [_finding_base(new_findings[key])
             for key in sorted(new_keys - old_keys)]
    removed = [_finding_base(old_findings[key])
               for key in sorted(old_keys - new_keys)]
    changed = []
    unchanged = 0
    for key in sorted(old_keys & new_keys):
        changes = _diff_fields(old_findings[key], new_findings[key],
                               CVE_FIELDS)
        if changes:
            changed.append({**_finding_base(new_findings[key]),
                            "changes": changes})
        else:
            unchanged += 1
    return added, removed, changed, unchanged


def _compare_intel(old_findings, new_findings, field: str, meta_fields,
                   prefix: str):
    old_keys = {key for key, snap in old_findings.items()
                if snap.get(field) is not None}
    new_keys = {key for key, snap in new_findings.items()
                if snap.get(field) is not None}
    added = [{**_finding_base(new_findings[key]),
              field: new_findings[key][field]}
             for key in sorted(new_keys - old_keys)]
    removed = [{**_finding_base(old_findings[key]),
                field: old_findings[key][field]}
               for key in sorted(old_keys - new_keys)]
    changed = []
    unchanged = 0
    for key in sorted(old_keys & new_keys):
        changes = _diff_fields(old_findings[key][field],
                               new_findings[key][field],
                               meta_fields, prefix=prefix)
        if changes:
            changed.append({
                **_finding_base(new_findings[key]),
                field: new_findings[key][field],
                "changes": changes,
            })
        else:
            unchanged += 1
    return added, removed, changed, unchanged


def diff_reports(old: Dict[str, Any], new: Dict[str, Any], *,
                 old_path: Any = "", new_path: Any = "") -> Dict[str, Any]:
    """Compare two loaded host scan reports (OLD -> NEW)."""
    old_ports, old_services, old_findings = _collect(old)
    new_ports, new_services, new_findings = _collect(new)
    port_added, port_removed, port_changed, port_unchanged = _compare_ports(
        old_ports, new_ports)
    service_added, service_removed, service_changed, service_unchanged = (
        _compare_services(old_services, new_services))
    cve_added, cve_removed, cve_changed, cve_unchanged = _compare_findings(
        old_findings, new_findings)
    kev_added, kev_removed, kev_changed, kev_unchanged = _compare_intel(
        old_findings, new_findings, "kev", KEV_FIELDS, "kev.")
    epss_added, epss_removed, epss_changed, epss_unchanged = _compare_intel(
        old_findings, new_findings, "epss", EPSS_FIELDS, "epss.")
    return {
        "tool": TOOL_NAME,
        "format": DIFF_FORMAT,
        "old": _report_meta(old, old_path),
        "new": _report_meta(new, new_path),
        "note": DIFF_NOTE,
        "summary": {
            "ports": _counts(len(port_added), len(port_removed),
                              len(port_changed), port_unchanged),
            "services": _counts(len(service_added), len(service_removed),
                                 len(service_changed), service_unchanged),
            "cves": _counts(len(cve_added), len(cve_removed),
                             len(cve_changed), cve_unchanged),
            "kev": _counts(len(kev_added), len(kev_removed),
                            len(kev_changed), kev_unchanged),
            "epss": _counts(len(epss_added), len(epss_removed),
                             len(epss_changed), epss_unchanged),
        },
        "ports": {"added": port_added, "removed": port_removed,
                  "changed": port_changed},
        "services": {"added": service_added, "removed": service_removed,
                     "changed": service_changed},
        "cves": {"added": cve_added, "removed": cve_removed,
                 "changed": cve_changed},
        "kev": {"added": kev_added, "removed": kev_removed,
                "changed": kev_changed},
        "epss": {"added": epss_added, "removed": epss_removed,
                 "changed": epss_changed},
    }


def fmt_value(value: Any) -> str:
    """Compact, deterministic text for a diff value."""
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, (list, tuple)):
        parts = [fmt_value(item) for item in value]
        return ", ".join(parts) if parts else "-"
    if isinstance(value, dict):
        parts = [f"{key}={fmt_value(item)}" for key, item in value.items()
                 if item not in (None, "")]
        return ", ".join(parts) if parts else "-"
    text = " ".join(str(value).split())
    return text if text else "-"


def changes_text(changes: Any) -> str:
    parts = []
    for change in changes or []:
        if not isinstance(change, dict):
            continue
        parts.append(
            f"{change.get('field')}: {fmt_value(change.get('old'))} -> "
            f"{fmt_value(change.get('new'))}")
    return "; ".join(parts)


def _host_suffix(entry: Dict[str, Any]) -> str:
    host = _text(entry.get("host"))
    ip = _text(entry.get("ip"))
    return f" ({host})" if host and host != ip else ""


def describe_entry(kind: str, entry: Dict[str, Any],
                   markdown: bool = False) -> str:
    """One-line description used by the terminal and Markdown diff."""
    endpoint_text = _text(entry.get("endpoint")) or "-"
    endpoint = f"`{endpoint_text}`" if markdown else endpoint_text
    suffix = _host_suffix(entry)
    changes = entry.get("changes") or []
    if kind in ("port", "service"):
        detail = (changes_text(changes) if changes
                  else _text(entry.get("service")) or "no service")
        return f"{endpoint}{suffix} - {detail}"
    cve_id = _text(entry.get("cve_id")) or "-"
    if kind == "cve":
        if changes:
            return f"{endpoint}{suffix} - {cve_id} - {changes_text(changes)}"
        bits = []
        confidence = _text(entry.get("confidence"))
        if confidence:
            bits.append(f"confidence {confidence}")
        cvss = entry.get("cvss_score")
        if cvss is not None:
            severity = _text(entry.get("cvss_severity"))
            bits.append(f"CVSS {fmt_value(cvss)}"
                        + (f" {severity}" if severity else ""))
        if entry.get("kev"):
            bits.append("CISA KEV")
        if entry.get("epss") is not None:
            bits.append(f"EPSS {fmt_value(entry.get('epss'))}")
        detail = f" ({', '.join(bits)})" if bits else ""
        return f"{endpoint}{suffix} - {cve_id}{detail}"
    if kind == "kev":
        if changes:
            return f"{endpoint}{suffix} - {cve_id} - {changes_text(changes)}"
        kev = entry.get("kev") if isinstance(entry.get("kev"), dict) else {}
        bits = []
        if kev.get("date_added"):
            bits.append(f"added {kev['date_added']}")
        if kev.get("due_date"):
            bits.append(f"due {kev['due_date']}")
        if kev.get("ransomware"):
            bits.append(f"ransomware {kev['ransomware']}")
        if kev.get("required_action"):
            bits.append(f"action: {kev['required_action']}")
        detail = f" - {'; '.join(bits)}" if bits else " - listed"
        return f"{endpoint}{suffix} - {cve_id}{detail}"
    if kind == "epss":
        if changes:
            return f"{endpoint}{suffix} - {cve_id} - {changes_text(changes)}"
        epss = entry.get("epss") if isinstance(entry.get("epss"), dict) else {}
        detail = (f"score {fmt_value(epss.get('score'))}, "
                  f"percentile {fmt_value(epss.get('percentile'))}, "
                  f"date {epss.get('date') or '-'}")
        return f"{endpoint}{suffix} - {cve_id} - {detail}"
    return f"{endpoint}{suffix}"


def _md_cell(value: Any, limit: int = 180) -> str:
    text = " ".join(str(value or "").split()).replace("|", "\\|")
    return text if len(text) <= limit else text[:limit - 1] + "..."


_MD_AREAS = (
    ("ports", "Ports", "port"),
    ("services", "Services", "service"),
    ("cves", "CVE matches", "cve"),
    ("kev", "CISA KEV", "kev"),
    ("epss", "EPSS", "epss"),
)


def render_markdown(diff: Dict[str, Any]) -> str:
    """Render a diff document as Markdown."""
    old = diff.get("old") or {}
    new = diff.get("new") or {}
    lines = [
        "# XHackGuard host scan diff",
        "",
        "- Old: `" + _md_cell(old.get("path") or "-") + "` (target `"
        + _md_cell(old.get("target") or "-") + "`, generated "
        + _md_cell(old.get("generated_at") or "-") + ")",
        "- New: `" + _md_cell(new.get("path") or "-") + "` (target `"
        + _md_cell(new.get("target") or "-") + "`, generated "
        + _md_cell(new.get("generated_at") or "-") + ")",
        "",
    ]
    if diff.get("note"):
        lines += [_md_cell(diff.get("note"), 600), ""]
    lines += [
        "## Summary",
        "",
        "| Area | Added | Removed | Changed | Unchanged |",
        "|---|---|---|---|---|",
    ]
    summary = diff.get("summary") or {}
    for key, title, _kind in _MD_AREAS:
        counts = summary.get(key) or {}
        lines.append(
            f"| {title} | {counts.get('added', 0)} | "
            f"{counts.get('removed', 0)} | {counts.get('changed', 0)} | "
            f"{counts.get('unchanged', 0)} |")
    lines.append("")
    for key, title, kind in _MD_AREAS:
        lines += [f"## {title}", ""]
        area = diff.get(key) or {}
        any_item = False
        for status, heading in (("added", "Added"),
                                ("removed", "Removed"),
                                ("changed", "Changed")):
            entries = area.get(status) or []
            if not entries:
                continue
            any_item = True
            lines += [f"### {heading} ({len(entries)})", ""]
            for entry in entries:
                lines.append(
                    "- " + describe_entry(kind, entry, markdown=True))
            lines.append("")
        if not any_item:
            lines += ["No changes.", ""]
    return "\n".join(lines).rstrip() + "\n"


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


def render_html(diff: Dict[str, Any]) -> str:
    """Render a standalone HTML diff report (embedded CSS, no scripts)."""
    old = diff.get("old") if isinstance(diff.get("old"), dict) else {}
    new = diff.get("new") if isinstance(diff.get("new"), dict) else {}
    target = _text(new.get("target")) or _text(old.get("target")) or "-"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>XHackGuard Host Scan Diff - {_html(target)}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        '<div class="page">',
        "<header>",
        '<p class="eyebrow">XHackGuard Host Scan Diff</p>',
        f"<h1>Host Scan Diff: {_html(target)}</h1>",
        "</header>",
    ]
    meta_rows = []
    for label, meta in (("Old report", old), ("New report", new)):
        meta_rows.append([
            _html(label),
            f"<code>{_html(meta.get('path') or '-')}</code>",
            _html(meta.get("target") or "-"),
            _html(meta.get("generated_at") or "-"),
        ])
    parts += _html_table(
        ["Report", "Path", "Target", "Generated"], meta_rows)
    note = diff.get("note")
    if note:
        parts.append(f'<p class="muted">{_html(note)}</p>')

    parts.append("<h2>Summary</h2>")
    summary = (diff.get("summary")
               if isinstance(diff.get("summary"), dict) else {})
    summary_rows = []
    for key, title, _kind in _MD_AREAS:
        counts = (summary.get(key)
                  if isinstance(summary.get(key), dict) else {})
        summary_rows.append(
            [_html(title)] + [
                _html(counts.get(field, 0))
                for field in ("added", "removed", "changed", "unchanged")
            ])
    parts += _html_table(
        ["Area", "Added", "Removed", "Changed", "Unchanged"],
        summary_rows)

    for key, title, kind in _MD_AREAS:
        parts.append(f"<h2>{_html(title)}</h2>")
        area = diff.get(key) if isinstance(diff.get(key), dict) else {}
        any_item = False
        for status, heading in (("added", "Added"),
                                ("removed", "Removed"),
                                ("changed", "Changed")):
            raw_entries = area.get(status)
            entries = ([entry for entry in raw_entries
                        if isinstance(entry, dict)]
                       if isinstance(raw_entries, list) else [])
            if not entries:
                continue
            any_item = True
            parts.append(f"<h3>{_html(heading)} ({len(entries)})</h3>")
            rows = []
            for entry in entries:
                endpoint = _text(entry.get("endpoint")) or "-"
                host = _text(entry.get("host")) or "-"
                rows.append([
                    f"<code>{_html(endpoint)}</code>",
                    _html(host),
                    _html(describe_entry(kind, entry)),
                ])
            parts += _html_table(["Endpoint", "Host", "Detail"], rows)
        if not any_item:
            parts.append('<p class="muted">No changes.</p>')

    parts += [
        '<p class="muted">Read-only comparison of two host scan reports. '
        "No network requests were made.</p>",
        "</div>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts) + "\n"


def render_json(diff: Dict[str, Any]) -> str:
    """Return the JSON text for a diff document."""
    return json.dumps(diff, indent=2, ensure_ascii=False, default=str) + "\n"


def write_json(diff: Dict[str, Any], path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_json(diff), encoding="utf-8")


def write_markdown(diff: Dict[str, Any], path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_markdown(diff), encoding="utf-8")


def write_html(diff: Dict[str, Any], path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_html(diff), encoding="utf-8")


def diff_bundle_members(diff: Dict[str, Any]) -> List[tuple]:
    """Canonical bundle members for one diff document."""
    return [
        ("host-diff.json", render_json(diff)),
        ("host-diff.md", render_markdown(diff)),
        ("host-diff.html", render_html(diff)),
    ]


def write_zip(diff: Dict[str, Any], path) -> None:
    """Write host-diff.json/.md/.html as one ZIP bundle."""
    write_zip_bundle(path, diff_bundle_members(diff))
