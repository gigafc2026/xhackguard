"""Backend and text helpers for the Host Scan and Host Diff GUI tabs.

No tkinter imports live here, so the logic and formatting can be tested
without a display. The tabs only collect input, call these functions in a
worker thread, and render the result. Scan and diff execution delegate to
hostscan/service.py, the same pipeline the CLI uses.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Optional

from hostscan.diff import DIFF_AREAS, describe_entry
from hostscan.service import (
    DiffOutcome,
    ScanInputError,
    ScanOptions,
    ScanOutcome,
    execute_diff,
    execute_scan,
    format_endpoint,
    parse_scan_options,
    resolve_out_dir,
    safe_folder_name,
)
from hostscan.httpcheck import (
    check_summary as http_check_summary,
    cookie_summary as http_cookie_summary,
    fingerprint_summary as http_fingerprint_summary,
)
from hostscan.tlscheck import certificate_summary, check_summary

# GUI-facing names; the shared implementation lives in hostscan/service.py.
HostScanInputError = ScanInputError
ScanRequest = ScanOptions
ScanResult = ScanOutcome
DiffResult = DiffOutcome


# --------------------------------------------------------------------------- #
# Input parsing and path helpers
# --------------------------------------------------------------------------- #
def parse_scan_request(
    *,
    target: str,
    scope_file: str = "",
    ports_spec: str = "",
    rate: Any = "",
    jitter: Any = "",
    timeout: Any = "",
    workers: Any = "",
    max_hosts: Any = "",
    out_dir: str = "",
    json_path: str = "",
    md_path: str = "",
    sarif_path: str = "",
    html_path: str = "",
    csv_path: str = "",
    zip_path: str = "",
    fail_on: str = "",
    baseline_report: str = "",
    exceptions_file: str = "",
    cve_enabled: bool = False,
    cve_offline: bool = False,
    cve_cache: str = "",
    cve_max_age: Any = "",
    base_dir: Any = None,
) -> ScanRequest:
    """Validate GUI text fields and build a ScanRequest."""
    return parse_scan_options(
        target=target,
        scope_file=scope_file,
        ports_spec=ports_spec,
        rate=rate,
        jitter=jitter,
        timeout=timeout,
        workers=workers,
        max_hosts=max_hosts,
        out_dir=out_dir,
        json_path=json_path,
        md_path=md_path,
        sarif_path=sarif_path,
        html_path=html_path,
        csv_path=csv_path,
        zip_path=zip_path,
        fail_on=fail_on,
        baseline_report=baseline_report,
        exceptions_file=exceptions_file,
        cve_enabled=cve_enabled,
        cve_offline=cve_offline,
        cve_cache=cve_cache,
        cve_max_age=cve_max_age,
        base_dir=base_dir,
    )


# --------------------------------------------------------------------------- #
# Scan and diff execution (GUI log adapter over hostscan/service.py)
# --------------------------------------------------------------------------- #
def run_host_scan(
    request: ScanRequest,
    *,
    on_log: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ScanResult:
    """Run one external host scan and write host-report.json/.md/.html
    and host-inventory.csv."""
    def log(message: str) -> None:
        if on_log is not None:
            try:
                on_log(str(message))
            except Exception:
                pass

    def on_event(name: str, data: Dict[str, Any]) -> None:
        if name == "target":
            log(f"Target: {data['target']}")
        elif name == "scope":
            scope = data["scope"]
            expansion = data["expansion"]
            line = (f"Scope: {scope.describe()} -> {len(expansion.hosts)} "
                    "host(s)")
            if expansion.skipped:
                line += (f"; skipped {len(expansion.skipped)} address(es) "
                         "outside scope")
            log(line)
        elif name == "ports":
            log(f"Ports: {len(data['ports'])} TCP  Rate: {data['rate']:g}/s  "
                f"Timeout: {data['timeout']:g}s  Workers: {data['workers']}")
            if data["jitter"]:
                log(f"Jitter: 0 to {data['jitter']:g}s")
        elif name == "cve_setup":
            log(f"CVE matching: enabled  cache={data['cache']}  "
                f"offline={'yes' if data['offline'] else 'no'}  "
                f"max-age={data['max_age_hours']:g}h")
        elif name == "open":
            host = data["host"]
            port_result = data["port_result"]
            service = port_result.service
            suffix = ""
            if service is not None:
                suffix = (f"  {service.label}  "
                          f"[confidence: {service.confidence}]")
            log(f"open  {format_endpoint(host.ip, port_result.port)}/tcp"
                f"{suffix}")
        elif name == "cancelled":
            log("Cancelled by user; keeping partial results from completed "
                "checks.")

    outcome = execute_scan(
        request, on_event=on_event, cancel_event=cancel_event)
    report = outcome.report
    cve_summary = outcome.cve_summary
    log(f"Open ports: {report.open_ports}  Ports scanned: "
        f"{report.ports_scanned}  Connections: {report.connections}")
    if cve_summary is not None:
        ct = cve_summary.get("totals") or {}
        cc = ct.get("by_confidence") or {}
        log(f"CVE: checked={ct.get('services_checked', 0)}/"
            f"{ct.get('services_seen', 0)}  "
            f"matches={ct.get('matched_cves', 0)} "
            f"({ct.get('unique_cves', 0)} unique)  "
            f"high={cc.get('high', 0)} medium={cc.get('medium', 0)} "
            f"low={cc.get('low', 0)}  KEV={ct.get('kev', 0)}  "
            f"EPSS={ct.get('epss', 0)}")
        for warning in cve_summary.get("warnings") or []:
            log(f"warning: {warning}")
    baseline = outcome.payload.get("baseline")
    accepted_count = (int(baseline.get("accepted_count") or 0)
                      if isinstance(baseline, dict) else 0)
    log(entry_summary_text(outcome.entry_summary, len(outcome.entry_paths),
                           accepted_count))
    if isinstance(baseline, dict):
        log(baseline_summary_text(baseline))
        for item in baseline.get("accepted") or []:
            if not isinstance(item, dict):
                continue
            source = str(item.get("source") or "-")
            if item.get("source_file"):
                source += f": {item.get('source_file')}"
            log(f"accepted  {item.get('endpoint') or '-'}  "
                f"{_finding_label(item)}  "
                f"[confidence: {item.get('confidence') or '-'}]  {source}  "
                f"reason: {item.get('reason') or '-'}")
    log("Artifacts: " + str(outcome.out_dir))
    if outcome.json_path is not None:
        log("JSON: " + str(outcome.json_path))
    if outcome.md_path is not None:
        log("MD: " + str(outcome.md_path))
    if outcome.sarif_path is not None:
        log("SARIF: " + str(outcome.sarif_path))
    if outcome.html_path is not None:
        log("HTML: " + str(outcome.html_path))
    if outcome.csv_path is not None:
        log("CSV: " + str(outcome.csv_path))
    if outcome.zip_path is not None:
        log("ZIP: " + str(outcome.zip_path))
    if outcome.fail_on:
        if outcome.threshold_exceeded:
            log(f"FAIL: fail-on={outcome.fail_on} matched "
                f"{outcome.threshold_hits} finding(s)")
        else:
            log(f"PASS: fail-on={outcome.fail_on}; no finding at or above "
                "threshold")
    return outcome


def run_host_diff(
    old_path: str,
    new_path: str,
    *,
    out_dir: str = "",
    json_path: str = "",
    md_path: str = "",
    html_path: str = "",
    zip_path: str = "",
    base_dir: Any = None,
) -> DiffResult:
    """Compare two hostscan-report/1 files; optionally write diff files
    (JSON, Markdown, standalone HTML and the ZIP bundle)."""
    return execute_diff(
        old_path, new_path, out_dir=out_dir, json_path=json_path,
        md_path=md_path, html_path=html_path, zip_path=zip_path,
        base_dir=base_dir)

# --------------------------------------------------------------------------- #
# Display helpers
# --------------------------------------------------------------------------- #
def _path_key(host: str, ip: str, port: Any, protocol: str = "tcp") -> tuple:
    try:
        port_value = int(port)
    except (TypeError, ValueError):
        port_value = port
    return (str(host or ""), str(ip or ""), port_value,
            str(protocol or "tcp").lower())


def entry_key(path: Dict[str, Any]) -> tuple:
    return _path_key(
        path.get("host"), path.get("ip"), path.get("port"),
        path.get("protocol") or "tcp")


def _top_finding(path: Dict[str, Any]) -> Dict[str, Any]:
    findings = path.get("findings")
    if isinstance(findings, list) and findings and isinstance(
            findings[0], dict):
        return findings[0]
    return {}


def _finding_label(finding: Dict[str, Any]) -> str:
    return str(
        finding.get("cve_id") or finding.get("title") or "Exposure finding")


def _finding_has_kev(finding: Dict[str, Any]) -> bool:
    impact = finding.get("impact")
    if not isinstance(impact, dict):
        return False
    kev = impact.get("kev")
    return bool(kev)


def baseline_summary_text(baseline: Optional[Dict[str, Any]]) -> str:
    if not isinstance(baseline, dict):
        return ""
    return (f"Baseline: entries={baseline.get('entries', 0)}  "
            f"accepted={baseline.get('accepted_count', 0)}  "
            f"unmatched={baseline.get('unmatched_count', 0)}")


def entry_summary_text(summary: Optional[Dict[str, Any]],
                       path_count: Optional[int] = None,
                       accepted_count: int = 0) -> str:
    summary = summary if isinstance(summary, dict) else {}
    totals = summary.get("totals") if isinstance(
        summary.get("totals"), dict) else {}
    by_conf = totals.get("by_confidence") if isinstance(
        totals.get("by_confidence"), dict) else {}
    by_kind = summary.get("by_kind") if isinstance(
        summary.get("by_kind"), dict) else {}
    paths = totals.get("paths", path_count if path_count is not None else 0)
    text = (
        f"Jalur Masuk: paths={paths}  "
        f"findings={totals.get('findings', 0)}  "
        f"high={by_conf.get('high', 0)} "
        f"medium={by_conf.get('medium', 0)} "
        f"low={by_conf.get('low', 0)}  "
        f"KEV={totals.get('kev', 0)}  "
        f"exposure={by_kind.get('exposure', 0)}  "
        f"(CVE {by_kind.get('cve', 0)})")
    if not paths:
        text += "  |  no CVE or exposure findings"
    if accepted_count:
        text += f"  accepted={accepted_count}"
    return text


def scan_summary_text(payload: Dict[str, Any],
                      cancelled: bool = False) -> str:
    if not isinstance(payload, dict):
        return "(no scan result)"
    totals = payload.get("totals") or {}
    bits = [
        f"Hosts: {totals.get('hosts', 0)}",
        f"Open ports: {totals.get('open_ports', 0)}",
        f"Connections: {totals.get('connections', 0)}",
    ]
    cve = payload.get("cve")
    if isinstance(cve, dict):
        ct = cve.get("totals") or {}
        bits.append(
            f"CVE matches: {ct.get('matched_cves', 0)} "
            f"({ct.get('unique_cves', 0)} unique)")
        if ct.get("kev"):
            bits.append(f"KEV: {ct.get('kev', 0)}")
    else:
        bits.append("CVE matching: off")
    entry = payload.get("entry_summary")
    if isinstance(entry, dict):
        et = entry.get("totals") or {}
        ek = entry.get("by_kind") or {}
        bits.append(
            f"Jalur Masuk: {et.get('paths', 0)} card(s) "
            f"(CVE {ek.get('cve', 0)}, exposure {ek.get('exposure', 0)})")
    baseline = payload.get("baseline")
    if isinstance(baseline, dict) and baseline.get("accepted_count"):
        bits.append(f"Accepted: {baseline.get('accepted_count', 0)}")
    if cancelled:
        bits.append("STOPPED: partial results")
    return "  ·  ".join(bits)


def build_port_rows(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    paths = payload.get("entry_paths")
    path_map = {}
    if isinstance(paths, list):
        for path in paths:
            if isinstance(path, dict):
                path_map[entry_key(path)] = path
    for host in payload.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        host_name = str(host.get("host") or host.get("ip") or "-")
        ip = str(host.get("ip") or "-")
        for port_entry in host.get("ports") or []:
            if not isinstance(port_entry, dict):
                continue
            port = port_entry.get("port")
            protocol = port_entry.get("protocol") or "tcp"
            service = port_entry.get("service")
            if isinstance(service, dict):
                label = str(service.get("label") or service.get("name")
                            or "unknown")
                confidence = str(service.get("confidence") or "-")
            else:
                label = "(not probed)"
                confidence = "-"
            assessment = port_entry.get("cve")
            kev = False
            if isinstance(assessment, dict):
                matches = assessment.get("matches") or []
                if assessment.get("checked") is False:
                    cves_text = "unchecked"
                elif not matches:
                    cves_text = "0"
                else:
                    kev_count = sum(
                        1 for match in matches
                        if isinstance(match, dict) and match.get("kev"))
                    kev = kev_count > 0
                    cves_text = str(len(matches))
                    if kev_count:
                        cves_text += f" ({kev_count} KEV)"
            else:
                cves_text = "-"
            path = path_map.get(_path_key(host_name, ip, port, protocol))
            if path is not None:
                top = _finding_label(_top_finding(path))
                entry_text = f"{top} [{path.get('confidence') or '-'}]"
                if _finding_has_kev(_top_finding(path)):
                    kev = True
            else:
                entry_text = "-"
            rows.append({
                "key": _path_key(host_name, ip, port, protocol),
                "host": host_name,
                "ip": ip,
                "port": port if port is not None else "?",
                "protocol": protocol,
                "service": label,
                "confidence": confidence,
                "cves": cves_text,
                "entry": entry_text,
                "kev": kev,
                "host_entry": host,
                "port_entry": port_entry,
                "path": path,
            })
    return rows


def build_accepted_rows(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    baseline = payload.get("baseline") if isinstance(payload, dict) else None
    if not isinstance(baseline, dict):
        return rows
    for index, item in enumerate(baseline.get("accepted") or []):
        if not isinstance(item, dict):
            continue
        rows.append({
            "key": (f"{item.get('endpoint') or ''}|"
                    f"{item.get('rule') or ''}|{index}"),
            "host": item.get("host") or "-",
            "ip": item.get("ip") or "-",
            "port": item.get("port", "?"),
            "protocol": item.get("protocol") or "tcp",
            "service": item.get("service") or "-",
            "finding": _finding_label(item),
            "confidence": item.get("confidence") or "-",
            "severity": str(item.get("severity") or "").upper() or "-",
            "source": item.get("source") or "-",
            "reason": item.get("reason") or "",
            "item": item,
        })
    return rows


def format_accepted_detail(item: Dict[str, Any]) -> str:
    item = item if isinstance(item, dict) else {}
    endpoint = item.get("endpoint") or (
        f"{item.get('host') or '-'}:{item.get('port', '?')}/"
        f"{item.get('protocol') or 'tcp'}")
    lines = [
        "Accepted finding (excluded from Jalur Masuk and fail-on)",
        f"Endpoint: {endpoint}",
        f"Service: {item.get('service') or '-'}",
        f"Finding: {_finding_label(item)}",
        f"Rule: {item.get('rule') or '-'}",
        f"Kind: {item.get('kind') or '-'}",
        f"Confidence: {item.get('confidence') or '-'}",
    ]
    if item.get("severity"):
        lines.append(f"Severity: {str(item.get('severity')).upper()}")
    source = str(item.get("source") or "-")
    if item.get("source_file"):
        source += f" ({item.get('source_file')})"
    lines.append(f"Source: {source}")
    lines.append(f"Reason: {item.get('reason') or '-'}")
    finding = item.get("finding")
    finding = finding if isinstance(finding, dict) else {}
    impact = finding.get("impact")
    impact = impact if isinstance(impact, dict) else {}
    if impact.get("summary"):
        lines += ["", f"Impact: {impact.get('summary')}"]
    return "\n".join(lines).rstrip() + "\n"


def build_entry_rows(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    paths = payload.get("entry_paths")
    if not isinstance(paths, list):
        return rows
    for path in paths:
        if not isinstance(path, dict):
            continue
        findings = path.get("findings")
        if not isinstance(findings, list):
            findings = []
        top = _top_finding(path)
        kev = any(_finding_has_kev(finding) for finding in findings
                  if isinstance(finding, dict))
        rows.append({
            "path": path,
            "key": entry_key(path),
            "rank": path.get("rank", "?"),
            "host": path.get("host") or "-",
            "ip": path.get("ip") or "-",
            "port": path.get("port", "?"),
            "protocol": path.get("protocol") or "tcp",
            "service": path.get("service") or "-",
            "confidence": path.get("confidence") or "-",
            "findings": len(findings),
            "top": _finding_label(top),
            "kev": kev,
        })
    return rows


def format_scan_text(payload: Dict[str, Any], out_dir: Any = None,
                     cancelled: bool = False) -> str:
    if not isinstance(payload, dict):
        return "(no scan result)"
    target = payload.get("target") or "-"
    totals = payload.get("totals") or {}
    conf = totals.get("confidence") or {}
    head = (f"Host scan: {target}  "
            f"(generated {payload.get('generated_at') or '-'})")
    if cancelled:
        head += "  [STOPPED: partial results]"
    lines = [
        head,
        f"Hosts: {totals.get('hosts', 0)}  "
        f"Open ports: {totals.get('open_ports', 0)}  "
        f"Ports scanned: {totals.get('ports_scanned', 0)}  "
        f"Connections: {totals.get('connections', 0)}",
        f"Confidence: high={conf.get('high', 0)} "
        f"medium={conf.get('medium', 0)} low={conf.get('low', 0)}",
    ]
    cve = payload.get("cve")
    if isinstance(cve, dict):
        ct = cve.get("totals") or {}
        cc = ct.get("by_confidence") or {}
        lines.append(
            f"CVE: checked={ct.get('services_checked', 0)}/"
            f"{ct.get('services_seen', 0)}  "
            f"matches={ct.get('matched_cves', 0)} "
            f"({ct.get('unique_cves', 0)} unique)  "
            f"high={cc.get('high', 0)} medium={cc.get('medium', 0)} "
            f"low={cc.get('low', 0)}  KEV={ct.get('kev', 0)}  "
            f"EPSS={ct.get('epss', 0)}")
        for warning in cve.get("warnings") or []:
            lines.append(f"  warning: {warning}")
    else:
        lines.append(
            "CVE: not enabled (exposure cards in Jalur Masuk still work "
            "without CVE data).")
    baseline = payload.get("baseline")
    accepted_count = (int(baseline.get("accepted_count") or 0)
                      if isinstance(baseline, dict) else 0)
    entry = payload.get("entry_summary")
    if isinstance(entry, dict):
        lines.append(entry_summary_text(
            entry, len(payload.get("entry_paths") or []), accepted_count))
    else:
        lines.append("Jalur Masuk: not available")
    if isinstance(baseline, dict):
        lines.append(baseline_summary_text(baseline))
        for item in baseline.get("accepted") or []:
            if not isinstance(item, dict):
                continue
            source = str(item.get("source") or "-")
            if item.get("source_file"):
                source += f": {item.get('source_file')}"
            lines.append(
                f"  accepted  {item.get('endpoint') or '-'}  "
                f"{_finding_label(item)}  [{source}]  "
                f"reason: {item.get('reason') or '-'}")
        for item in baseline.get("unmatched") or []:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"  unmatched {item.get('rule') or '-'} "
                f"host={item.get('host') or '*'} "
                f"port={item.get('port') or '*'} "
                f"[{item.get('source') or '-'}]")
    lines.append("Hosts and open ports:")
    hosts = payload.get("hosts") or []
    if not hosts:
        lines.append("  (no hosts in report)")
    for host in hosts:
        if not isinstance(host, dict):
            continue
        name = host.get("host") or host.get("ip") or "-"
        ip = host.get("ip") or "-"
        ports = host.get("ports") or []
        if not ports:
            lines.append(f"  {name} ({ip}): no open TCP ports in the "
                         "scanned set")
            continue
        counts = host.get("counts") or {}
        lines.append(
            f"  {name} ({ip}): {len(ports)} open, "
            f"{counts.get('closed', 0)} closed, "
            f"{counts.get('filtered', 0)} filtered")
        for port_entry in ports:
            if not isinstance(port_entry, dict):
                continue
            service = port_entry.get("service")
            if isinstance(service, dict):
                label = service.get("label") or service.get("name") or "unknown"
                suffix = f"  [confidence: {service.get('confidence', '-')}]"
            else:
                label = "(not probed)"
                suffix = ""
            lines.append(
                f"    {port_entry.get('port', '?')}/"
                f"{port_entry.get('protocol') or 'tcp'}  {label}{suffix}")
            tls = service.get("tls") if isinstance(service, dict) else None
            if isinstance(tls, dict) and isinstance(tls.get("issues"), list):
                titles = [
                    str(issue.get("title") or issue.get("rule") or "TLS")
                    for issue in tls["issues"] if isinstance(issue, dict)]
                if titles:
                    lines.append("      TLS issues: " + "; ".join(titles))
            details = (service.get("details")
                       if isinstance(service, dict) else None)
            http_audit = details.get("http") if isinstance(details, dict) \
                else None
            if isinstance(http_audit, dict):
                title = http_audit.get("title")
                if title:
                    lines.append(f"      HTTP title: {title}")
                checks = http_audit.get("checks")
                if isinstance(checks, list):
                    http_issues = [
                        str(check.get("detail") or check.get("label")
                            or check.get("id") or "HTTP")
                        for check in checks
                        if isinstance(check, dict)
                        and check.get("status") == "issue"]
                    if http_issues:
                        lines.append(
                            "      HTTP issues: " + "; ".join(http_issues))
    if out_dir:
        lines.append(f"Artifacts: {out_dir}")
    return "\n".join(lines)


def _fmt_num(value: Any) -> str:
    if value is None:
        return "-"
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return str(value)


def _tls_detail_lines(tls: Any, prefix: str = "") -> List[str]:
    if not isinstance(tls, dict) or not tls:
        return []
    lines: List[str] = []
    base = " / ".join(
        str(tls.get(key)) for key in ("version", "cipher", "alpn")
        if tls.get(key))
    if base:
        lines.append(prefix + "TLS: " + base)
    certificate = tls.get("certificate")
    if isinstance(certificate, dict) and certificate:
        lines.append(
            prefix + "TLS certificate: " + certificate_summary(certificate))
    weak = [str(item) for item in (tls.get("weak_protocols") or [])
            if item]
    if weak:
        lines.append(prefix + "Weak TLS protocols: " + ", ".join(weak))
    checks = tls.get("checks")
    if isinstance(checks, list):
        for check in checks:
            if not isinstance(check, dict):
                continue
            lines.append(prefix + "TLS check " + check_summary(check))
    return lines


def _http_detail_lines(http: Any, prefix: str = "") -> List[str]:
    if not isinstance(http, dict) or not http:
        return []
    lines: List[str] = []
    scheme = str(http.get("scheme") or "http").upper()
    status = http.get("status")
    head = f"{scheme} {status}" if status else scheme
    if http.get("title"):
        head += f" | Title: {http.get('title')}"
    lines.append(prefix + "HTTP: " + head)
    if scheme == "HTTP":
        location = http.get("redirect_location") or ""
        if http.get("https_redirect"):
            lines.append(prefix + "HTTPS redirect: " + str(location))
        elif location:
            lines.append(
                prefix + f"HTTP redirect: {location} (not HTTPS)")
        else:
            lines.append(prefix + "HTTPS redirect: not observed")
    fingerprints = http_fingerprint_summary(http.get("fingerprints"))
    if fingerprints:
        lines.append(prefix + "Version fingerprint: " + fingerprints)
    cookies = http_cookie_summary(http.get("cookies"))
    if cookies:
        lines.append(prefix + "Cookies: " + cookies)
    checks = http.get("checks")
    if isinstance(checks, list):
        for check in checks:
            if not isinstance(check, dict):
                continue
            lines.append(
                prefix + "HTTP check " + http_check_summary(check))
    return lines


def format_port_detail(host: Dict[str, Any], port_entry: Dict[str, Any],
                       path: Optional[Dict[str, Any]] = None) -> str:
    host = host if isinstance(host, dict) else {}
    port_entry = port_entry if isinstance(port_entry, dict) else {}
    host_name = host.get("host") or host.get("ip") or "-"
    ip = host.get("ip") or "-"
    lines = [
        f"{host_name} ({ip}) - {port_entry.get('port', '?')}/"
        f"{port_entry.get('protocol') or 'tcp'} "
        f"{port_entry.get('state') or 'open'}",
    ]
    service = port_entry.get("service")
    if not isinstance(service, dict):
        lines.append("Service: not probed")
    else:
        lines.append(
            f"Service: {service.get('label') or service.get('name') or 'unknown'}")
        lines.append(
            f"Service confidence: {service.get('confidence') or '-'}   "
            f"Version confidence: {service.get('version_confidence') or '-'}")
        if service.get("reason"):
            lines.append(f"Reason: {service.get('reason')}")
        evidence = service.get("evidence")
        if evidence:
            lines.append("Banner/protocol evidence:")
            for line in str(evidence).strip().splitlines()[:12]:
                lines.append("  " + line[:300])
        lines += _tls_detail_lines(service.get("tls"))
        details = service.get("details")
        if isinstance(details, dict) and details:
            lines += _http_detail_lines(details.get("http"))
            bits = [f"{key}={value}" for key, value in details.items()
                    if key != "http" and value not in (None, "", [], {})]
            if bits:
                lines.append("Protocol details: " + ", ".join(bits[:12]))

    assessment = port_entry.get("cve")
    if isinstance(assessment, dict):
        matches = assessment.get("matches") or []
        label = (assessment.get("display_product")
                 or assessment.get("product") or "-")
        version = assessment.get("version") or ""
        if assessment.get("checked") is False:
            lines.append(
                "CVE matching: not checked - "
                + str(assessment.get("reason") or "unavailable"))
        elif not matches:
            reason = assessment.get("reason")
            lines.append("CVE matching: no match"
                         + (f" ({reason})" if reason else ""))
        else:
            lines.append(
                f"CVE matching: {len(matches)} match(es) "
                f"[{label} {version}]".rstrip())
            for match in matches:
                if not isinstance(match, dict):
                    continue
                bits = [
                    str(match.get("cve_id") or "CVE"),
                    f"confidence={match.get('confidence') or '-'}",
                ]
                if match.get("cvss_score") is not None:
                    sev = (f" {match.get('cvss_severity')}"
                           if match.get("cvss_severity") else "")
                    bits.append(f"CVSS {_fmt_num(match.get('cvss_score'))}{sev}")
                if match.get("kev"):
                    bits.append("CISA KEV")
                epss = match.get("epss")
                if isinstance(epss, dict) and epss.get("score") is not None:
                    bits.append(f"EPSS {_fmt_num(epss.get('score'))}")
                lines.append("  " + "  ".join(bits))
                description = " ".join(
                    str(match.get("description") or "").split())
                if description:
                    lines.append("    " + description[:300])
    else:
        lines.append(
            "CVE matching: not enabled (exposure cards still appear in "
            "Jalur Masuk without CVE data).")
    if isinstance(path, dict):
        lines.append(
            f"Jalur Masuk: card #{path.get('rank', '?')}  "
            f"[{path.get('confidence') or '-'}]  "
            f"top={_finding_label(_top_finding(path))}")
        lines.append(
            "Select the 'Jalur Masuk' tab for the complete entry path card.")
    return "\n".join(lines)


_STATUS_LABELS = {
    "observed": "observed",
    "unknown": "unknown",
    "not_applicable": "not applicable",
    "not applicable": "not applicable",
}


def format_entry_card(path: Dict[str, Any]) -> str:
    path = path if isinstance(path, dict) else {}
    heading = f"Jalur Masuk #{path.get('rank', '?')}: {path.get('host') or '-'}"
    if path.get("ip") and path.get("ip") != path.get("host"):
        heading += f" ({path.get('ip')})"
    heading += (
        f" - {path.get('port', '?')}/{path.get('protocol') or 'tcp'} "
        f"{path.get('service') or '-'} "
        f"[confidence: {path.get('confidence') or '-'}]")
    lines = [heading, ""]
    visible = path.get("visible")
    visible = visible if isinstance(visible, dict) else {}
    lines.append("1. Visible from the internet")
    if visible.get("summary"):
        lines.append(f"  Summary: {visible.get('summary')}")
    lines.append(f"  Endpoint: {visible.get('endpoint') or '-'}")
    lines.append(
        f"  Service: {path.get('service') or '-'} "
        f"(service confidence: {visible.get('service_confidence', '-')}; "
        f"version confidence: {visible.get('version_confidence', '-')})")
    if visible.get("observed_at"):
        lines.append(f"  Observed at: {visible.get('observed_at')}")
    if visible.get("reason"):
        lines.append(f"  Probe reason: {visible.get('reason')}")
    if visible.get("banner"):
        lines.append(f"  Banner/header evidence: {visible.get('banner')}")
    lines += _tls_detail_lines(visible.get("tls"), "  ")
    lines += _http_detail_lines(visible.get("http"), "  ")
    findings = path.get("findings")
    findings = findings if isinstance(findings, list) else []
    if not findings:
        lines.append("")
        lines.append("No findings are attached to this card.")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_heading = (
            f"{_finding_label(finding)} - finding confidence: "
            f"{finding.get('confidence') or 'low'}")
        if finding.get("rank") is not None:
            finding_heading += f" (rank {finding.get('rank')})"
        lines += ["", f"Finding: {finding_heading}", ""]
        entry_point = finding.get("entry_point")
        entry_point = entry_point if isinstance(entry_point, dict) else {}
        lines.append("2. Entry point")
        lines.append(
            f"  Status: {entry_point.get('status') or 'candidate'}")
        lines.append(f"  Target: {entry_point.get('target') or '-'}")
        if entry_point.get("summary"):
            lines.append(f"  Summary: {entry_point.get('summary')}")
        if entry_point.get("advisory_focus"):
            lines.append(
                f"  Advisory focus: {entry_point.get('advisory_focus')}")
        if entry_point.get("note"):
            lines.append(f"  Note: {entry_point.get('note')}")
        lines.append("")
        lines.append("3. Conditions for success")
        for condition in finding.get("conditions") or []:
            if not isinstance(condition, dict):
                continue
            status = condition.get("status") or "unknown"
            lines.append(
                f"  [{_STATUS_LABELS.get(status, status)}] "
                f"{condition.get('text') or '-'}")
        lines.append("")
        impact = finding.get("impact")
        impact = impact if isinstance(impact, dict) else {}
        lines.append("4. Impact")
        if impact.get("summary"):
            lines.append(f"  {impact.get('summary')}")
        if impact.get("cvss_score") is not None:
            cvss = f"  CVSS: {_fmt_num(impact.get('cvss_score'))}"
            if impact.get("cvss_severity"):
                cvss += f" {impact.get('cvss_severity')}"
            if impact.get("cvss_version"):
                cvss += f" (v{impact.get('cvss_version')})"
            if impact.get("cvss_vector"):
                cvss += f" - {impact.get('cvss_vector')}"
            lines.append(cvss)
        if impact.get("cwes"):
            lines.append("  CWE: " + ", ".join(
                str(item) for item in (impact.get("cwes") or [])))
        kev = impact.get("kev")
        if isinstance(kev, dict) and kev:
            bits = []
            if kev.get("date_added"):
                bits.append(f"added {kev['date_added']}")
            if kev.get("due_date"):
                bits.append(f"due {kev['due_date']}")
            if kev.get("ransomware"):
                bits.append(f"ransomware: {kev['ransomware']}")
            lines.append(
                "  CISA KEV: " + (", ".join(bits) if bits else "listed"))
        epss = impact.get("epss")
        if isinstance(epss, dict) and epss:
            lines.append(
                f"  EPSS: {_fmt_num(epss.get('score'))} "
                f"(percentile {_fmt_num(epss.get('percentile'))}, "
                f"date {epss.get('date') or '-'})")
        if impact.get("basis"):
            basis = impact.get("basis")
            if isinstance(basis, (list, tuple)):
                basis = "; ".join(str(item) for item in basis)
            lines.append(f"  Basis: {basis}")
        if impact.get("note"):
            lines.append(f"  Note: {impact.get('note')}")
        lines += ["", "5. Safe evidence"]
        for item in finding.get("safe_evidence") or []:
            if not isinstance(item, dict):
                continue
            label = item.get("label") or item.get("kind") or "evidence"
            if item.get("kind") == "link" and item.get("url"):
                lines.append(f"  - {label}: {item.get('url')}")
            else:
                lines.append(f"  - {label}: {item.get('value') or '-'}")
        remediation = finding.get("remediation")
        remediation = remediation if isinstance(remediation, dict) else {}
        lines += ["", "6. Remediation"]
        for title, key in (("Permanent fix", "permanent"),
                           ("Temporary mitigation", "mitigation"),
                           ("Verify after fix", "verify")):
            values = remediation.get(key) or []
            if not values:
                continue
            lines.append(f"  {title}:")
            for value in values:
                lines.append(f"    - {value}")
        sources = [str(url) for url in (remediation.get("sources") or [])
                   if url]
        if sources:
            lines.append("  Sources: " + ", ".join(sources))
        if remediation.get("note"):
            lines.append(f"  Note: {remediation.get('note')}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def diff_summary_text(data: Dict[str, Any]) -> str:
    data = data if isinstance(data, dict) else {}
    summary = data.get("summary") or {}
    parts = []
    for key, label, _kind in DIFF_AREAS:
        counts = summary.get(key) or {}
        parts.append(
            f"{label}: +{counts.get('added', 0)} -{counts.get('removed', 0)} "
            f"~{counts.get('changed', 0)} "
            f"unchanged={counts.get('unchanged', 0)}")
    return "   ".join(parts)


def diff_rows(data: Dict[str, Any]) -> List[Dict[str, str]]:
    data = data if isinstance(data, dict) else {}
    rows: List[Dict[str, str]] = []
    for key, label, kind in DIFF_AREAS:
        area = data.get(key) or {}
        for status in ("added", "removed", "changed"):
            for entry in area.get(status) or []:
                if not isinstance(entry, dict):
                    continue
                rows.append({
                    "area": label,
                    "status": status,
                    "detail": describe_entry(kind, entry),
                })
    return rows


def format_diff_text(data: Dict[str, Any]) -> str:
    data = data if isinstance(data, dict) else {}
    old = data.get("old") or {}
    new = data.get("new") or {}
    lines = [
        "Host scan diff",
        f"Old: {old.get('path') or '-'}  "
        f"target={old.get('target') or '-'}  "
        f"generated={old.get('generated_at') or '-'}",
        f"New: {new.get('path') or '-'}  "
        f"target={new.get('target') or '-'}  "
        f"generated={new.get('generated_at') or '-'}",
        "",
        diff_summary_text(data),
    ]
    rows = diff_rows(data)
    if not rows:
        lines += ["", "No differences between the two reports."]
    else:
        markers = {"added": "+", "removed": "-", "changed": "~"}
        current = None
        for row in rows:
            if row["area"] != current:
                current = row["area"]
                lines += ["", f"{current}:"]
            lines.append(
                f"  {markers[row['status']]} [{row['status']}] "
                f"{row['detail']}")
    return "\n".join(lines) + "\n"
