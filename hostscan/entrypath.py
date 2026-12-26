"""Jalur Masuk (entry paths) for server findings.

Builds attacker-view summaries from existing external scan observations and
matched CVE data. This module performs no network requests, no exploitation
and no changes to the target.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

from .cve.products import has_distro_suffix
from .models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CveMatch,
    HostResult,
    PortResult,
    ServiceInfo,
    iso_utc,
)

_CONFIDENCE_RANK = {
    CONFIDENCE_LOW: 0,
    CONFIDENCE_MEDIUM: 1,
    CONFIDENCE_HIGH: 2,
}
ENTRY_SUMMARY_NOTE = (
    "Jalur Masuk (entry paths) summarize attacker-view steps from external "
    "scan evidence to remediation. They use passive observations and public "
    "CVE data; no exploitation was performed and a path is not proof of "
    "exploitability.")
SAFE_EVIDENCE_NOTE = (
    "No exploit payload, login attempt, brute force, or change to the target "
    "was made. This path uses passive scan evidence and public CVE data only.")


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _clip(value: Any, limit: int = 400) -> str:
    text = _one_line(value)
    if len(text) <= limit:
        return text
    return text[:max(0, limit - 3)].rstrip() + "..."


def _first_sentence(value: Any, limit: int = 180) -> str:
    text = _one_line(value)
    if not text:
        return ""
    parts = re.split(r"(?<=[.!?])\s+", text, maxsplit=1)
    return _clip(parts[0], limit)


def _fmt_float(value: Any, digits: int = 3) -> str:
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return "-"


def _fmt_num(value: Any) -> str:
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "-"


def _endpoint(ip: str, port: int) -> str:
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _target_url(host, port, service) -> str:
    hostname = str(getattr(host, "host", "") or getattr(host, "ip", "")
                   or "").strip()
    ip = str(getattr(host, "ip", "") or hostname).strip()
    if not hostname or hostname == ip:
        hostname = ip
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    name = str(getattr(service, "name", "") or "").strip().lower()
    details = service.details if isinstance(service.details, dict) else {}
    if name == "http":
        scheme = "http"
    elif name == "https":
        scheme = "https"
    elif name == "winrm":
        scheme = "https" if service.tls else "http"
    elif name in ("ssh", "smb", "rdp", "tls"):
        return f"{name}://{hostname}:{port.port}"
    else:
        return f"{hostname}:{port.port}"
    path = str(details.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{hostname}:{port.port}{path}"


def _advisory_focus(match: CveMatch) -> str:
    for item in match.vendor_advisories or []:
        if not isinstance(item, dict):
            continue
        title = _clip(item.get("title"), 180)
        if title:
            return title
    sentence = _first_sentence(match.description, 180)
    if sentence:
        return sentence
    if isinstance(match.kev, dict) and match.kev.get("name"):
        return _clip(match.kev["name"], 180)
    return ""


def _entry_point(host, port, service, match: CveMatch) -> Dict[str, Any]:
    target = _target_url(host, port, service)
    name = str(service.name or "tcp").upper()
    label = f"{name} on port {port.port}"
    focus = _advisory_focus(match)
    if focus:
        summary = (
            f"Candidate entry: {label} at {target}. Advisory focus: {focus}. "
            "The exact path, parameter, or module state is not confirmed by "
            "passive scanning.")
    else:
        summary = (
            f"Candidate entry: {label} at {target}. The exact path or "
            "parameter is not disclosed by passive scanning.")
    return {
        "status": "candidate",
        "label": label,
        "target": target,
        "advisory_focus": focus,
        "summary": summary,
        "note": (
            "Inferred from the observed service and CVE/advisory text. Not "
            "confirmed by exploitation."),
    }


def _build_conditions(service: ServiceInfo, match: CveMatch,
                      endpoint_text: str) -> List[Dict[str, str]]:
    sources = ", ".join(source for source in (match.match_sources or [])
                        if source) or "CVE data"
    conditions: List[Dict[str, str]] = [
        {
            "status": "observed",
            "text": (f"{service.label} answered on {endpoint_text} from the "
                     "scan point."),
        },
        {
            "status": "observed",
            "text": (f"Banner version matches {match.cve_id} via {sources} "
                     f"with {match.confidence} confidence."),
        },
    ]
    entry = match.matched_entry if isinstance(match.matched_entry, dict) else {}
    if entry.get("conditional"):
        conditions.append({
            "status": "unknown",
            "text": ("Extra platform conditions in the matched NVD "
                     "configuration are met."),
        })
    else:
        conditions.append({
            "status": "not_applicable",
            "text": "No extra NVD platform condition is part of this match.",
        })
    if entry.get("wildcard") or match.confidence == CONFIDENCE_LOW:
        conditions.append({
            "status": "observed",
            "text": ("The match relies on a product wildcard or low-confidence "
                     "lead; no exact version range confirms it."),
        })
        conditions.append({
            "status": "unknown",
            "text": "The installed version is inside the affected range.",
        })
    if has_distro_suffix(service):
        conditions.append({
            "status": "unknown",
            "text": ("Distribution/build suffix present; the installed "
                     "package may already include a backport."),
        })
    else:
        conditions.append({
            "status": "unknown",
            "text": ("No vendor or distribution backport is already applied "
                     "to the installed build."),
        })
    conditions.extend([
        {
            "status": "unknown",
            "text": ("The affected feature, module, or configuration "
                     "referenced by the advisory is enabled."),
        },
        {
            "status": "unknown",
            "text": ("The service is reachable from the attacker's network "
                     "position and any authentication or user-interaction "
                     "requirement is met."),
        },
        {
            "status": "unknown",
            "text": ("The exploit works reliably against this host; this "
                     "scanner did not test it."),
        },
    ])
    return conditions


def _build_impact(match: CveMatch) -> Dict[str, Any]:
    summary = _clip(match.description, 600) or (
        "No impact description is available in the CVE data.")
    basis = ["CVE/advisory description"]
    if match.cvss_score is not None:
        label = f"CVSS {_fmt_num(match.cvss_score)}"
        if match.cvss_severity:
            label += f" {match.cvss_severity}"
        if match.cvss_version:
            label += f" (v{match.cvss_version})"
        basis.append(label)
    if match.cwes:
        basis.append("Weakness: " + ", ".join(match.cwes))
    if isinstance(match.kev, dict):
        kev_basis = "CISA KEV"
        if match.kev.get("date_added"):
            kev_basis += f" (added {match.kev['date_added']})"
        basis.append(kev_basis)
    if isinstance(match.epss, dict) and match.epss.get("score") is not None:
        basis.append(f"EPSS {_fmt_float(match.epss.get('score'))}")
    return {
        "summary": summary,
        "cvss_score": match.cvss_score,
        "cvss_severity": match.cvss_severity or "",
        "cvss_vector": match.cvss_vector or "",
        "cvss_version": match.cvss_version or "",
        "cwes": list(match.cwes or []),
        "kev": dict(match.kev) if isinstance(match.kev, dict) else None,
        "epss": dict(match.epss) if isinstance(match.epss, dict) else None,
        "basis": basis,
        "note": (
            "Impact text comes from CVE and advisory data. CVSS is a "
            "worst-case score; this host was not tested for exploitation."),
    }


def _vendor_range_label(rng: Any) -> str:
    if isinstance(rng, (list, tuple)) and len(rng) == 2:
        return f"{rng[0]} - {rng[1]}"
    if isinstance(rng, dict):
        parts: List[str] = []
        start = rng.get("start")
        end = rng.get("end")
        if start is not None:
            parts.append((">= " if rng.get("start_inclusive", True) else "> ")
                         + str(start))
        if end is not None:
            parts.append(("<=" if rng.get("end_inclusive", True) else "<")
                         + " " + str(end))
        return " ".join(parts)
    return ""


def _range_text(match: CveMatch) -> str:
    entry = match.matched_entry if isinstance(match.matched_entry, dict) else {}
    bits: List[str] = []
    kind = entry.get("kind")
    if kind == "range":
        bounds = entry.get("bounds") if isinstance(entry.get("bounds"), dict) else {}
        parts: List[str] = []
        for key, operator in (
            ("version_start_including", ">="),
            ("version_start_excluding", ">"),
            ("version_end_including", "<="),
            ("version_end_excluding", "<"),
        ):
            if bounds.get(key):
                parts.append(f"{operator} {bounds[key]}")
        if parts:
            bits.append("NVD CPE range: " + ", ".join(parts))
    elif kind == "exact":
        bits.append(f"NVD CPE exact version: {entry.get('version') or '-'}")
    elif kind == "wildcard":
        bits.append("NVD CPE wildcard: no version range")
    if entry.get("conditional"):
        bits.append("NVD entry has extra platform conditions")
    ranges = entry.get("vendor_affected_ranges") or []
    pieces: List[str] = []
    if isinstance(ranges, list):
        for rng in ranges:
            label = _vendor_range_label(rng)
            if label:
                pieces.append(label)
    if pieces:
        bits.append("Vendor advisory range: " + "; ".join(pieces[:8]))
    return "; ".join(bits)


def _build_safe_evidence(service: ServiceInfo, match: CveMatch,
                         endpoint_text: str, observed_text: str
                         ) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    lines = [_one_line(line) for line in str(service.evidence or "").splitlines()
             if _one_line(line)]
    if lines:
        items.append({
            "kind": "banner",
            "label": "Passive service evidence",
            "value": _clip(" | ".join(lines[:4]), 500),
            "source": "external probe",
        })
    tls = service.tls if isinstance(service.tls, dict) else {}
    tls_bits = [f"{key}={tls.get(key)}" for key in ("version", "cipher", "alpn")
                if tls.get(key)]
    if tls_bits:
        items.append({
            "kind": "tls",
            "label": "TLS observation",
            "value": "; ".join(tls_bits),
            "source": "TLS handshake",
        })
    items.append({
        "kind": "exposure",
        "label": "Reachable from the scan point",
        "value": f"{endpoint_text} open at {observed_text or 'scan time'}",
        "source": "host scan",
    })
    sources = ", ".join(source for source in (match.match_sources or [])
                        if source) or "CVE data"
    software = service.software or service.label or "service"
    items.append({
        "kind": "match",
        "label": "Version match",
        "value": (f"{software} matches {match.cve_id} via {sources} "
                  f"(confidence: {match.confidence})"),
        "source": "CVE matching",
    })
    if match.confidence_reasons:
        items.append({
            "kind": "match_basis",
            "label": "Match basis",
            "value": _clip("; ".join(match.confidence_reasons), 500),
            "source": "CVE matching",
        })
    range_text = _range_text(match)
    if range_text:
        items.append({
            "kind": "range",
            "label": "Version range check",
            "value": _clip(range_text, 500),
            "source": "CVE matching",
        })
    kev = match.kev if isinstance(match.kev, dict) else None
    if kev:
        parts = ["listed"]
        if kev.get("date_added"):
            parts.append(f"added {kev['date_added']}")
        if kev.get("due_date"):
            parts.append(f"due {kev['due_date']}")
        if kev.get("ransomware"):
            parts.append(f"ransomware: {kev['ransomware']}")
        if kev.get("required_action"):
            parts.append("required action: "
                         + _clip(kev["required_action"], 240))
        items.append({
            "kind": "intel",
            "label": "CISA KEV",
            "value": "; ".join(parts),
            "source": "CISA KEV",
        })
    epss = match.epss if isinstance(match.epss, dict) else None
    if epss:
        items.append({
            "kind": "intel",
            "label": "EPSS",
            "value": (f"score {_fmt_float(epss.get('score'))} "
                      f"(percentile {_fmt_float(epss.get('percentile'))}, "
                      f"date {epss.get('date') or '-'})"),
            "source": "FIRST EPSS",
        })
    advisories = [item for item in (match.vendor_advisories or [])
                  if isinstance(item, dict) and item.get("url")]
    for advisory in advisories[:3]:
        url = str(advisory.get("url") or "").strip()
        source = _one_line(advisory.get("source"))
        label = "Vendor advisory" + (f" ({source})" if source else "")
        items.append({
            "kind": "link",
            "label": label,
            "value": url,
            "url": url,
            "source": source or "vendor advisory",
        })
    if match.nvd_url:
        items.append({
            "kind": "link",
            "label": "NVD",
            "value": match.nvd_url,
            "url": match.nvd_url,
            "source": "NVD",
        })
    items.append({
        "kind": "safety",
        "label": "Not performed",
        "value": SAFE_EVIDENCE_NOTE,
        "source": "XHackGuard",
    })
    return items


def _build_remediation(service: ServiceInfo, match: CveMatch) -> Dict[str, Any]:
    product_text = service.software or service.label or "the service"
    permanent: List[str] = []
    kev = match.kev if isinstance(match.kev, dict) else {}
    required_action = str(kev.get("required_action") or "").strip()
    if required_action:
        permanent.append(f"CISA KEV required action: {required_action}")
    if match.confidence == CONFIDENCE_LOW:
        permanent.append(
            "Verify the exact product and installed version first; this is "
            "a low-confidence match before planning a patch.")
    permanent.append(
        f"Upgrade or patch {product_text} to a vendor-fixed release for "
        f"{match.cve_id}; confirm the fixed version in the linked vendor "
        "advisory or NVD.")
    mitigation: List[str] = []
    if kev:
        mitigation.append(
            "Treat as urgent: CISA KEV lists this CVE as known exploited in "
            "the wild.")
    mitigation.append(
        "Restrict access to this port to trusted networks, a VPN, or a "
        "management network until the fix is applied.")
    name = str(service.name or "").strip().lower()
    if name in ("http", "https", "winrm"):
        mitigation.append(
            "Disable unused modules, protocol versions, or features named "
            "in the advisory; place the service behind a reverse proxy or "
            "WAF if possible.")
    elif name == "ssh":
        mitigation.append(
            "Limit SSH access by source address and require key-based "
            "authentication with MFA where possible.")
    elif name == "rdp":
        mitigation.append(
            "Put RDP behind a VPN or bastion host and require MFA.")
    elif name == "smb":
        mitigation.append(
            "Block SMB from untrusted networks and require SMB signing "
            "where possible.")
    verify = [
        "Re-scan the host and confirm the service no longer reports a "
        "vulnerable product version.",
        "Confirm the affected module or feature is disabled or restricted "
        "from untrusted networks if a mitigation was used.",
        "Refresh the CVE cache and rerun the scan to verify this match is gone.",
    ]
    if match.confidence == CONFIDENCE_LOW:
        verify.insert(
            0, "Confirm the exact installed version through an authorised "
               "administrative check before changing the service.")
    sources: List[str] = []
    for advisory in match.vendor_advisories or []:
        url = str((advisory or {}).get("url") or "").strip()
        if url and url not in sources:
            sources.append(url)
    if match.nvd_url and match.nvd_url not in sources:
        sources.append(match.nvd_url)
    return {
        "permanent": permanent,
        "mitigation": mitigation,
        "verify": verify,
        "sources": sources,
        "kev_required_action": required_action,
        "note": ("Fixed version numbers must come from the vendor advisory; "
                 "this scanner does not guess them."),
    }


def _epss_score(epss: Any) -> float:
    if not isinstance(epss, dict):
        return 0.0
    try:
        return float(epss.get("score"))
    except (TypeError, ValueError):
        return 0.0


def _cvss_value(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return -1.0


def _observed_count(finding: Dict[str, Any]) -> int:
    return sum(1 for item in (finding.get("conditions") or [])
               if isinstance(item, dict) and item.get("status") == "observed")


def _finding_sort_key(finding: Dict[str, Any]) -> tuple:
    impact = finding.get("impact") if isinstance(finding.get("impact"), dict) else {}
    return (
        -_CONFIDENCE_RANK.get(finding.get("confidence"), 0),
        -_observed_count(finding),
        0 if impact.get("kev") else 1,
        -_cvss_value(impact.get("cvss_score")),
        -_epss_score(impact.get("epss")),
        str(finding.get("cve_id") or ""),
    )


def _path_sort_key(path: Dict[str, Any]) -> tuple:
    findings = path.get("findings") or []
    top = findings[0] if findings else {}
    impact = top.get("impact") if isinstance(top.get("impact"), dict) else {}
    port = path.get("port")
    return (
        -_CONFIDENCE_RANK.get(top.get("confidence"), 0),
        -_observed_count(top),
        0 if impact.get("kev") else 1,
        -_cvss_value(impact.get("cvss_score")),
        -_epss_score(impact.get("epss")),
        str(path.get("host") or ""),
        port if isinstance(port, int) else 0,
    )


def _build_finding(host: HostResult, port: PortResult, service: ServiceInfo,
                   match: CveMatch, observed_text: str) -> Dict[str, Any]:
    ip = str(host.ip or port.ip or "")
    endpoint_text = f"{_endpoint(ip, port.port)}/{port.protocol}"
    return {
        "cve_id": match.cve_id,
        "confidence": match.confidence,
        "confidence_reasons": list(match.confidence_reasons or []),
        "entry_point": _entry_point(host, port, service, match),
        "conditions": _build_conditions(service, match, endpoint_text),
        "impact": _build_impact(match),
        "safe_evidence": _build_safe_evidence(
            service, match, endpoint_text, observed_text),
        "remediation": _build_remediation(service, match),
    }


def _build_card(host: HostResult, port: PortResult, service: ServiceInfo,
                findings: List[Dict[str, Any]],
                observed_text: str) -> Dict[str, Any]:
    ip = str(host.ip or port.ip or "")
    endpoint_text = f"{_endpoint(ip, port.port)}/{port.protocol}"
    lines = [_one_line(line) for line in str(service.evidence or "").splitlines()
             if _one_line(line)]
    tls = dict(service.tls) if isinstance(service.tls, dict) else {}
    visible = {
        "summary": (
            f"{service.label} was reachable at {endpoint_text} from the scan "
            f"point at {observed_text}. This is external scan evidence from "
            "this machine, not proof of global internet exposure."),
        "endpoint": endpoint_text,
        "service_name": service.name or "",
        "product": service.product or "",
        "version": service.version or "",
        "service_confidence": service.confidence,
        "version_confidence": service.version_confidence,
        "reason": service.reason or "",
        "banner": _clip(" | ".join(lines[:4]), 500),
        "tls": tls,
        "observed_at": observed_text,
    }
    confidence = (findings[0]["confidence"] if findings
                  else service.confidence)
    return {
        "id": endpoint_text,
        "rank": 0,
        "host": host.host or host.ip or "",
        "ip": ip,
        "port": port.port,
        "protocol": port.protocol,
        "service": service.label,
        "confidence": confidence,
        "visible": visible,
        "findings": findings,
    }


def build_entry_paths(hosts: Optional[List[HostResult]], *,
                      observed_at: Optional[float] = None
                      ) -> List[Dict[str, Any]]:
    """Build sorted Jalur Masuk cards from CVE-matched server findings."""
    timestamp = float(observed_at) if observed_at is not None else time.time()
    observed_text = iso_utc(timestamp)
    paths: List[Dict[str, Any]] = []
    for host in hosts or []:
        for port in getattr(host, "ports", None) or []:
            service = getattr(port, "service", None)
            assessment = getattr(port, "cve", None)
            if service is None or assessment is None:
                continue
            if not getattr(assessment, "checked", False):
                continue
            matches = list(getattr(assessment, "matches", None) or [])
            findings = [
                _build_finding(host, port, service, match, observed_text)
                for match in matches if isinstance(match, CveMatch)
            ]
            if not findings:
                continue
            findings.sort(key=_finding_sort_key)
            for index, finding in enumerate(findings, 1):
                finding["rank"] = index
            paths.append(_build_card(
                host, port, service, findings, observed_text))
    paths.sort(key=_path_sort_key)
    for index, path in enumerate(paths, 1):
        path["rank"] = index
    return paths


def summarize_entry_paths(paths: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    items = list(paths or [])
    findings = [finding for path in items
                for finding in (path.get("findings") or [])]
    by_confidence = {CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 0,
                     CONFIDENCE_LOW: 0}
    for finding in findings:
        level = finding.get("confidence")
        if level not in by_confidence:
            level = CONFIDENCE_LOW
        by_confidence[level] += 1
    kev_count = sum(1 for finding in findings
                    if (finding.get("impact") or {}).get("kev"))
    return {
        "enabled": True,
        "note": ENTRY_SUMMARY_NOTE,
        "totals": {
            "paths": len(items),
            "findings": len(findings),
            "kev": kev_count,
            "by_confidence": by_confidence,
        },
    }
