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
from .httpcheck import (
    check_summary as http_check_summary,
    cookie_summary,
    fingerprint_summary,
)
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
from .tlscheck import certificate_summary, check_summary

_CONFIDENCE_RANK = {
    CONFIDENCE_LOW: 0,
    CONFIDENCE_MEDIUM: 1,
    CONFIDENCE_HIGH: 2,
}
ENTRY_SUMMARY_NOTE = (
    "Jalur Masuk (entry paths) summarize attacker-view steps from external "
    "scan evidence to remediation. They use passive observations, public CVE "
    "data, TLS certificate and protocol checks, and exposure rules; no "
    "exploitation was performed and a path is not proof of exploitability.")
SAFE_EVIDENCE_NOTE = (
    "No exploit payload, login attempt, brute force, or change to the target "
    "was made. This path uses passive scan evidence and public CVE data only.")
EXPOSURE_SAFE_EVIDENCE_NOTE = (
    "No exploit payload, login attempt, brute force, or change to the target "
    "was made. This exposure path uses passive scan evidence only; no login "
    "or configuration change was attempted.")


def _db_rule(title: str, display: str, focus: str,
             permanent: List[str]) -> Dict[str, Any]:
    impact = (
        f"Exposed {display} expands the attack surface. If authentication "
        "is weak, default accounts remain, or network access is unrestricted, "
        "an attacker could read, change, or delete data or interfere with "
        "the service.")
    if focus:
        impact += " " + focus
    return {
        "title": title,
        "display": display,
        "basis": (f"{display} port or hint reachable from the scan point; "
                  "no CVE match is required."),
        "impact": impact,
        "condition": (f"Strong authentication, least privilege, transport "
                      f"encryption, and network restrictions protect "
                      f"{display}; not tested."),
        "permanent": list(permanent),
        "mitigation": [
            f"Block the {display} port from untrusted networks until access "
            "is restricted."],
    }


_EXPOSURE_RULES: Dict[str, Dict[str, Any]] = {
    "rdp": {
        "title": "Exposed RDP service",
        "display": "RDP",
        "basis": ("Remote Desktop port reachable from the scan point; no CVE "
                  "match is required."),
        "impact": (
            "Exposed RDP gives remote users a login surface that is commonly "
            "targeted with password attacks and ransomware. If MFA or Network "
            "Level Authentication is missing or credentials are weak, an "
            "attacker could gain interactive access."),
        "condition": (
            "MFA, Network Level Authentication, account lockout, and network "
            "restrictions block unauthorized logins; this scanner did not "
            "test them."),
        "permanent": [
            "Put RDP behind a VPN, bastion host, or management network and "
            "require MFA and Network Level Authentication (NLA).",
            "Disable RDP if it is not needed on this host.",
        ],
        "mitigation": [
            "Restrict RDP to trusted management sources with firewall rules.",
        ],
    },
    "smb": {
        "title": "Exposed SMB file sharing",
        "display": "SMB",
        "basis": ("SMB port reachable from the scan point; no CVE match is "
                  "required."),
        "impact": (
            "Exposed SMB file sharing can leak files and enables lateral "
            "movement or password attacks against the host. If signing is "
            "disabled, shares are readable by anonymous users, or SMB 1 is "
            "enabled, the risk increases."),
        "condition": (
            "File shares are not anonymously readable and SMB signing and "
            "encryption are enforced; not tested."),
        "permanent": [
            "Disable SMB on internet-facing interfaces and restrict file "
            "sharing to trusted internal networks.",
            "Disable SMB 1/CIFS where present and require SMB signing and "
            "encryption.",
        ],
        "mitigation": [
            "Block SMB ports 139 and 445 from untrusted networks and require "
            "VPN access for file sharing.",
        ],
    },
    "ftp": {
        "title": "Exposed FTP service",
        "display": "FTP",
        "basis": ("Standard FTP port or hint reachable from the scan point; "
                  "no CVE match is required."),
        "impact": (
            "FTP sends credentials and files in clear text. If the port is "
            "really FTP and anonymous login or weak accounts are enabled, an "
            "attacker could read or modify files or capture credentials."),
        "condition": (
            "The service is confirmed as FTP, anonymous login is disabled, "
            "and strong authentication is required; not tested."),
        "permanent": [
            "Replace FTP with SFTP or FTPS, or disable the FTP server if it "
            "is not needed.",
            "If FTP is required, restrict access to trusted sources and "
            "disable anonymous login.",
        ],
        "mitigation": [
            "Block the FTP port from untrusted networks until the service is "
            "moved to SFTP/FTPS or disabled.",
        ],
    },
    "telnet": {
        "title": "Exposed Telnet service",
        "display": "Telnet",
        "basis": ("Standard Telnet port or hint reachable from the scan "
                  "point; no CVE match is required."),
        "impact": (
            "Telnet sends credentials and session data in clear text. If the "
            "port is really Telnet and it accepts logins, an attacker on the "
            "path could capture credentials or gain a remote shell."),
        "condition": (
            "The service is confirmed as Telnet and accepts no unauthorized "
            "access; not tested."),
        "permanent": [
            "Disable Telnet and use SSH with key-based authentication instead.",
        ],
        "mitigation": [
            "Block the Telnet port from untrusted networks until the service "
            "is disabled.",
        ],
    },
    "mssql": _db_rule(
        "Exposed Microsoft SQL Server", "Microsoft SQL Server", "",
        ["Bind Microsoft SQL Server to a private interface, restrict access "
         "with firewall rules or security groups, and require strong "
         "authentication."]),
    "oracle": _db_rule(
        "Exposed Oracle Database", "Oracle Database", "",
        ["Bind Oracle Database to a private interface, restrict access with "
         "firewall rules, and require strong authentication."]),
    "mysql": _db_rule(
        "Exposed MySQL service", "MySQL", "",
        ["Bind MySQL to a private interface, restrict access with firewall "
         "rules, and require strong authentication."]),
    "postgresql": _db_rule(
        "Exposed PostgreSQL service", "PostgreSQL", "",
        ["Bind PostgreSQL to a private interface, restrict access with "
         "firewall rules, and require strong authentication."]),
    "mongodb": _db_rule(
        "Exposed MongoDB service", "MongoDB",
        "MongoDB without authentication can expose entire databases.",
        ["Enable authentication and TLS, bind MongoDB to a private "
         "interface, and block public network access."]),
    "redis": _db_rule(
        "Exposed Redis service", "Redis",
        "Redis without a password or with dangerous commands enabled can "
        "allow data changes or code execution.",
        ["Require authentication (ACL or requirepass), disable dangerous "
         "commands, and bind Redis to a loopback or private interface."]),
    "memcached": _db_rule(
        "Exposed Memcached service", "Memcached",
        "Unauthenticated Memcached can leak cached data or be abused for "
        "traffic amplification.",
        ["Disable UDP, bind Memcached to a loopback or private interface, and "
         "restrict access with firewall rules or SASL."]),
    "elasticsearch": _db_rule(
        "Exposed Elasticsearch service", "Elasticsearch",
        "Elasticsearch without authentication can expose indexed data or "
        "allow changes through its API.",
        ["Enable authentication and TLS, bind Elasticsearch to a private "
         "interface, and disable public network access."]),
    "docker": {
        "title": "Exposed Docker API",
        "display": "Docker API",
        "basis": ("Docker API port or hint reachable from the scan point; no "
                  "CVE match is required."),
        "impact": (
            "An unauthenticated Docker API allows control of containers and "
            "often the host. If the API is reachable without TLS client "
            "certificates, an attacker could start containers or access host "
            "resources."),
        "condition": (
            "TLS client certificates and network restrictions protect the "
            "Docker API; not tested."),
        "permanent": [
            "Disable the TCP Docker API or protect it with TLS client "
            "certificates and network restrictions; prefer the local socket "
            "or SSH.",
        ],
        "mitigation": [
            "Block the Docker API port from untrusted networks immediately "
            "and remove unauthenticated TCP exposure.",
        ],
    },
    "vnc": {
        "title": "Exposed VNC service",
        "display": "VNC",
        "basis": ("VNC port or hint reachable from the scan point; no CVE "
                  "match is required."),
        "impact": (
            "Exposed VNC can allow remote desktop access. If authentication is "
            "weak or absent, an attacker could view or control the desktop."),
        "condition": (
            "Strong VNC authentication and network restrictions block "
            "unauthorized access; not tested."),
        "permanent": [
            "Require strong VNC authentication and tunnel VNC through a VPN "
            "or SSH; block direct access.",
        ],
        "mitigation": [
            "Block the VNC port from untrusted networks until access is "
            "restricted.",
        ],
    },
    "nfs": {
        "title": "Exposed NFS service",
        "display": "NFS",
        "basis": ("NFS port or hint reachable from the scan point; no CVE "
                  "match is required."),
        "impact": (
            "Exposed NFS can leak exported files or allow modification. If "
            "exports allow broad host access or weak AUTH_SYS credentials, an "
            "attacker could mount and change shared files."),
        "condition": (
            "NFS exports are restricted to trusted hosts and strong "
            "authentication is enforced; not tested."),
        "permanent": [
            "Restrict NFS exports to trusted hosts, use NFSv4 with Kerberos "
            "where possible, and block NFS from untrusted networks.",
        ],
        "mitigation": [
            "Block NFS ports from untrusted networks until exports are "
            "restricted.",
        ],
    },
}

_TLS_RULES = {
    "tls-expired": {
        "title": "TLS certificate expired",
        "display": "TLS certificate",
        "impact": (
            "An expired TLS certificate makes clients reject or distrust the "
            "connection. If users bypass the warning, an attacker on the "
            "path could impersonate the service and read or change traffic."),
        "condition": (
            "Clients verify that the certificate is currently valid; a "
            "bypassed warning still exposes users to impersonation; not "
            "tested."),
        "permanent": [
            "Install a renewed certificate that is valid at the current date "
            "and covers every service hostname.",
            "Monitor certificate expiry and automate renewal before it "
            "expires.",
        ],
        "mitigation": [
            "Restrict access to the service until the expired certificate is "
            "replaced.",
        ],
    },
    "tls-self-signed": {
        "title": "Self-signed TLS certificate",
        "display": "TLS certificate",
        "impact": (
            "A self-signed certificate is not trusted by clients. Users who "
            "accept the warning or skip verification become open to "
            "impersonation and traffic interception."),
        "condition": (
            "Clients trust the issuing CA and reject unknown self-signed "
            "certificates; not tested."),
        "permanent": [
            "Replace the self-signed certificate with one issued by a "
            "trusted CA, or by a private CA that clients already trust.",
            "Remove the certificate trust exception from clients once the "
            "trusted certificate is installed.",
        ],
        "mitigation": [
            "Restrict access to the service until clients can validate the "
            "certificate.",
        ],
    },
    "tls-hostname-mismatch": {
        "title": "TLS certificate hostname mismatch",
        "display": "TLS certificate",
        "impact": (
            "The certificate names do not match the host being scanned. "
            "Clients that validate the certificate reject the connection, "
            "and users who ignore warnings are open to impersonation."),
        "condition": (
            "Clients connect to a name covered by the certificate and verify "
            "the certificate chain and hostname; not tested."),
        "permanent": [
            "Reissue the certificate so its Subject Alternative Name includes "
            "the exact hostname or IP address that clients use.",
            "Use the matching hostname for the service and update DNS or "
            "client configuration where needed.",
        ],
        "mitigation": [
            "Restrict access to the service until the certificate matches the "
            "service hostname.",
        ],
    },
    "tls-weak-protocol": {
        "title": "Weak TLS protocol supported",
        "display": "TLS protocol",
        "impact": (
            "The server accepts TLS 1.0 or TLS 1.1, which are deprecated and "
            "lack modern protections. An attacker on the path could "
            "downgrade or weaken the connection where clients still allow "
            "these protocols."),
        "condition": (
            "Clients require TLS 1.2 or newer and the server blocks TLS 1.0 "
            "and TLS 1.1; not tested."),
        "permanent": [
            "Disable TLS 1.0 and TLS 1.1 and require TLS 1.2 or newer "
            "(prefer TLS 1.3).",
            "Review enabled cipher suites and apply a modern TLS policy.",
        ],
        "mitigation": [
            "Temporarily restrict the service to trusted clients while "
            "legacy protocols are disabled.",
        ],
    },
}

_HTTP_RULES = {
    "http-no-https-redirect": {
        "title": "HTTP does not redirect to HTTPS",
        "display": "HTTP service",
        "impact": (
            "Plain HTTP sends requests and cookies without encryption. If "
            "the service does not redirect to HTTPS, an attacker on the path "
            "could read or change traffic or steal session cookies."),
        "condition": (
            "Every HTTP request redirects to HTTPS on the same host and "
            "HSTS is enforced; only GET / was observed."),
        "permanent": [
            "Redirect every HTTP request to HTTPS with a permanent "
            "(301 or 308) redirect to the same host.",
            "Serve the application only over HTTPS and enable HSTS.",
        ],
        "mitigation": [
            "Restrict the plain HTTP port until the HTTPS redirect is in "
            "place.",
        ],
    },
    "http-missing-security-headers": {
        "title": "Missing HTTP security headers",
        "display": "HTTP security headers",
        "impact": (
            "Missing browser security headers make attacks easier: without "
            "HSTS users can be downgraded to HTTP, without CSP injected "
            "scripts can run, without nosniff content can be interpreted as "
            "script, without frame protection pages can be clickjacked, and "
            "without Referrer-Policy URLs can leak to other sites."),
        "condition": (
            "Responses send HSTS (on HTTPS), Content-Security-Policy, "
            "X-Content-Type-Options, X-Frame-Options and Referrer-Policy; "
            "only the GET / response headers were observed."),
        "permanent": [
            "Send Strict-Transport-Security with a long max-age on all "
            "HTTPS responses.",
            "Define a Content-Security-Policy that allows only required "
            "sources and denies inline scripts by default.",
            "Add X-Content-Type-Options: nosniff, X-Frame-Options: DENY or "
            "SAMEORIGIN, and Referrer-Policy: strict-origin-when-cross-"
            "origin on all responses.",
        ],
        "mitigation": [
            "Add the missing headers on the web server or reverse proxy until "
            "the application-level policy is ready.",
        ],
    },
    "http-cookie-insecure": {
        "title": "Cookie missing security attributes",
        "display": "Cookie",
        "impact": (
            "Cookies without Secure, HttpOnly, or SameSite can be sent over "
            "plain HTTP, read by injected scripts, or attached to cross-site "
            "requests."),
        "condition": (
            "Cookies are set with Secure, HttpOnly, and an appropriate "
            "SameSite value; cookie values were not used for login."),
        "permanent": [
            "Set Secure, HttpOnly, and SameSite=Lax or SameSite=Strict on "
            "session and authentication cookies.",
            "Prefix sensitive cookies with __Host- or __Secure- where the "
            "application supports it.",
        ],
        "mitigation": [
            "Add the missing attributes in the application cookie settings "
            "and redeploy.",
        ],
    },
    "http-version-disclosure": {
        "title": "HTTP version disclosed",
        "display": "HTTP version fingerprint",
        "impact": (
            "Disclosed server or framework versions help an attacker choose "
            "known exploits for that exact version. Hiding the version does "
            "not fix missing patches."),
        "condition": (
            "Responses do not disclose exact product versions; patch level "
            "is tracked separately; not tested."),
        "permanent": [
            "Remove or generalise version details from Server, "
            "X-Powered-By, and generator headers and meta tags.",
            "Keep the disclosed product patched even after hiding the "
            "version.",
        ],
        "mitigation": [
            "Configure the web server or framework to suppress version "
            "banners while patching is planned.",
        ],
    },
}

_EXPOSURE_ALIASES = {
    "netbios": "smb",
    "sqlserver": "mssql",
    "ms-sql": "mssql",
    "postgres": "postgresql",
    "mongo": "mongodb",
}

_EXPOSURE_PORTS = {
    21: "ftp", 23: "telnet", 139: "smb", 445: "smb", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}

_EXPOSURE_SCHEMES = {
    "rdp": "rdp", "smb": "smb", "ftp": "ftp", "telnet": "telnet",
    "mssql": "mssql", "oracle": "oracle", "mysql": "mysql",
    "postgresql": "postgresql", "mongodb": "mongodb", "redis": "redis",
    "memcached": "memcached", "elasticsearch": "http",
    "docker": "docker", "vnc": "vnc", "nfs": "nfs",
}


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


def _host_for_url(host) -> str:
    hostname = str(getattr(host, "host", "") or getattr(host, "ip", "")
                   or "").strip()
    ip = str(getattr(host, "ip", "") or hostname).strip()
    if not hostname or hostname == ip:
        hostname = ip
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    return hostname


def _target_url(host, port, service) -> str:
    hostname = _host_for_url(host)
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


def _exposure_confidence(service: ServiceInfo) -> str:
    confidence = service.confidence
    return confidence if confidence in _CONFIDENCE_RANK else CONFIDENCE_LOW


def _exposure_rule(service: ServiceInfo, port: int):
    name = _one_line(service.name).lower()
    key = _EXPOSURE_ALIASES.get(name, name)
    if key in _EXPOSURE_RULES:
        return key, _EXPOSURE_RULES[key]
    if not name or name == "unknown":
        try:
            port_number = int(port)
        except (TypeError, ValueError):
            port_number = 0
        key = _EXPOSURE_PORTS.get(port_number)
        if key:
            return key, _EXPOSURE_RULES[key]
    return None, None


def _exposure_target_url(host, port, rule_key: str) -> str:
    hostname = _host_for_url(host)
    scheme = _EXPOSURE_SCHEMES.get(rule_key, "tcp")
    if scheme == "http":
        return f"http://{hostname}:{port.port}/"
    return f"{scheme}://{hostname}:{port.port}"


def _exposure_facts(service: ServiceInfo, rule_key: str) -> List[str]:
    details = service.details if isinstance(service.details, dict) else {}
    facts: List[str] = []
    if rule_key == "smb":
        dialect = _one_line(details.get("smb_dialect") or (
            service.version
            if "smb" in str(service.version or "").lower() else ""))
        if dialect:
            facts.append(f"SMB dialect: {dialect}")
        if "smb_signing_required" in details or "smb_signing_enabled" in details:
            if details.get("smb_signing_required"):
                signing = "required"
            elif details.get("smb_signing_enabled"):
                signing = "enabled"
            else:
                signing = "disabled"
            facts.append(f"SMB signing: {signing}")
        elif details.get("smb_security_mode"):
            facts.append(f"SMB security mode: {details.get('smb_security_mode')}")
    elif rule_key == "rdp":
        selected = _one_line(details.get("selected_protocol"))
        failure = _one_line(details.get("failure_code"))
        if selected:
            facts.append(f"RDP selected protocol: {selected}")
        if failure:
            facts.append(f"RDP negotiation failure: {failure}")
        if not selected and not failure:
            negotiation = _one_line(details.get("negotiation"))
            if negotiation:
                facts.append(f"RDP negotiation: {negotiation}")
            elif service.version:
                facts.append(f"RDP protocol label: {service.version}")
    return facts


def _exposure_confidence_reasons(service: ServiceInfo,
                                 rule: Dict[str, Any]) -> List[str]:
    confidence = _exposure_confidence(service)
    reasons = [
        f"Exposure rule for {rule['display']} (no CVE match is required).",
    ]
    reason = _clip(service.reason, 200)
    if reason:
        reasons.append(reason)
    if confidence == CONFIDENCE_LOW:
        reasons.append(
            "Service identity is a low-confidence port hint; verify before "
            "acting.")
    return reasons


def _exposure_entry_point(host, port, service: ServiceInfo, rule_key: str,
                          rule: Dict[str, Any]) -> Dict[str, Any]:
    target = _exposure_target_url(host, port, rule_key)
    label = f"{rule['display']} on port {port.port}"
    confidence = _exposure_confidence(service)
    if confidence == CONFIDENCE_LOW:
        summary = (
            f"Candidate entry: {label} at {target}. This is an exposure "
            "finding without a CVE match; the service identity is a "
            "low-confidence port hint and must be verified.")
    else:
        summary = (
            f"Candidate entry: {label} at {target}. This is an exposure "
            "finding without a CVE match, based on the observed service "
            "response. Public reachability and access controls are not "
            "confirmed by exploitation.")
    return {
        "status": "candidate",
        "label": label,
        "target": target,
        "advisory_focus": "",
        "summary": summary,
        "note": (
            "Inferred from the observed port/service evidence. Not confirmed "
            "by login, authentication testing, or exploitation."),
    }


def _exposure_conditions(service: ServiceInfo, rule_key: str,
                         rule: Dict[str, Any],
                         endpoint_text: str) -> List[Dict[str, str]]:
    confidence = _exposure_confidence(service)
    label = service.label or rule["display"]
    conditions: List[Dict[str, str]] = [{
        "status": "observed",
        "text": f"{label} answered on {endpoint_text} from the scan point.",
    }]
    if confidence == CONFIDENCE_LOW:
        conditions.append({
            "status": "observed",
            "text": (f"The open port matches a standard {rule['display']} "
                     "port or hint, but the service identity is low "
                     "confidence."),
        })
        conditions.append({
            "status": "unknown",
            "text": (f"The service on this port is confirmed as "
                     f"{rule['display']} and not another service."),
        })
    else:
        conditions.append({
            "status": "observed",
            "text": (f"Protocol evidence identifies the service as "
                     f"{rule['display']} with {confidence} confidence."),
        })
    for fact in _exposure_facts(service, rule_key):
        conditions.append({
            "status": "observed",
            "text": f"Protocol evidence reports {fact}.",
        })
    if rule_key in ("ftp", "telnet"):
        conditions.append({
            "status": "unknown",
            "text": (f"If confirmed, {rule['display']} sends credentials and "
                     "data without transport encryption."),
        })
    conditions.extend([
        {
            "status": "unknown",
            "text": ("The service is reachable from the attacker's network "
                     "position, not only from the scan point."),
        },
        {
            "status": "unknown",
            "text": rule["condition"],
        },
        {
            "status": "not_applicable",
            "text": ("A CVE match is not required for this exposure finding; "
                     "patch-level matching is tracked separately."),
        },
    ])
    return conditions


def _exposure_impact(service: ServiceInfo, rule_key: str,
                     rule: Dict[str, Any]) -> Dict[str, Any]:
    basis = [f"Exposure rule: {rule['display']}"]
    facts = _exposure_facts(service, rule_key)
    if facts:
        basis.append("Observed: " + "; ".join(facts))
    if _exposure_confidence(service) == CONFIDENCE_LOW:
        basis.append("Service identity is a low-confidence port hint")
    return {
        "summary": _clip(rule["impact"], 600),
        "cvss_score": None,
        "cvss_severity": "",
        "cvss_vector": "",
        "cvss_version": "",
        "cwes": [],
        "kev": None,
        "epss": None,
        "basis": basis,
        "note": (
            "Exposure impact is based on the service type and common "
            "misconfiguration risks, not on proof of exploitation. No "
            "authentication or exploit was attempted."),
    }


def _exposure_safe_evidence(service: ServiceInfo, rule_key: str,
                            rule: Dict[str, Any], endpoint_text: str,
                            observed_text: str, confidence_reasons: List[str]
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
    confidence = _exposure_confidence(service)
    identity = service.label or rule["display"]
    items.append({
        "kind": "identity",
        "label": "Service identity",
        "value": _clip(
            f"{identity} (confidence: {confidence}; "
            f"{service.reason or 'no reason recorded'})", 400),
        "source": "external probe",
    })
    facts = _exposure_facts(service, rule_key)
    if facts:
        items.append({
            "kind": "protocol",
            "label": "Protocol observation",
            "value": _clip("; ".join(facts), 400),
            "source": "external probe",
        })
    items.append({
        "kind": "confidence",
        "label": "Finding confidence",
        "value": _clip(f"{confidence}: " + "; ".join(confidence_reasons),
                       500),
        "source": "XHackGuard",
    })
    items.append({
        "kind": "rule",
        "label": "Exposure rule",
        "value": _clip(rule["basis"], 400),
        "source": "XHackGuard",
    })
    items.append({
        "kind": "safety",
        "label": "Not performed",
        "value": EXPOSURE_SAFE_EVIDENCE_NOTE,
        "source": "XHackGuard",
    })
    return items


def _exposure_remediation(service: ServiceInfo, rule_key: str,
                          rule: Dict[str, Any]) -> Dict[str, Any]:
    permanent = list(rule.get("permanent") or [])
    mitigation = list(rule.get("mitigation") or [])
    if not mitigation:
        mitigation.append(
            "Block this port from untrusted networks with firewall rules "
            "until the service is hardened, moved, or disabled.")
    verify = [
        "Re-scan the host from the same scan point and confirm this port is "
        "closed or reachable only from trusted networks.",
        "Confirm the service requires strong authentication and is restricted "
        "to the intended management or private network.",
        "If the service is not needed, confirm it is disabled and removed "
        "from the exposed interface.",
    ]
    if _exposure_confidence(service) == CONFIDENCE_LOW:
        verify.insert(
            0, "Confirm the service identity through an authorised "
               "administrative check before changing it.")
    return {
        "permanent": permanent,
        "mitigation": mitigation,
        "verify": verify,
        "sources": [],
        "kev_required_action": "",
        "note": ("No CVE is matched. This card is based on observed exposure; "
                 "fixed version numbers do not apply."),
    }


def _tls_facts(service: ServiceInfo) -> List[str]:
    tls = service.tls if isinstance(service.tls, dict) else {}
    facts: List[str] = []
    if tls.get("version"):
        facts.append(f"TLS version: {_one_line(tls.get('version'))}")
    if tls.get("cipher"):
        facts.append(f"TLS cipher: {_one_line(tls.get('cipher'))}")
    weak = [str(item) for item in (tls.get("weak_protocols") or []) if item]
    if weak:
        facts.append("Weak protocols: " + ", ".join(weak))
    cert = tls.get("certificate")
    if isinstance(cert, dict) and cert:
        if cert.get("subject"):
            facts.append(
                f"Certificate subject: {_one_line(cert.get('subject'))}")
        if cert.get("issuer"):
            facts.append(
                f"Certificate issuer: {_one_line(cert.get('issuer'))}")
        if cert.get("not_after"):
            facts.append(
                f"Certificate not after: {_one_line(cert.get('not_after'))}")
        if cert.get("hostname"):
            matched = cert.get("hostname_matches")
            verdict = ("match" if matched else "mismatch"
                       if matched is False else "unknown")
            facts.append(
                f"Certificate hostname: {_one_line(cert.get('hostname'))} "
                f"({verdict})")
    return facts


def _tls_conditions(issue: Dict[str, Any], service: ServiceInfo,
                    rule: Dict[str, Any],
                    endpoint_text: str) -> List[Dict[str, str]]:
    label = service.label or rule["display"]
    detail = _clip(issue.get("detail"), 300).rstrip(".")
    return [
        {
            "status": "observed",
            "text": (f"{label} answered TLS on {endpoint_text} from the "
                     "scan point."),
        },
        {
            "status": "observed",
            "text": f"TLS check reported: {detail or rule['title']}.",
        },
        {
            "status": "unknown",
            "text": ("Clients reach this service and perform TLS validation "
                     "like the scanner; the exact client path was not "
                     "tested."),
        },
        {
            "status": "unknown",
            "text": rule["condition"],
        },
        {
            "status": "not_applicable",
            "text": ("A CVE match is not required for this TLS configuration "
                     "finding; patch-level matching is tracked separately."),
        },
    ]


def _tls_entry_point(host, port, service: ServiceInfo, rule: Dict[str, Any],
                     issue: Dict[str, Any]) -> Dict[str, Any]:
    target = _target_url(host, port, service)
    label = f"{rule['display']} on port {port.port}"
    detail = _clip(issue.get("detail"), 300)
    summary = (
        f"Candidate entry: {label} at {target}. TLS finding: {detail} "
        "This is a TLS configuration finding without a CVE match, based on "
        "the TLS handshake and certificate presented; no exploitation was "
        "performed.")
    return {
        "status": "candidate",
        "label": label,
        "target": target,
        "advisory_focus": "",
        "summary": summary,
        "note": (
            "Inferred from the TLS handshake and certificate presented by "
            "the service. Not confirmed by exploitation."),
    }


def _tls_impact(issue: Dict[str, Any], service: ServiceInfo,
                rule: Dict[str, Any]) -> Dict[str, Any]:
    basis = [f"TLS rule: {rule['display']}"]
    detail = _clip(issue.get("detail"), 300)
    if detail:
        basis.append("Observed: " + detail)
    facts = _tls_facts(service)
    if facts:
        basis.append("TLS evidence: " + "; ".join(facts))
    return {
        "summary": _clip(rule["impact"], 600),
        "cvss_score": None,
        "cvss_severity": "",
        "cvss_vector": "",
        "cvss_version": "",
        "cwes": [],
        "kev": None,
        "epss": None,
        "basis": basis,
        "note": (
            "TLS impact is based on the certificate and protocol observed "
            "during the read-only handshake, not on proof of exploitation. "
            "No login or configuration change was attempted."),
    }


def _tls_safe_evidence(service: ServiceInfo, issue: Dict[str, Any],
                       rule: Dict[str, Any], endpoint_text: str,
                       observed_text: str) -> List[Dict[str, Any]]:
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
    cert = tls.get("certificate")
    if isinstance(cert, dict) and cert:
        items.append({
            "kind": "tls_certificate",
            "label": "TLS certificate",
            "value": _clip(certificate_summary(cert), 500),
            "source": "TLS handshake",
        })
    checks = tls.get("checks")
    if isinstance(checks, list) and checks:
        items.append({
            "kind": "tls_checks",
            "label": "TLS checks",
            "value": _clip("; ".join(
                check_summary(check) for check in checks if check), 500),
            "source": "TLS handshake",
        })
    detail = _clip(issue.get("detail"), 500)
    items.append({
        "kind": "tls_check",
        "label": "TLS finding",
        "value": _clip(
            f"{issue.get('title') or rule['title']}: "
            f"{detail or 'TLS check reported an issue'}", 500),
        "source": "TLS handshake",
    })
    items.append({
        "kind": "exposure",
        "label": "Reachable from the scan point",
        "value": f"{endpoint_text} open at {observed_text or 'scan time'}",
        "source": "host scan",
    })
    items.append({
        "kind": "rule",
        "label": "TLS rule",
        "value": _clip(rule["condition"], 400),
        "source": "XHackGuard",
    })
    items.append({
        "kind": "safety",
        "label": "Not performed",
        "value": EXPOSURE_SAFE_EVIDENCE_NOTE,
        "source": "XHackGuard",
    })
    return items


def _tls_remediation(service: ServiceInfo, issue: Dict[str, Any],
                     rule: Dict[str, Any]) -> Dict[str, Any]:
    permanent = list(rule.get("permanent") or [])
    mitigation = list(rule.get("mitigation") or [])
    if not mitigation:
        mitigation.append(
            "Restrict access to the service until the TLS configuration is "
            "fixed.")
    verify = [
        "Re-scan the host and confirm this TLS check passes for the "
        "service.",
        "Confirm clients trust the certificate and the presented chain "
        "covers the expected hostname.",
        "Confirm the server refuses TLS 1.0 and TLS 1.1 and negotiates TLS "
        "1.2 or newer.",
    ]
    return {
        "permanent": permanent,
        "mitigation": mitigation,
        "verify": verify,
        "sources": [],
        "kev_required_action": "",
        "note": ("No CVE is matched. This card is based on the observed TLS "
                 "configuration; fixed version numbers do not apply."),
    }


def _build_tls_finding(host: HostResult, port: PortResult,
                       service: ServiceInfo, issue: Dict[str, Any],
                       rule_key: str, rule: Dict[str, Any],
                       observed_text: str) -> Dict[str, Any]:
    ip = str(host.ip or port.ip or "")
    endpoint_text = f"{_endpoint(ip, port.port)}/{port.protocol}"
    confidence = _one_line(issue.get("confidence")).lower()
    if confidence not in _CONFIDENCE_RANK:
        confidence = _exposure_confidence(service)
    reasons = [
        f"TLS rule for {rule['display']} (no CVE match is required).",
    ]
    detail = _clip(issue.get("detail"), 220)
    if detail:
        reasons.append(detail)
    if service.reason:
        reasons.append(_clip(service.reason, 200))
    return {
        "kind": "exposure",
        "title": rule["title"],
        "rule": rule_key,
        "confidence": confidence,
        "confidence_reasons": list(reasons),
        "entry_point": _tls_entry_point(host, port, service, rule, issue),
        "conditions": _tls_conditions(
            issue, service, rule, endpoint_text),
        "impact": _tls_impact(issue, service, rule),
        "safe_evidence": _tls_safe_evidence(
            service, issue, rule, endpoint_text, observed_text),
        "remediation": _tls_remediation(service, issue, rule),
    }


def _tls_issue_findings(host: HostResult, port: PortResult,
                        service: ServiceInfo, observed_text: str
                        ) -> List[Dict[str, Any]]:
    tls = service.tls if isinstance(service.tls, dict) else {}
    issues = tls.get("issues")
    if not isinstance(issues, list):
        return []
    findings: List[Dict[str, Any]] = []
    seen = set()
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        rule_key = _one_line(issue.get("rule")).lower()
        rule = _TLS_RULES.get(rule_key)
        if rule is None or rule_key in seen:
            continue
        seen.add(rule_key)
        findings.append(_build_tls_finding(
            host, port, service, issue, rule_key, rule, observed_text))
    return findings


def _http_audit(service: ServiceInfo) -> Dict[str, Any]:
    details = service.details if isinstance(service.details, dict) else {}
    audit = details.get("http") if isinstance(details.get("http"), dict) \
        else {}
    return audit


def _http_facts(service: ServiceInfo) -> List[str]:
    audit = _http_audit(service)
    facts: List[str] = []
    if not audit:
        return facts
    scheme = _one_line(audit.get("scheme")).lower() or "http"
    status = audit.get("status")
    title = _one_line(audit.get("title"))
    head = f"{scheme.upper()} {status}" if status else scheme.upper()
    if title:
        head += f" (page title: {title})"
    facts.append(head)
    if scheme == "http":
        if audit.get("https_redirect"):
            facts.append(
                "Redirects to HTTPS: "
                + _one_line(audit.get("redirect_location")))
        elif audit.get("redirect_location"):
            facts.append(
                "Redirect location: "
                + _one_line(audit.get("redirect_location"))
                + " (not HTTPS)")
        else:
            facts.append("No redirect to HTTPS observed")
    security = (audit.get("security_headers")
                if isinstance(audit.get("security_headers"), dict) else {})
    missing = [str(item) for item in (security.get("missing") or []) if item]
    present = [str(item) for item in (security.get("present") or []) if item]
    if missing:
        facts.append("Missing security headers: " + ", ".join(missing))
    if present:
        facts.append("Present security headers: " + ", ".join(present))
    cookie_text = cookie_summary(audit.get("cookies"))
    if cookie_text:
        facts.append("Cookies: " + cookie_text)
    fp_text = fingerprint_summary(audit.get("fingerprints"))
    if fp_text:
        facts.append("Version fingerprint: " + fp_text)
    return facts


def _http_conditions(issue: Dict[str, Any], service: ServiceInfo,
                     rule: Dict[str, Any],
                     endpoint_text: str) -> List[Dict[str, str]]:
    label = service.label or rule["display"]
    detail = _clip(issue.get("detail"), 300).rstrip(".")
    return [
        {
            "status": "observed",
            "text": (f"{label} answered an HTTP request on {endpoint_text} "
                     "from the scan point."),
        },
        {
            "status": "observed",
            "text": f"HTTP check reported: {detail or rule['title']}.",
        },
        {
            "status": "unknown",
            "text": ("Clients receive the same HTTP response and browser "
                     "security behaviour applies as observed; not tested in "
                     "a browser."),
        },
        {
            "status": "unknown",
            "text": rule["condition"],
        },
        {
            "status": "not_applicable",
            "text": ("A CVE match is not required for this HTTP "
                     "configuration finding; patch-level matching is tracked "
                     "separately."),
        },
    ]


def _http_entry_point(host, port, service: ServiceInfo,
                      rule: Dict[str, Any], issue: Dict[str, Any]
                      ) -> Dict[str, Any]:
    target = _target_url(host, port, service)
    label = f"{rule['display']} on port {port.port}"
    detail = _clip(issue.get("detail"), 300)
    summary = (
        f"Candidate entry: {label} at {target}. HTTP finding: {detail} "
        "This is an HTTP response finding without a CVE match, based on "
        "one passive GET / request; no exploitation was performed.")
    return {
        "status": "candidate",
        "label": label,
        "target": target,
        "advisory_focus": "",
        "summary": summary,
        "note": (
            "Inferred from the passive HTTP response headers, cookies, and "
            "page body. Not confirmed by login or exploitation."),
    }


def _http_impact(issue: Dict[str, Any], service: ServiceInfo,
                 rule: Dict[str, Any]) -> Dict[str, Any]:
    basis = [f"HTTP rule: {rule['display']}"]
    detail = _clip(issue.get("detail"), 300)
    if detail:
        basis.append("Observed: " + detail)
    facts = _http_facts(service)
    if facts:
        basis.append("HTTP evidence: " + "; ".join(facts))
    return {
        "summary": _clip(rule["impact"], 600),
        "cvss_score": None,
        "cvss_severity": "",
        "cvss_vector": "",
        "cvss_version": "",
        "cwes": [],
        "kev": None,
        "epss": None,
        "basis": basis,
        "note": (
            "HTTP impact is based on the passive GET / response observed, "
            "not on proof of exploitation. No login or configuration change "
            "was attempted."),
    }


def _http_safe_evidence(service: ServiceInfo, issue: Dict[str, Any],
                        rule: Dict[str, Any], endpoint_text: str,
                        observed_text: str) -> List[Dict[str, Any]]:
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
    audit = _http_audit(service)
    if audit:
        bits = [f"{str(audit.get('scheme') or 'http').upper()} "
                f"{audit.get('status') or '-'}"]
        if audit.get("title"):
            bits.append(f"title={audit.get('title')}")
        if audit.get("redirect_location"):
            bits.append(f"redirect={audit.get('redirect_location')}")
        items.append({
            "kind": "http",
            "label": "HTTP response",
            "value": _clip("; ".join(bits), 500),
            "source": "HTTP GET /",
        })
        cookie_text = cookie_summary(audit.get("cookies"))
        if cookie_text:
            items.append({
                "kind": "http_cookies",
                "label": "Cookie attributes",
                "value": _clip(cookie_text, 500),
                "source": "HTTP GET /",
            })
        fp_text = fingerprint_summary(audit.get("fingerprints"))
        if fp_text:
            items.append({
                "kind": "http_fingerprint",
                "label": "Version fingerprint",
                "value": _clip(fp_text, 500),
                "source": "HTTP GET /",
            })
        checks = audit.get("checks")
        if isinstance(checks, list) and checks:
            items.append({
                "kind": "http_checks",
                "label": "HTTP checks",
                "value": _clip("; ".join(
                    http_check_summary(check) for check in checks
                    if check), 500),
                "source": "HTTP GET /",
            })
    detail = _clip(issue.get("detail"), 500)
    items.append({
        "kind": "http_check",
        "label": "HTTP finding",
        "value": _clip(
            f"{issue.get('title') or rule['title']}: "
            f"{detail or 'HTTP check reported an issue'}", 500),
        "source": "HTTP GET /",
    })
    items.append({
        "kind": "exposure",
        "label": "Reachable from the scan point",
        "value": f"{endpoint_text} open at {observed_text or 'scan time'}",
        "source": "host scan",
    })
    items.append({
        "kind": "rule",
        "label": "HTTP rule",
        "value": _clip(rule["condition"], 400),
        "source": "XHackGuard",
    })
    items.append({
        "kind": "safety",
        "label": "Not performed",
        "value": EXPOSURE_SAFE_EVIDENCE_NOTE,
        "source": "XHackGuard",
    })
    return items


def _http_remediation(service: ServiceInfo, issue: Dict[str, Any],
                      rule: Dict[str, Any]) -> Dict[str, Any]:
    permanent = list(rule.get("permanent") or [])
    mitigation = list(rule.get("mitigation") or [])
    if not mitigation:
        mitigation.append(
            "Restrict access to the service until the HTTP configuration is "
            "fixed.")
    verify = [
        "Re-scan the host and confirm this HTTP check passes for the "
        "service.",
        "Confirm the web server or application sends the required header or "
        "cookie attribute on every response.",
        "Confirm plain HTTP redirects to HTTPS and no version banner is "
        "exposed where that is required.",
    ]
    return {
        "permanent": permanent,
        "mitigation": mitigation,
        "verify": verify,
        "sources": [],
        "kev_required_action": "",
        "note": ("No CVE is matched. This card is based on the observed HTTP "
                 "response; fixed version numbers do not apply."),
    }


def _build_http_finding(host: HostResult, port: PortResult,
                        service: ServiceInfo, issue: Dict[str, Any],
                        rule_key: str, rule: Dict[str, Any],
                        observed_text: str) -> Dict[str, Any]:
    ip = str(host.ip or port.ip or "")
    endpoint_text = f"{_endpoint(ip, port.port)}/{port.protocol}"
    confidence = _one_line(issue.get("confidence")).lower()
    if confidence not in _CONFIDENCE_RANK:
        confidence = _exposure_confidence(service)
    reasons = [
        f"HTTP rule for {rule['display']} (no CVE match is required).",
    ]
    detail = _clip(issue.get("detail"), 220)
    if detail:
        reasons.append(detail)
    if service.reason:
        reasons.append(_clip(service.reason, 200))
    return {
        "kind": "exposure",
        "title": rule["title"],
        "rule": rule_key,
        "confidence": confidence,
        "confidence_reasons": list(reasons),
        "entry_point": _http_entry_point(host, port, service, rule, issue),
        "conditions": _http_conditions(
            issue, service, rule, endpoint_text),
        "impact": _http_impact(issue, service, rule),
        "safe_evidence": _http_safe_evidence(
            service, issue, rule, endpoint_text, observed_text),
        "remediation": _http_remediation(service, issue, rule),
    }


def _http_issue_findings(host: HostResult, port: PortResult,
                         service: ServiceInfo, observed_text: str
                         ) -> List[Dict[str, Any]]:
    audit = _http_audit(service)
    issues = audit.get("issues")
    if not isinstance(issues, list):
        return []
    findings: List[Dict[str, Any]] = []
    seen = set()
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        rule_key = _one_line(issue.get("rule")).lower()
        rule = _HTTP_RULES.get(rule_key)
        if rule is None or rule_key in seen:
            continue
        seen.add(rule_key)
        findings.append(_build_http_finding(
            host, port, service, issue, rule_key, rule, observed_text))
    return findings


def _build_exposure_finding(host: HostResult, port: PortResult,
                            service: ServiceInfo, rule_key: str,
                            rule: Dict[str, Any], observed_text: str,
                            confidence_reasons: List[str]
                            ) -> Dict[str, Any]:
    ip = str(host.ip or port.ip or "")
    endpoint_text = f"{_endpoint(ip, port.port)}/{port.protocol}"
    return {
        "kind": "exposure",
        "title": rule["title"],
        "rule": rule_key,
        "confidence": _exposure_confidence(service),
        "confidence_reasons": list(confidence_reasons),
        "entry_point": _exposure_entry_point(
            host, port, service, rule_key, rule),
        "conditions": _exposure_conditions(
            service, rule_key, rule, endpoint_text),
        "impact": _exposure_impact(service, rule_key, rule),
        "safe_evidence": _exposure_safe_evidence(
            service, rule_key, rule, endpoint_text, observed_text,
            confidence_reasons),
        "remediation": _exposure_remediation(service, rule_key, rule),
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
        str(finding.get("cve_id") or finding.get("title") or ""),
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
    http_audit = _http_audit(service)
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
    if http_audit:
        visible["http"] = dict(http_audit)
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
    """Build sorted Jalur Masuk cards from CVE and exposure findings.

    CVE matches take precedence. Risky services without a CVE match become
    exposure-only cards with honest confidence labels.
    """
    timestamp = float(observed_at) if observed_at is not None else time.time()
    observed_text = iso_utc(timestamp)
    paths: List[Dict[str, Any]] = []
    for host in hosts or []:
        for port in getattr(host, "ports", None) or []:
            service = getattr(port, "service", None)
            if service is None:
                continue
            findings: List[Dict[str, Any]] = []
            assessment = getattr(port, "cve", None)
            if assessment is not None and getattr(assessment, "checked", False):
                matches = list(getattr(assessment, "matches", None) or [])
                findings = [
                    _build_finding(host, port, service, match, observed_text)
                    for match in matches if isinstance(match, CveMatch)
                ]
            tls_findings = _tls_issue_findings(
                host, port, service, observed_text)
            if tls_findings:
                findings.extend(tls_findings)
            http_findings = _http_issue_findings(
                host, port, service, observed_text)
            if http_findings:
                findings.extend(http_findings)
            if not findings:
                rule_key, rule = _exposure_rule(service, port.port)
                if rule is not None:
                    findings = [_build_exposure_finding(
                        host, port, service, rule_key, rule, observed_text,
                        _exposure_confidence_reasons(service, rule))]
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
    by_kind = {"cve": 0, "exposure": 0}
    for finding in findings:
        kind = "exposure" if finding.get("kind") == "exposure" else "cve"
        by_kind[kind] += 1
    return {
        "enabled": True,
        "note": ENTRY_SUMMARY_NOTE,
        "totals": {
            "paths": len(items),
            "findings": len(findings),
            "kev": kev_count,
            "by_confidence": by_confidence,
        },
        "by_kind": by_kind,
    }
