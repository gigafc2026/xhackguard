"""TLS certificate inspection helpers for read-only Host Scan probes.

The helpers parse the DER certificate presented during the TLS handshake and
derive check results: expiry, self-signed, hostname match, and weak protocol
support. No trust store verification, login, or target change is used.
"""

from __future__ import annotations

import calendar
import hashlib
import ipaddress
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import CONFIDENCE_HIGH

WEAK_PROTOCOLS = ("TLSv1.0", "TLSv1.1")
_TLS_ISSUE_META = {
    "expired": {
        "rule": "tls-expired",
        "title": "TLS certificate expired",
    },
    "self-signed": {
        "rule": "tls-self-signed",
        "title": "Self-signed TLS certificate",
    },
    "hostname": {
        "rule": "tls-hostname-mismatch",
        "title": "TLS certificate hostname mismatch",
    },
    "weak-protocol": {
        "rule": "tls-weak-protocol",
        "title": "Weak TLS protocol supported",
    },
}
_NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.5": "SERIALNUMBER",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
}
_SAN_OID = "2.5.29.17"


class _DerError(ValueError):
    """Minimal DER parsing error."""


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int, bytes]:
    """Read one DER tag-length-value and return tag, value, end, raw bytes."""
    if offset < 0 or offset >= len(data):
        raise _DerError("truncated tag")
    start = offset
    tag = data[offset]
    if (tag & 0x1F) == 0x1F:
        raise _DerError("high-tag-number form is not supported")
    offset += 1
    if offset >= len(data):
        raise _DerError("truncated length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise _DerError("unsupported length form")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise _DerError("truncated value")
    return tag, data[offset:end], end, data[start:end]


def _read_children(data: bytes) -> List[Tuple[int, bytes, bytes]]:
    items: List[Tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, value, pos, raw = _read_tlv(data, pos)
        items.append((tag, value, raw))
    return items


def _decode_oid(value: bytes) -> str:
    if not value:
        raise _DerError("empty OID")
    first = value[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    current = 0
    in_progress = False
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        in_progress = True
        if not byte & 0x80:
            parts.append(current)
            current = 0
            in_progress = False
    if in_progress:
        raise _DerError("truncated OID")
    return ".".join(str(part) for part in parts)


def _decode_string(tag: int, value: bytes) -> str:
    if tag == 0x1E:
        return value.decode("utf-16-be", errors="replace")
    if tag == 0x0C:
        return value.decode("utf-8", errors="replace")
    return value.decode("latin-1", errors="replace")


def _parse_name(tlv: Tuple[int, bytes, bytes]
                ) -> Tuple[List[Tuple[str, str]], str, bytes]:
    tag, body, raw = tlv
    if tag != 0x30:
        raise _DerError("name is not a sequence")
    attrs: List[Tuple[str, str]] = []
    groups: List[str] = []
    for rdn_tag, rdn_body, _rdn_raw in _read_children(body):
        if rdn_tag != 0x31:
            continue
        group: List[str] = []
        for atv_tag, atv_body, _atv_raw in _read_children(rdn_body):
            if atv_tag != 0x30:
                continue
            parts = _read_children(atv_body)
            if len(parts) < 2 or parts[0][0] != 0x06:
                continue
            oid = _decode_oid(parts[0][1])
            value = _decode_string(parts[1][0], parts[1][1]).strip()
            short = _NAME_OIDS.get(oid, oid)
            group.append(f"{short}={value}")
            attrs.append((oid, value))
        if group:
            groups.append("+".join(group))
    return attrs, ", ".join(groups), raw


def _parse_time(tag: int, value: bytes) -> float:
    text = value.decode("ascii", errors="replace").strip()
    if tag == 0x17:
        match = re.match(
            r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?$", text)
        if not match:
            raise _DerError("invalid UTCTime")
        yy = int(match.group(1))
        year = 2000 + yy if yy < 50 else 1900 + yy
    elif tag == 0x18:
        match = re.match(
            r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?$", text)
        if not match:
            raise _DerError("invalid GeneralizedTime")
        year = int(match.group(1))
    else:
        raise _DerError("unsupported time tag")
    month = int(match.group(2))
    day = int(match.group(3))
    hour = int(match.group(4))
    minute = int(match.group(5))
    second = int(match.group(6) or 0)
    return float(calendar.timegm(
        (year, month, day, hour, minute, second, 0, 0, 0)))


def _iso_time(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _parse_san(value: bytes) -> Tuple[List[str], List[str]]:
    dns_names: List[str] = []
    ip_names: List[str] = []
    try:
        tag, body, _end, _raw = _read_tlv(value, 0)
    except _DerError:
        return dns_names, ip_names
    if tag != 0x30:
        return dns_names, ip_names
    for gn_tag, gn_value, _gn_raw in _read_children(body):
        if gn_tag == 0x82:
            name = gn_value.decode("ascii", errors="replace").strip().lower()
            name = name.rstrip(".")
            if name and name not in dns_names:
                dns_names.append(name)
        elif gn_tag == 0x87:
            try:
                ip_text = str(ipaddress.ip_address(gn_value))
            except ValueError:
                continue
            if ip_text not in ip_names:
                ip_names.append(ip_text)
    return dns_names, ip_names


def _parse_extensions(tlv: Tuple[int, bytes, bytes]) -> Dict[str, bytes]:
    tag, body, _raw = tlv
    if tag != 0xA3:
        return {}
    inner = _read_children(body)
    if not inner or inner[0][0] != 0x30:
        return {}
    result: Dict[str, bytes] = {}
    for ext_tag, ext_body, _ext_raw in _read_children(inner[0][1]):
        if ext_tag != 0x30:
            continue
        parts = _read_children(ext_body)
        if not parts or parts[0][0] != 0x06:
            continue
        oid = _decode_oid(parts[0][1])
        octet = next((part[1] for part in parts[1:] if part[0] == 0x04),
                     None)
        if octet is not None:
            result[oid] = octet
    return result


def _parse_certificate_der(der: bytes) -> Optional[Dict[str, Any]]:
    if not isinstance(der, (bytes, bytearray)) or not der:
        return None
    raw_der = bytes(der)
    try:
        tag, cert_body, end, _raw = _read_tlv(raw_der, 0)
        if tag != 0x30 or end != len(raw_der):
            return None
        cert_items = _read_children(cert_body)
        if len(cert_items) < 3:
            return None
        tbs_tag, tbs_body, _tbs_raw = cert_items[0]
        if tbs_tag != 0x30:
            return None
        items = _read_children(tbs_body)
        index = 1 if items and items[0][0] == 0xA0 else 0
        if len(items) < index + 5:
            return None
        serial_tlv = items[index]
        if serial_tlv[0] != 0x02:
            return None
        serial = int.from_bytes(serial_tlv[1], "big")
        index += 1
        index += 1  # signature AlgorithmIdentifier
        issuer_tlv = items[index]
        index += 1
        validity_tlv = items[index]
        index += 1
        subject_tlv = items[index]
        index += 1
        if issuer_tlv[0] != 0x30 or validity_tlv[0] != 0x30 \
                or subject_tlv[0] != 0x30:
            return None
        _issuer_attrs, issuer_text, issuer_raw = _parse_name(issuer_tlv)
        subject_attrs, subject_text, subject_raw = _parse_name(subject_tlv)
        validity_items = _read_children(validity_tlv[1])
        if len(validity_items) < 2:
            return None
        not_before = _parse_time(validity_items[0][0], validity_items[0][1])
        not_after = _parse_time(validity_items[1][0], validity_items[1][1])
        san_dns: List[str] = []
        san_ip: List[str] = []
        for item in items[index + 1:]:
            if item[0] != 0xA3:
                continue
            extensions = _parse_extensions(item)
            if _SAN_OID in extensions:
                san_dns, san_ip = _parse_san(extensions[_SAN_OID])
            break
        subject_cn = next(
            (value for oid, value in subject_attrs if oid == "2.5.4.3"), "")
        issuer_cn = next(
            (value for oid, value in _issuer_attrs if oid == "2.5.4.3"), "")
        return {
            "subject": subject_text,
            "issuer": issuer_text,
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "serial": format(serial, "X"),
            "sha256": hashlib.sha256(raw_der).hexdigest(),
            "not_before": _iso_time(not_before),
            "not_after": _iso_time(not_after),
            "san_dns": san_dns,
            "san_ip": san_ip,
            "self_signed": issuer_raw == subject_raw,
            "_not_before_ts": not_before,
            "_not_after_ts": not_after,
        }
    except (_DerError, ValueError, IndexError):
        return None


def parse_certificate(der: bytes) -> Optional[Dict[str, Any]]:
    """Parse an X.509 DER certificate into public fields (or None)."""
    parsed = _parse_certificate_der(der)
    if parsed is None:
        return None
    return {key: value for key, value in parsed.items()
            if not key.startswith("_")}


def _normalize_host(host: Any) -> str:
    text = str(host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.rstrip(".").lower()


def _dns_pattern_matches(pattern: Any, host: str) -> bool:
    clean = _normalize_host(pattern)
    if not clean or not host:
        return False
    if clean == host:
        return True
    if not clean.startswith("*."):
        return False
    suffix = clean[2:]
    if not suffix or "*" in suffix:
        return False
    if not host.endswith("." + suffix):
        return False
    left = host[:-(len(suffix) + 1)]
    return bool(left) and "." not in left


def hostname_matches(hostname: Any, san_dns: Iterable[str],
                     san_ip: Iterable[str], common_name: Any = "") -> bool:
    """Check an expected hostname or IP against SAN entries (CN fallback)."""
    expected = _normalize_host(hostname)
    if not expected:
        return False
    try:
        address = ipaddress.ip_address(expected)
    except ValueError:
        address = None
    if address is not None:
        for item in san_ip or []:
            try:
                if ipaddress.ip_address(str(item)) == address:
                    return True
            except ValueError:
                continue
        return False
    dns_names = [_normalize_host(item) for item in (san_dns or [])
                 if _normalize_host(item)]
    if not dns_names and common_name:
        dns_names = [_normalize_host(common_name)]
    return any(_dns_pattern_matches(name, expected) for name in dns_names)


def _certificate_names(certificate: Dict[str, Any]) -> str:
    names = [f"DNS:{item}" for item in certificate.get("san_dns") or []]
    names += [f"IP:{item}" for item in certificate.get("san_ip") or []]
    if not names and certificate.get("subject_cn"):
        names.append(f"CN:{certificate.get('subject_cn')}")
    return ", ".join(str(item) for item in names) or "none"


def inspect_certificate(der: bytes, *, expected_host: Any = "",
                        now: Optional[float] = None
                        ) -> Optional[Dict[str, Any]]:
    """Parse a DER certificate and add expiry/hostname check fields."""
    parsed = _parse_certificate_der(der)
    if parsed is None:
        return None
    moment = time.time() if now is None else float(now)
    certificate = {key: value for key, value in parsed.items()
                   if not key.startswith("_")}
    not_after = float(parsed["_not_after_ts"])
    certificate["expired"] = moment > not_after
    certificate["days_until_expiry"] = int((not_after - moment) // 86400)
    host = _normalize_host(expected_host)
    certificate["hostname"] = host
    certificate["hostname_matches"] = (
        hostname_matches(host, certificate.get("san_dns") or [],
                         certificate.get("san_ip") or [],
                         certificate.get("subject_cn") or "")
        if host else None)
    return certificate


def canonical_weak_protocol(version: Any) -> str:
    """Return a canonical weak protocol name, or '' for modern/unknown."""
    key = str(version or "").strip().lower().replace(" ", "")
    if key in ("sslv2", "ssl2"):
        return "SSLv2"
    if key in ("sslv3", "ssl3"):
        return "SSLv3"
    if key in ("tlsv1", "tlsv1.0", "tls1", "tls1.0", "tlsv1_0"):
        return "TLSv1.0"
    if key in ("tlsv1.1", "tls1.1", "tlsv1_1"):
        return "TLSv1.1"
    return ""


def build_checks(certificate: Optional[Dict[str, Any]], *,
                 weak_protocols: Iterable[str] = (),
                 negotiated: str = ""
                 ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Build TLS check rows and issue rows from inspected TLS data."""
    checks: List[Dict[str, Any]] = []
    if isinstance(certificate, dict) and certificate:
        expired = bool(certificate.get("expired"))
        not_after = certificate.get("not_after") or "-"
        if expired:
            expired_detail = f"Certificate expired at {not_after}."
        else:
            days = certificate.get("days_until_expiry")
            suffix = f" ({days} day(s) remaining)" if days is not None else ""
            expired_detail = f"Certificate is valid until {not_after}{suffix}."
        checks.append({
            "id": "expired",
            "label": "Certificate expiry",
            "status": "issue" if expired else "ok",
            "detail": expired_detail,
        })
        self_signed = bool(certificate.get("self_signed"))
        subject = certificate.get("subject") or "-"
        issuer = certificate.get("issuer") or "-"
        if self_signed:
            self_detail = (f"Certificate subject and issuer are both "
                           f"{subject}; it is self-signed.")
        else:
            self_detail = (f"Certificate issuer {issuer} differs from the "
                           f"subject {subject} (self-signed check only).")
        checks.append({
            "id": "self-signed",
            "label": "Self-signed certificate",
            "status": "issue" if self_signed else "ok",
            "detail": self_detail,
        })
        host = certificate.get("hostname") or ""
        matched = certificate.get("hostname_matches")
        names = _certificate_names(certificate)
        if matched is None:
            host_status = "unknown"
            host_detail = "No expected hostname was available for comparison."
        elif matched:
            host_status = "ok"
            host_detail = (f"Certificate names ({names}) match {host}."
                           if names != "none"
                           else f"Certificate names match {host}.")
        else:
            host_status = "issue"
            host_detail = (f"Certificate names ({names}) do not match "
                           f"{host}.")
        checks.append({
            "id": "hostname",
            "label": "Certificate hostname match",
            "status": host_status,
            "detail": host_detail,
        })
    else:
        missing = "No TLS certificate was presented by the service."
        for check_id, label in (
                ("expired", "Certificate expiry"),
                ("self-signed", "Self-signed certificate"),
                ("hostname", "Certificate hostname match")):
            checks.append({
                "id": check_id,
                "label": label,
                "status": "unknown",
                "detail": missing,
            })
    weak: List[str] = []
    for item in list(weak_protocols or []) + [negotiated]:
        canonical = canonical_weak_protocol(item)
        if canonical and canonical not in weak:
            weak.append(canonical)
    if weak:
        checks.append({
            "id": "weak-protocol",
            "label": "Weak TLS protocol support",
            "status": "issue",
            "detail": ("Server accepted weak TLS protocol(s): "
                       + ", ".join(weak) + "."),
        })
    else:
        checks.append({
            "id": "weak-protocol",
            "label": "Weak TLS protocol support",
            "status": "ok",
            "detail": (f"Negotiated {negotiated or 'TLS'}; no TLS 1.0/1.1 "
                       "support was observed."),
        })
    issues: List[Dict[str, Any]] = []
    for check in checks:
        if check["status"] != "issue":
            continue
        meta = _TLS_ISSUE_META.get(check["id"])
        if meta is None:
            continue
        issues.append({
            "rule": meta["rule"],
            "title": meta["title"],
            "detail": check["detail"],
            "confidence": CONFIDENCE_HIGH,
            "check": check["id"],
        })
    return checks, issues


def finalize_tls(tls: Dict[str, Any],
                 certificate: Optional[Dict[str, Any]] = None,
                 weak_protocols: Iterable[str] = ()) -> Dict[str, Any]:
    """Return a TLS dict enriched with certificate, weak protocols, checks."""
    result = dict(tls or {})
    if certificate is not None:
        result["certificate"] = dict(certificate)
    else:
        existing = result.get("certificate")
        certificate = existing if isinstance(existing, dict) else None
    weak: List[str] = []
    for item in list(weak_protocols or []) + [result.get("version") or ""]:
        canonical = canonical_weak_protocol(item)
        if canonical and canonical not in weak:
            weak.append(canonical)
    result["weak_protocols"] = weak
    checks, issues = build_checks(
        certificate, weak_protocols=weak,
        negotiated=str(result.get("version") or ""))
    result["checks"] = checks
    result["issues"] = issues
    return result


def certificate_summary(certificate: Any) -> str:
    """One-line certificate description for text reports."""
    if not isinstance(certificate, dict) or not certificate:
        return ""
    parts: List[str] = []
    if certificate.get("subject"):
        parts.append(f"subject={certificate['subject']}")
    if certificate.get("issuer"):
        parts.append(f"issuer={certificate['issuer']}")
    if certificate.get("not_before") or certificate.get("not_after"):
        parts.append(f"valid={certificate.get('not_before') or '-'}.."
                     f"{certificate.get('not_after') or '-'}")
    if certificate.get("san_dns"):
        parts.append("SAN DNS=" + ", ".join(
            str(item) for item in certificate["san_dns"]))
    if certificate.get("san_ip"):
        parts.append("SAN IP=" + ", ".join(
            str(item) for item in certificate["san_ip"]))
    if certificate.get("serial"):
        parts.append(f"serial={certificate['serial']}")
    if certificate.get("self_signed") is not None:
        parts.append("self_signed="
                     + ("yes" if certificate["self_signed"] else "no"))
    if certificate.get("expired") is not None:
        parts.append("expired="
                     + ("yes" if certificate["expired"] else "no"))
    host = certificate.get("hostname")
    if host:
        matched = certificate.get("hostname_matches")
        status = ("match" if matched else "mismatch"
                  if matched is False else "unknown")
        parts.append(f"hostname={host} ({status})")
    return "; ".join(parts)


def check_summary(check: Any) -> str:
    """One-line TLS check description for text reports."""
    if not isinstance(check, dict):
        return ""
    return (f"{check.get('id') or 'check'}: "
            f"{check.get('status') or 'unknown'} - "
            f"{check.get('detail') or ''}")
