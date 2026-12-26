"""Baseline reports and finding exceptions for Host Scan flow.

Two read-only sources are supported:

* An old ``host-report.json`` (``hostscan-report/1``). Every Jalur Masuk
  finding in that report becomes an accepted baseline entry.
* An exception file. JSON: ``{"exceptions": [{"host", "ip", "port",
  "protocol", "rule", "cve", "reason"}]}`` or a list of objects. Text: one
  ``HOST PORT RULE [REASON...]`` line per exception; ``#`` starts a comment;
  ``*`` matches any host, port, protocol or rule.

Matching findings are marked accepted, moved out of Jalur Masuk and ignored
by ``fail-on``. SARIF keeps them as results with ``suppressions``.
"""

from __future__ import annotations

import copy
import json
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASELINE_NOTE = (
    "Accepted findings come from an old host-report.json or an exception "
    "file. They are marked accepted, excluded from Jalur Masuk and ignored "
    "by fail-on; the raw scan results are not changed."
)

_FINDING_KIND_EXPOSURE = "exposure"
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class BaselineError(ValueError):
    """A baseline report or exception file could not be loaded."""

    def __init__(self, message: str, *, field: str = "baseline"):
        super().__init__(message)
        self.field = field


@dataclass
class ExclusionEntry:
    """One accepted finding rule."""

    rule: str
    host: str = "*"
    ip: str = "*"
    port: Any = "*"
    protocol: str = "tcp"
    reason: str = ""
    source: str = "exceptions"
    source_file: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "rule": self.rule,
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
            "protocol": self.protocol,
            "reason": self.reason,
            "source": self.source,
        }
        if self.source_file:
            data["source_file"] = self.source_file
        return data


# --------------------------------------------------------------------------- #
# Finding identity and matching
# --------------------------------------------------------------------------- #
def normalize_rule(value: Any) -> str:
    """Return a stable identity for a CVE id or exposure rule key."""
    text = str(value or "").strip()
    if not text:
        return ""
    low = text.lower()
    for prefix in ("hostscan:exposure:", "exposure:"):
        if low.startswith(prefix):
            text = text[len(prefix):].strip()
            low = text.lower()
            break
    if low.startswith("cve-"):
        return text.upper()
    return low


def finding_rule_key(finding: Dict[str, Any]) -> str:
    """Rule identity for one Jalur Masuk finding."""
    cve_id = str(finding.get("cve_id") or "").strip()
    if cve_id:
        return normalize_rule(cve_id)
    return normalize_rule(finding.get("rule") or finding.get("title") or "")


def finding_title(finding: Dict[str, Any]) -> str:
    cve_id = str(finding.get("cve_id") or "").strip()
    if cve_id:
        return cve_id
    return str(finding.get("title") or finding.get("rule") or "Finding")


def endpoint_label(path: Dict[str, Any]) -> str:
    host = str(path.get("host") or path.get("ip") or "unknown").strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = path.get("port")
    protocol = str(path.get("protocol") or "tcp").strip().lower()
    return f"{host}:{port}/{protocol}"


def _finding_severity(finding: Dict[str, Any]) -> str:
    impact = finding.get("impact")
    if not isinstance(impact, dict):
        return ""
    severity = str(impact.get("cvss_severity") or "").strip().lower()
    if severity in _SEVERITY_ORDER:
        return severity
    try:
        score = float(impact.get("cvss_score"))
    except (TypeError, ValueError):
        return ""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return ""


def _port_value(value: Any, *, field: str, location: str) -> Any:
    if value is None or str(value).strip() in ("", "*"):
        return "*"
    if isinstance(value, bool):
        raise BaselineError(
            f"{location}: port must be a number from 1 to 65535 or '*'",
            field=field)
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise BaselineError(
            f"{location}: port must be a number from 1 to 65535 or '*'",
            field=field) from None
    if not 1 <= port <= 65535:
        raise BaselineError(
            f"{location}: port must be a number from 1 to 65535 or '*'",
            field=field)
    return port


def _protocol_value(value: Any, *, field: str, location: str) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return "tcp"
    if text not in ("tcp", "*"):
        raise BaselineError(
            f"{location}: protocol must be 'tcp' or '*'",
            field=field)
    return text


def exclusion_matches(entry: ExclusionEntry, path: Dict[str, Any],
                      finding: Dict[str, Any]) -> bool:
    """True when one exclusion entry covers a path finding."""
    rule = finding_rule_key(finding)
    if entry.rule not in ("*", rule):
        return False
    hosts = {
        str(path.get("host") or "").strip().lower(),
        str(path.get("ip") or "").strip().lower(),
    }
    hosts.discard("")
    if entry.host not in ("", "*") and entry.host.lower() not in hosts:
        return False
    if entry.ip not in ("", "*"):
        path_ip = str(path.get("ip") or "").strip().lower()
        if entry.ip.lower() != path_ip:
            return False
    if entry.port not in ("", "*"):
        try:
            port = int(path.get("port"))
        except (TypeError, ValueError):
            return False
        if entry.port != port:
            return False
    if entry.protocol not in ("", "*"):
        path_protocol = str(path.get("protocol") or "tcp").strip().lower()
        if entry.protocol != path_protocol:
            return False
    return True


# --------------------------------------------------------------------------- #
# Loading exception files and baseline reports
# --------------------------------------------------------------------------- #
def _read_text(path: Path, field: str, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise BaselineError(
            f"{label} cannot be read ({path}): {reason}", field=field) from None
    except UnicodeError as exc:
        raise BaselineError(
            f"{label} is not valid UTF-8 ({path}): {exc}", field=field) from None


def _entry_from_mapping(data: Dict[str, Any], *, field: str,
                        location: str, source: str, source_file: str,
                        default_reason: str) -> ExclusionEntry:
    if not isinstance(data, dict):
        raise BaselineError(
            f"{location}: each exception must be a JSON object",
            field=field)
    raw_rule = data.get("rule")
    if raw_rule in (None, ""):
        raw_rule = data.get("cve")
    rule_text = str(raw_rule or "").strip()
    if not rule_text:
        raise BaselineError(
            f"{location}: exception needs 'rule' or 'cve'",
            field=field)
    rule = "*" if rule_text == "*" else normalize_rule(rule_text)
    host = str(data.get("host") or "").strip() or "*"
    ip = str(data.get("ip") or "").strip() or "*"
    port = _port_value(data.get("port"), field=field,
                       location=f"{location} ({rule_text})")
    protocol = _protocol_value(data.get("protocol"), field=field,
                               location=f"{location} ({rule_text})")
    reason = " ".join(str(data.get("reason") or "").split())
    return ExclusionEntry(
        rule=rule, host=host, ip=ip, port=port, protocol=protocol,
        reason=reason or default_reason, source=source,
        source_file=source_file)


def parse_exceptions_text(text: str, *, source_file: str = "",
                          field: str = "exceptions") -> List[ExclusionEntry]:
    """Parse ``HOST PORT RULE [REASON...]`` exception lines."""
    entries: List[ExclusionEntry] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        location = f"{source_file or 'exceptions'}:{lineno}"
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError as exc:
            raise BaselineError(
                f"{location}: cannot parse line: {exc}", field=field) from None
        if len(tokens) < 3:
            raise BaselineError(
                f"{location}: expected HOST PORT RULE [REASON]",
                field=field)
        host = tokens[0].strip() or "*"
        port = _port_value(tokens[1], field=field, location=location)
        raw_rule = tokens[2].strip()
        if not raw_rule:
            raise BaselineError(
                f"{location}: expected HOST PORT RULE [REASON]",
                field=field)
        rule = "*" if raw_rule == "*" else normalize_rule(raw_rule)
        reason = " ".join(tokens[3:]).strip() or (
            f"Accepted exception from {source_file or 'exceptions file'}")
        entries.append(ExclusionEntry(
            rule=rule, host=host, port=port, protocol="tcp",
            reason=reason, source="exceptions", source_file=source_file))
    return entries


def load_exceptions(path: Any) -> List[ExclusionEntry]:
    """Load an exception file (JSON object/list or text lines)."""
    field = "exceptions"
    target = Path(path)
    source_file = str(target)
    text = _read_text(target, field, "Exceptions file")
    suffix = target.suffix.lower()
    parsed = None
    if text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (ValueError, UnicodeError) as exc:
            raise BaselineError(
                f"Exceptions file has invalid JSON ({source_file}): {exc}",
                field=field) from None
    elif suffix == ".json":
        try:
            parsed = json.loads(text)
        except (ValueError, UnicodeError) as exc:
            raise BaselineError(
                f"Exceptions file has invalid JSON ({source_file}): {exc}",
                field=field) from None
    if parsed is None:
        return parse_exceptions_text(text, source_file=source_file, field=field)

    if isinstance(parsed, dict):
        items = parsed.get("exceptions")
        if items is None:
            raise BaselineError(
                f"Exceptions file JSON needs an 'exceptions' list "
                f"({source_file})", field=field)
    elif isinstance(parsed, list):
        items = parsed
    else:
        raise BaselineError(
            f"Exceptions file JSON must be an object with 'exceptions' "
            f"or a list ({source_file})", field=field)
    if not isinstance(items, list):
        raise BaselineError(
            f"Exceptions file 'exceptions' must be a list ({source_file})",
            field=field)
    entries: List[ExclusionEntry] = []
    for index, item in enumerate(items, 1):
        entries.append(_entry_from_mapping(
            item, field=field,
            location=f"{source_file} exception #{index}",
            source="exceptions", source_file=source_file,
            default_reason=f"Accepted exception from {source_file}"))
    return entries


def load_baseline_report(path: Any) -> List[ExclusionEntry]:
    """Turn every Jalur Masuk finding in an old report into an entry."""
    field = "baseline"
    target = Path(path)
    source_file = str(target)
    text = _read_text(target, field, "Baseline report")
    try:
        data = json.loads(text)
    except (ValueError, UnicodeError) as exc:
        raise BaselineError(
            f"Baseline report has invalid JSON ({source_file}): {exc}",
            field=field) from None
    if not isinstance(data, dict):
        raise BaselineError(
            f"Baseline report root must be a JSON object ({source_file})",
            field=field)
    report_format = str(data.get("format") or "").strip()
    if report_format and report_format != "hostscan-report/1":
        raise BaselineError(
            f"Baseline report format must be hostscan-report/1, got "
            f"{report_format!r} ({source_file})", field=field)
    paths = data.get("entry_paths")
    if paths is None:
        raise BaselineError(
            "Baseline report has no entry_paths; use a host-report.json "
            f"that contains Jalur Masuk findings ({source_file})",
            field=field)
    if not isinstance(paths, list):
        raise BaselineError(
            f"Baseline report entry_paths must be a list ({source_file})",
            field=field)
    entries: List[ExclusionEntry] = []
    seen = set()
    for path in paths:
        if not isinstance(path, dict):
            continue
        host = str(path.get("host") or path.get("ip") or "").strip() or "*"
        port = _port_value(path.get("port"), field=field,
                           location=f"baseline report {source_file}")
        protocol = _protocol_value(path.get("protocol"), field=field,
                                   location=f"baseline report {source_file}")
        for finding in path.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            rule = finding_rule_key(finding)
            if not rule:
                continue
            key = (rule, host.lower(), str(port), protocol)
            if key in seen:
                continue
            seen.add(key)
            entries.append(ExclusionEntry(
                rule=rule, host=host, port=port, protocol=protocol,
                reason=f"Present in baseline report {source_file}",
                source="baseline", source_file=source_file))
    return entries


def load_baseline_sources(baseline_path: Any = "",
                          exceptions_path: Any = "") -> Tuple[
                              List[ExclusionEntry], List[Dict[str, Any]]]:
    """Load both sources and return (entries, source metadata)."""
    entries: List[ExclusionEntry] = []
    sources: List[Dict[str, Any]] = []
    if str(baseline_path or "").strip():
        items = load_baseline_report(baseline_path)
        entries.extend(items)
        sources.append({
            "type": "baseline_report", "path": str(baseline_path),
            "entries": len(items),
        })
    if str(exceptions_path or "").strip():
        items = load_exceptions(exceptions_path)
        entries.extend(items)
        sources.append({
            "type": "exceptions", "path": str(exceptions_path),
            "entries": len(items),
        })
    return entries, sources


# --------------------------------------------------------------------------- #
# Applying exclusions to Jalur Masuk cards
# --------------------------------------------------------------------------- #
def apply_exclusions(
    paths: Optional[List[Dict[str, Any]]],
    entries: Optional[List[ExclusionEntry]],
    sources: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Split Jalur Masuk cards into active paths and accepted findings.

    Accepted findings are marked, collected under ``baseline.accepted`` and
    removed from Jalur Masuk. Cards left without findings are dropped.
    """
    entry_list = list(entries or [])
    source_list = list(sources or [])
    if not entry_list and not source_list:
        return list(paths or []), None

    matched: set = set()
    accepted: List[Dict[str, Any]] = []
    active_paths: List[Dict[str, Any]] = []
    for path in paths or []:
        if not isinstance(path, dict):
            continue
        kept: List[Dict[str, Any]] = []
        for finding in path.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            match = None
            for index, entry in enumerate(entry_list):
                if exclusion_matches(entry, path, finding):
                    match = (index, entry)
                    break
            if match is None:
                kept.append(copy.deepcopy(finding))
                continue
            index, entry = match
            matched.add(index)
            accepted_finding = copy.deepcopy(finding)
            accepted_finding["accepted"] = True
            accepted_finding["suppression"] = {
                "kind": "external",
                "source": entry.source,
                "source_file": entry.source_file,
                "reason": entry.reason,
            }
            accepted.append({
                "endpoint": endpoint_label(path),
                "host": str(path.get("host") or ""),
                "ip": str(path.get("ip") or ""),
                "port": path.get("port"),
                "protocol": str(path.get("protocol") or "tcp"),
                "service": str(path.get("service") or ""),
                "kind": ("exposure"
                         if finding.get("kind") == _FINDING_KIND_EXPOSURE
                         else "cve"),
                "rule": finding_rule_key(finding),
                "cve_id": str(finding.get("cve_id") or ""),
                "title": finding_title(finding),
                "confidence": str(finding.get("confidence") or "low"),
                "severity": _finding_severity(finding),
                "entry_path_rank": path.get("rank"),
                "reason": entry.reason,
                "source": entry.source,
                "source_file": entry.source_file,
                "finding": accepted_finding,
            })
        if not kept:
            continue
        new_path = copy.deepcopy(path)
        new_path["findings"] = kept
        new_path["confidence"] = (
            kept[0].get("confidence") or new_path.get("confidence"))
        active_paths.append(new_path)

    for path_index, path in enumerate(active_paths, 1):
        path["rank"] = path_index
        for finding_index, finding in enumerate(path.get("findings") or [], 1):
            finding["rank"] = finding_index

    unmatched = [entry.to_dict() for index, entry in enumerate(entry_list)
                 if index not in matched]
    info = {
        "enabled": True,
        "note": BASELINE_NOTE,
        "sources": source_list,
        "entries": len(entry_list),
        "accepted_count": len(accepted),
        "accepted": accepted,
        "unmatched_count": len(unmatched),
        "unmatched": unmatched,
    }
    return active_paths, info
