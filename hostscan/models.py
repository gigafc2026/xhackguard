"""Data models for the external host scanner (stage 1)."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

CONFIDENCE_HIGH = "high"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_LOW = "low"
CONFIDENCE_NONE = "none"
CONFIDENCE_LEVELS = (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_LOW)
CONFIDENCE_ORDER = {
    CONFIDENCE_LOW: 0,
    CONFIDENCE_MEDIUM: 1,
    CONFIDENCE_HIGH: 3,
}
REPORT_FORMAT = "hostscan-report/1"
TOOL_NAME = "XHackGuard Host Scan"


def iso_utc(stamp: float) -> str:
    """UTC timestamp in a stable, readable form."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))


@dataclass
class ServiceInfo:
    """One service guess with honest confidence labels.

    ``confidence`` describes how sure the service identity is.
    ``version_confidence`` describes how sure the product/version is.
    """

    name: str
    product: str = ""
    version: str = ""
    confidence: str = CONFIDENCE_LOW
    version_confidence: str = CONFIDENCE_NONE
    reason: str = ""
    evidence: str = ""
    tls: Dict[str, Any] = field(default_factory=dict)
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def software(self) -> str:
        return " ".join(part for part in (self.product, self.version) if part)

    @property
    def label(self) -> str:
        return " ".join(part for part in (self.name or "unknown", self.software) if part)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["software"] = self.software
        data["label"] = self.label
        return data


@dataclass
class CveMatch:
    """One CVE that matched a detected product/version."""

    cve_id: str
    description: str = ""
    confidence: str = CONFIDENCE_MEDIUM
    confidence_reasons: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    cvss_severity: str = ""
    cvss_vector: str = ""
    cvss_version: str = ""
    cwes: List[str] = field(default_factory=list)
    match_sources: List[str] = field(default_factory=list)
    matched_entry: Dict[str, Any] = field(default_factory=dict)
    vendor_advisories: List[Dict[str, Any]] = field(default_factory=list)
    references: List[Dict[str, Any]] = field(default_factory=list)
    nvd_url: str = ""
    kev: Optional[Dict[str, Any]] = None
    epss: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CveAssessment:
    """CVE matching result for one detected service."""

    checked: bool = False
    product: str = ""
    display_product: str = ""
    version: str = ""
    reason: str = ""
    sources: List[str] = field(default_factory=list)
    matches: List[CveMatch] = field(default_factory=list)

    def by_confidence(self) -> Dict[str, int]:
        counts = {level: 0 for level in CONFIDENCE_LEVELS}
        for match in self.matches:
            level = match.confidence
            if level not in counts:
                level = CONFIDENCE_LOW
            counts[level] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["counts"] = {
            "total": len(self.matches),
            "by_confidence": self.by_confidence(),
            "kev": sum(1 for match in self.matches if match.kev),
            "epss": sum(1 for match in self.matches if match.epss),
        }
        return data


@dataclass
class PortResult:
    ip: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: Optional[ServiceInfo] = None
    cve: Optional[CveAssessment] = None

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service.to_dict() if self.service else None,
        }
        if self.cve is not None:
            data["cve"] = self.cve.to_dict()
        return data


@dataclass
class HostResult:
    target: str
    host: str
    ip: str
    ports: List[PortResult] = field(default_factory=list)
    closed: int = 0
    filtered: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def open_count(self) -> int:
        return len(self.ports)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "host": self.host,
            "ip": self.ip,
            "counts": {
                "open": len(self.ports),
                "closed": self.closed,
                "filtered": self.filtered,
            },
            "ports": [port.to_dict() for port in self.ports],
            "errors": list(self.errors),
        }


@dataclass
class HostScanReport:
    target: str
    scope_summary: str = ""
    scope_rules: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    rate: float = 0.0
    jitter: float = 0.0
    timeout: float = 0.0
    workers: int = 1
    max_hosts: int = 0
    connections: int = 0
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    hosts: List[HostResult] = field(default_factory=list)
    skipped_hosts: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    cve_summary: Optional[Dict[str, Any]] = None
    entry_paths: Optional[List[Dict[str, Any]]] = None
    entry_summary: Optional[Dict[str, Any]] = None
    baseline: Optional[Dict[str, Any]] = None

    @property
    def open_ports(self) -> int:
        return sum(len(host.ports) for host in self.hosts)

    @property
    def ports_scanned(self) -> int:
        return sum(len(host.ports) + host.closed + host.filtered
                   for host in self.hosts)

    def confidence_counts(self) -> Dict[str, int]:
        counts = {level: 0 for level in CONFIDENCE_LEVELS}
        for host in self.hosts:
            for port in host.ports:
                if port.service is None:
                    continue
                level = port.service.confidence
                if level not in counts:
                    level = CONFIDENCE_LOW
                counts[level] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        finish = self.finished_at or time.time()
        counts = self.confidence_counts()
        payload = {
            "tool": TOOL_NAME,
            "format": REPORT_FORMAT,
            "target": self.target,
            "generated_at": iso_utc(finish),
            "duration": round(max(0.0, finish - self.started_at), 3),
            "scope": {
                "summary": self.scope_summary,
                "rules": list(self.scope_rules),
            },
            "settings": {
                "ports": list(self.ports),
                "rate": self.rate,
                "jitter": self.jitter,
                "timeout": self.timeout,
                "workers": self.workers,
                "max_hosts": self.max_hosts,
            },
            "totals": {
                "hosts": len(self.hosts),
                "hosts_with_open_ports": sum(1 for host in self.hosts if host.ports),
                "ports_scanned": self.ports_scanned,
                "connections": self.connections,
                "open_ports": self.open_ports,
                "confidence": {level: counts.get(level, 0)
                               for level in CONFIDENCE_LEVELS},
            },
            "hosts": [host.to_dict() for host in self.hosts],
            "skipped_hosts": list(self.skipped_hosts),
            "notes": list(self.notes),
        }
        if self.cve_summary is not None:
            payload["cve"] = self.cve_summary
        if self.entry_paths is not None:
            payload["entry_paths"] = self.entry_paths
        if self.entry_summary is not None:
            payload["entry_summary"] = self.entry_summary
        if self.baseline is not None:
            payload["baseline"] = self.baseline
        return payload
