"""
XHackGuard - PoC API
====================

Active verification is a second plugin family: instead of reading files, a
:class:`PocPlugin` receives an HTTP client, a list of discovered endpoints and
an artifact folder, and proves or disproves an issue against a *running*
target.

A PoC never needs to be destructive. The default contract is: GET/HEAD/OPTIONS
only, bounded request count, evidence recorded, and every claim labelled with a
status so the report never pretends a lead is a proof.

Soft-404 reference
------------------
The engine probes one missing path per run and stores its signature in the
config. ``ctx.is_soft(response)`` tells a module whether a response is
indistinguishable from "this path does not exist", which is the difference
between a real finding and a 200-for-everything server.
"""

from __future__ import annotations

import abc
import dataclasses
import hashlib
import re
from enum import Enum
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from .http_client import BudgetExceeded, HttpClient, HttpResult
from .plugin_api import Severity

MAX_EVIDENCE = 4000

RETEST_NEW = "baru"
RETEST_EXISTING = "masih ada"
RETEST_RESOLVED = "hilang"


class Status(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    OBSERVED = "observed"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"confirmed": 3, "likely": 2, "observed": 1, "info": 0}[self.value]


@dataclasses.dataclass
class PocFinding:
    title: str
    severity: Severity = Severity.MEDIUM
    status: Status = Status.LIKELY
    confidence: str = "medium"
    category: str = "poc"
    url: str = ""
    param: str = ""
    method: str = "GET"
    evidence: str = ""
    request: str = ""
    response: str = ""
    curl: str = ""
    retest: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp: str = ""
    plugin_id: str = ""
    artifacts: List[str] = dataclasses.field(default_factory=list)
    tags: List[str] = dataclasses.field(default_factory=list)
    references: List[str] = dataclasses.field(default_factory=list)
    extra: Dict[str, str] = dataclasses.field(default_factory=dict)

    def fingerprint(self) -> str:
        extra = self.extra if isinstance(self.extra, dict) else {}
        if extra.get("follow_of"):
            base = (f"{self.plugin_id}|follow|{self.url}|{self.param}"
                    f"|{extra.get('follow_of') or ''}"
                    f"|{extra.get('follow_action') or ''}"
                    f"|{extra.get('follow_value') or ''}")
        else:
            base = f"{self.plugin_id}|{self.title}|{self.url}|{self.param}"
        return hashlib.sha1(base.encode()).hexdigest()[:16]

    def fingerprints(self) -> set:
        """Every fingerprint this finding answers for, including merged ones."""
        out = {self.fingerprint()}
        extra = self.extra if isinstance(self.extra, dict) else {}
        merged = extra.get("merged_fingerprints")
        if isinstance(merged, (list, tuple, set)):
            out.update(str(item) for item in merged if item)
        return out

    def location(self) -> str:
        return f"{self.method} {self.url}" + (f" [{self.param}]" if self.param else "")

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        d["status"] = self.status.value
        return d


def finding_fingerprints(finding) -> set:
    """Fingerprints that identify a finding, including merged aliases."""
    method = getattr(finding, "fingerprints", None)
    if callable(method):
        return set(method())
    out = {finding.fingerprint()}
    extra = getattr(finding, "extra", None)
    if isinstance(extra, dict):
        merged = extra.get("merged_fingerprints")
        if isinstance(merged, (list, tuple, set)):
            out.update(str(item) for item in merged if item)
    return out


class PocContext:
    def __init__(self, target: str, http: HttpClient, config: Dict[str, object],
                 *, artifacts_dir: Optional[Path] = None,
                 on_log: Optional[Callable[[str], None]] = None,
                 plugin_id: str = ""):
        self.target = target
        self.http = http
        self.config = config
        self.artifacts_dir = artifacts_dir
        self.plugin_id = plugin_id
        self._on_log = on_log
        self._findings: List[PocFinding] = []
        self._artifacts: List[str] = []

    # -- logging ----------------------------------------------------------- #
    def log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(str(msg))

    # -- findings ---------------------------------------------------------- #
    def report(self, finding: PocFinding) -> PocFinding:
        finding.plugin_id = finding.plugin_id or self.plugin_id
        finding.artifacts = list(dict.fromkeys(finding.artifacts + self._artifacts))
        self._artifacts.clear()
        self._findings.append(finding)
        return finding

    def emit(self, **kwargs) -> PocFinding:
        return self.report(PocFinding(**kwargs))

    def findings(self) -> List[PocFinding]:
        return list(self._findings)

    # -- artifacts --------------------------------------------------------- #
    def artifact(self, name: str, content: str, executable: bool = False) -> str:
        if not self.artifacts_dir:
            return ""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "artifact"
        folder = self.artifacts_dir / (self.plugin_id or "poc")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / safe
        path.write_text(content, encoding="utf-8", newline="\n")
        if executable:
            try:
                path.chmod(0o755)
            except OSError:
                pass
        rel = str(path.relative_to(self.artifacts_dir.parent)).replace("\\", "/")
        self._artifacts.append(rel)
        return rel

    # -- requests ---------------------------------------------------------- #
    def get(self, url: str, **kw) -> Optional[HttpResult]:
        try:
            res = self.http.get(url, **kw)
        except BudgetExceeded:
            raise
        if res.error and not res.blocked:
            self.log(f"request failed: {url} ({res.error})")
        return res

    # -- soft 404 ---------------------------------------------------------- #
    def soft(self):
        """Signature of a known-missing path, or None when not probed."""
        return self.config.get("_soft404")

    def is_soft(self, result, threshold: float = 0.92) -> bool:
        """True when the response looks like the missing-path reference."""
        from .response_sig import is_soft
        return is_soft(self.soft(), result, threshold)

    # -- endpoint helpers -------------------------------------------------- #
    def endpoints(self) -> List:
        return self.config.get("_endpoints", [])  # type: ignore[return-value]

    def pick(self, kind: str, limit: int = 0) -> List[tuple]:
        from .poc_util import pick_params
        cap = limit or int(self.config.get("max_params", 10) or 10)
        return pick_params(self.endpoints(), self.target, kind, cap)

    def url_with(self, url: str, param: str, value: str) -> str:
        from .poc_util import replace_param
        return replace_param(url, param, value)

    def origin(self) -> str:
        parts = urlsplit(self.target)
        return f"{parts.scheme}://{parts.netloc}"

    # -- evidence ---------------------------------------------------------- #
    def evidence_block(self, req: HttpResult, res: Optional[HttpResult],
                       limit: int = MAX_EVIDENCE) -> str:
        from .poc_util import redact_headers
        lines = [f"{req.method} {req.url}"]
        for key, value in redact_headers(req.headers).items():
            lines.append(f"{key}: {value}")
        if req.body:
            lines.append("")
            lines.append(req.body.decode("utf-8", "replace")[:1000])
        lines.append("")
        lines.append("--- response ---")
        if res is None:
            lines.append("(no response)")
        else:
            flags = " [cached]" if res.cached else (" [blocked]" if res.blocked else "")
            lines.append(f"HTTP {res.status} {res.reason}  "
                         f"({res.elapsed * 1000:.0f} ms){flags}")
            for key, value in list(redact_headers(res.headers).items())[:20]:
                lines.append(f"{key}: {value}")
            lines.append("")
            lines.append(" ".join(res.text.split())[:1200])
        return "\n".join(lines)[:limit]

    def curl(self, method: str, url: str,
             headers: Optional[Dict[str, str]] = None,
             data: str = "") -> str:
        parts = ["curl -sk -i", f"-X {method}", f"'{url}'"]
        for key, value in (headers or {}).items():
            parts.append(f"-H '{key}: {value}'")
        if data:
            parts.append(f"--data '{data}'")
        return " ".join(parts)


class PocPlugin(abc.ABC):
    id: str = ""
    name: str = ""
    description: str = ""
    version: str = "1.0.0"
    author: str = "XHackGuard"
    order: int = 100
    enabled_by_default: bool = True
    needs: Sequence[str] = ()
    min_budget: int = 0
    references: Sequence[str] = ()

    def available(self) -> tuple:
        return True, ""

    def setup(self, ctx: PocContext) -> None:
        pass

    @abc.abstractmethod
    def run(self, ctx: PocContext) -> None:
        ...

    def teardown(self, ctx: PocContext) -> None:
        pass

    def __repr__(self) -> str:
        return f"<PocPlugin {self.id}>"


@dataclasses.dataclass
class PocResult:
    plugin_id: str
    plugin_name: str
    ok: bool = True
    error: str = ""
    duration: float = 0.0
    requests: int = 0
    findings: List[PocFinding] = dataclasses.field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "plugin_id": self.plugin_id,
            "plugin_name": self.plugin_name,
            "ok": self.ok,
            "error": self.error,
            "note": self.note,
            "duration": round(self.duration, 3),
            "requests": self.requests,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclasses.dataclass
class PocReport:
    target: str
    started_at: float = dataclasses.field(default_factory=__import__("time").time)
    finished_at: float = 0.0
    requests: int = 0
    blocked: int = 0
    cached: int = 0
    retried: int = 0
    endpoints: int = 0
    mapped: int = 0
    artifacts_dir: str = ""
    profile: str = ""
    scan_report: str = ""
    login: str = ""
    login_b: str = ""
    login_source: str = ""
    resumed: bool = False
    skipped: List[str] = dataclasses.field(default_factory=list)
    results: List[PocResult] = dataclasses.field(default_factory=list)
    resolved: List[PocFinding] = dataclasses.field(default_factory=list)
    dry_run: bool = False
    planned_requests: List[dict] = dataclasses.field(default_factory=list)
    app_version: str = "1.1.0"

    @property
    def findings(self) -> List[PocFinding]:
        out: List[PocFinding] = []
        for result in self.results:
            out.extend(result.findings)
        return out

    def counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def status_counts(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for finding in self.findings:
            counts[finding.status.value] += 1
        return counts

    def sorted_findings(self) -> List[PocFinding]:
        ordered = sorted(self.findings, key=lambda f: (
            -f.status.rank, -f.severity.rank, f.url, f.param))
        children: Dict[str, List[PocFinding]] = {}
        roots: List[PocFinding] = []
        for finding in ordered:
            extra = finding.extra if isinstance(finding.extra, dict) else {}
            parent = str(extra.get("follow_of") or "")
            if parent:
                children.setdefault(parent, []).append(finding)
            else:
                roots.append(finding)
        out: List[PocFinding] = []
        placed = set()
        for finding in roots:
            out.append(finding)
            placed.add(id(finding))
            for child in children.get(finding.fingerprint(), []):
                out.append(child)
                placed.add(id(child))
        for finding in ordered:
            if id(finding) not in placed:
                out.append(finding)
        return out

    def retest_counts(self) -> Dict[str, int]:
        counts = {RETEST_NEW: 0, RETEST_EXISTING: 0, RETEST_RESOLVED: 0}
        for finding in self.findings:
            if finding.retest in counts:
                counts[finding.retest] += 1
        for finding in self.resolved:
            counts[RETEST_RESOLVED] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "app": "XHackGuard",
            "mode": "poc",
            "app_version": self.app_version,
            "target": self.target,
            "profile": self.profile,
            "scan_report": self.scan_report,
            "login": self.login,
            "login_b": self.login_b,
            "login_source": self.login_source,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "requests": self.requests,
            "blocked": self.blocked,
            "cached": self.cached,
            "retried": self.retried,
            "endpoints": self.endpoints,
            "mapped": self.mapped,
            "artifacts_dir": self.artifacts_dir,
            "resumed": self.resumed,
            "skipped": self.skipped,
            "dry_run": self.dry_run,
            "planned_requests": self.planned_requests,
            "counts": self.counts(),
            "status_counts": self.status_counts(),
            "retest": self.retest_counts(),
            "results": [r.to_dict() for r in self.results],
            "resolved": [f.to_dict() for f in self.resolved],
        }
