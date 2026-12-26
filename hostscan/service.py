"""Shared host scan pipeline used by the CLI and the desktop GUI.

One implementation owns input validation, scope expansion, scanning, optional
CVE matching, Jalur Masuk entry paths, report building and report writing.
The CLI and the GUI only collect input and present events, so both paths
produce the same artifacts for the same options.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import report as report_writer
from .baseline import (
    BaselineError,
    apply_exclusions,
    load_baseline_sources,
)
from .diff import (
    diff_reports,
    load_report,
    write_html as write_diff_html,
    write_json as write_diff_json,
    write_markdown as write_diff_markdown,
    write_zip as write_diff_zip,
)
from .entrypath import build_entry_paths, summarize_entry_paths
from .models import CveAssessment, HostScanReport
from .scanner import (
    DEFAULT_JITTER,
    DEFAULT_PORTS,
    DEFAULT_RATE,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    MAX_WORKERS,
    HostScanner,
    PortSpecError,
    parse_ports,
)
from .scope import (
    MAX_HOSTS_DEFAULT,
    MAX_HOSTS_LIMIT,
    HostScope,
    HostScopeError,
    ScopeViolation,
    expand_target,
)

MIN_RATE = 0.01
MAX_RATE = 1000.0
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 60.0
MAX_JITTER = 5.0
DEFAULT_CVE_CACHE = "cve_cache"
DEFAULT_CVE_MAX_AGE_HOURS = 24.0
MIN_CVE_MAX_AGE_HOURS = 0.01
MAX_CVE_MAX_AGE_HOURS = 8760.0
FAIL_ON_LEVELS = report_writer.FAIL_ON_LEVELS
FAIL_ON_CHOICES = report_writer.FAIL_ON_CHOICES

TARGET_REQUIRED = (
    "Enter a target hostname, IP address, or CIDR range you own.")

NOTES = (
    "External view only: TCP connect scan and read-only protocol probes from "
    "this machine.",
    "No exploitation, authentication, brute force or state changes are "
    "performed.",
    "TLS certificates are inspected from the handshake (HTTPS, WinRM TLS, "
    "SMTP/POP3/IMAP STARTTLS, and PostgreSQL SSLRequest: expiry, self-signed, "
    "hostname match, weak protocol support); no trust chain verification or "
    "target change is performed.",
    "HTTP/HTTPS probes send one passive GET / request for the page title, "
    "redirect to HTTPS, security headers, cookie attributes, and version "
    "fingerprints; no login, form submit, or target change is performed.",
    "Service and version labels carry confidence levels; low means a "
    "standard-port hint only.",
)

CVE_NOTE = (
    "CVE matches are based on banner versions and external feeds "
    "(NVD, CISA KEV, FIRST EPSS, vendor advisories); they are not "
    "proof of exploitability. Verify distribution backports before "
    "acting."
)

# Event callback type: on_event(name, data) with one dict per event.
EventCallback = Callable[[str, Dict[str, Any]], None]


class ScanInputError(ValueError):
    """Bad user input or local setup problem, with a stable field name.

    ``field`` lets each frontend choose its own wording: the GUI shows
    ``str(exc)``, the CLI maps the field to the matching command-line flag.
    """

    def __init__(self, message: str, *, field: str = "",
                 detail: Optional[str] = None):
        super().__init__(message)
        self.field = field
        self.detail = message if detail is None else detail


@dataclass
class ScanOptions:
    target: str
    scope_file: str = ""
    ports: List[int] = field(default_factory=list)
    rate: float = DEFAULT_RATE
    jitter: float = DEFAULT_JITTER
    timeout: float = DEFAULT_TIMEOUT
    workers: int = DEFAULT_WORKERS
    max_hosts: int = MAX_HOSTS_DEFAULT
    out_dir: str = ""
    json_path: str = ""
    md_path: str = ""
    sarif_path: str = ""
    html_path: str = ""
    csv_path: str = ""
    zip_path: str = ""
    fail_on: str = ""
    baseline_report: str = ""
    exceptions_file: str = ""
    cve_enabled: bool = False
    cve_offline: bool = False
    cve_cache: str = DEFAULT_CVE_CACHE
    cve_max_age_hours: float = DEFAULT_CVE_MAX_AGE_HOURS
    base_dir: Optional[Path] = None


@dataclass
class ScanOutcome:
    report: HostScanReport
    out_dir: Path
    payload: Dict[str, Any]
    entry_paths: List[Dict[str, Any]]
    entry_summary: Dict[str, Any]
    cve_summary: Optional[Dict[str, Any]] = None
    cancelled: bool = False
    json_path: Optional[Path] = None
    md_path: Optional[Path] = None
    sarif_path: Optional[Path] = None
    html_path: Optional[Path] = None
    csv_path: Optional[Path] = None
    zip_path: Optional[Path] = None
    fail_on: str = ""
    threshold_exceeded: bool = False
    threshold_hits: int = 0


@dataclass
class DiffOutcome:
    data: Dict[str, Any]
    out_dir: Optional[Path] = None
    old_path: str = ""
    new_path: str = ""
    json_path: Optional[Path] = None
    md_path: Optional[Path] = None
    html_path: Optional[Path] = None
    zip_path: Optional[Path] = None


# --------------------------------------------------------------------------- #
# Input validation and path helpers
# --------------------------------------------------------------------------- #
def _parse_bounded(raw: Any, default, low: float, high: float, label: str,
                   field_name: str, *, integer: bool = False):
    text = str(raw if raw is not None else "").strip()
    if not text:
        return default
    try:
        value = int(text) if integer else float(text)
    except (TypeError, ValueError):
        noun = "an integer" if integer else "a number"
        raise ScanInputError(
            f"{label} must be {noun}", field=field_name,
            detail=f"must be {noun}") from None
    if not low <= value <= high:
        detail = f"must be between {low:g} and {high:g}"
        raise ScanInputError(
            f"{label} {detail}", field=field_name, detail=detail)
    return value


def parse_scan_options(
    *,
    target: str,
    scope_file: str = "",
    ports_spec: Any = "",
    rate: Any = None,
    jitter: Any = None,
    timeout: Any = None,
    workers: Any = None,
    max_hosts: Any = None,
    out_dir: str = "",
    json_path: Any = "",
    md_path: Any = "",
    sarif_path: Any = "",
    html_path: Any = "",
    csv_path: Any = "",
    zip_path: Any = "",
    fail_on: Any = "",
    baseline_report: Any = "",
    exceptions_file: Any = "",
    cve_enabled: bool = False,
    cve_offline: bool = False,
    cve_cache: Any = "",
    cve_max_age: Any = None,
    base_dir: Any = None,
) -> ScanOptions:
    """Validate raw text/CLI values and return normalized ScanOptions."""
    target_text = str(target or "").strip()
    if not target_text:
        raise ScanInputError(TARGET_REQUIRED, field="target")
    ports_raw = str(ports_spec if ports_spec is not None else "").strip()
    try:
        ports = parse_ports(ports_raw) if ports_raw else list(DEFAULT_PORTS)
    except PortSpecError as exc:
        raise ScanInputError(
            f"Ports: {exc}", field="ports", detail=str(exc)) from None

    rate_value = _parse_bounded(
        rate, DEFAULT_RATE, MIN_RATE, MAX_RATE, "Rate", "rate")
    jitter_value = _parse_bounded(
        jitter, DEFAULT_JITTER, 0.0, MAX_JITTER, "Jitter", "jitter")
    timeout_value = _parse_bounded(
        timeout, DEFAULT_TIMEOUT, MIN_TIMEOUT, MAX_TIMEOUT, "Timeout",
        "timeout")
    workers_value = _parse_bounded(
        workers, DEFAULT_WORKERS, 1, MAX_WORKERS, "Workers", "workers",
        integer=True)
    max_hosts_value = _parse_bounded(
        max_hosts, MAX_HOSTS_DEFAULT, 1, MAX_HOSTS_LIMIT, "Max hosts",
        "max_hosts", integer=True)
    cve_age_value = _parse_bounded(
        cve_max_age, DEFAULT_CVE_MAX_AGE_HOURS, MIN_CVE_MAX_AGE_HOURS,
        MAX_CVE_MAX_AGE_HOURS, "CVE max age", "cve_max_age")
    fail_raw = str(fail_on or "").strip().lower()
    if fail_raw in ("", "none"):
        fail_on_value = ""
    elif fail_raw in FAIL_ON_LEVELS:
        fail_on_value = fail_raw
    else:
        detail = "must be one of: none, " + ", ".join(FAIL_ON_LEVELS)
        raise ScanInputError(
            f"Fail on {detail}", field="fail_on", detail=detail) from None

    base = Path(base_dir).expanduser() if base_dir else None
    offline = bool(cve_offline)
    return ScanOptions(
        target=target_text,
        scope_file=str(scope_file or "").strip(),
        ports=ports,
        rate=rate_value,
        jitter=jitter_value,
        timeout=timeout_value,
        workers=workers_value,
        max_hosts=max_hosts_value,
        out_dir=str(out_dir or "").strip(),
        json_path=str(json_path or "").strip(),
        md_path=str(md_path or "").strip(),
        sarif_path=str(sarif_path or "").strip(),
        html_path=str(html_path or "").strip(),
        csv_path=str(csv_path or "").strip(),
        zip_path=str(zip_path or "").strip(),
        fail_on=fail_on_value,
        baseline_report=str(baseline_report or "").strip(),
        exceptions_file=str(exceptions_file or "").strip(),
        cve_enabled=bool(cve_enabled or offline),
        cve_offline=offline,
        cve_cache=str(cve_cache or "").strip() or DEFAULT_CVE_CACHE,
        cve_max_age_hours=cve_age_value,
        base_dir=base,
    )


def safe_folder_name(text: Any) -> str:
    cleaned = "".join(
        ch if (ch.isalnum() or ch in "._-") else "_" for ch in str(text or ""))
    return cleaned.strip("._")[:80] or "target"


def resolve_against(base_dir: Optional[Path], raw: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute() and base_dir is not None:
        path = Path(base_dir) / path
    return path


def resolve_out_dir(out_dir: Any, base_dir: Any, target: str, *,
                    now: Optional[float] = None) -> Path:
    """Return the artifact folder: the typed folder or host_out/<target>-<ts>."""
    raw = str(out_dir or "").strip()
    base = Path(base_dir).expanduser() if base_dir else None
    if raw:
        return resolve_against(base, raw)
    root = base if base is not None else Path(".")
    stamp = int(time.time() if now is None else now)
    return root / "host_out" / f"{safe_folder_name(target)}-{stamp}"


def format_endpoint(ip: str, port: int) -> str:
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


# --------------------------------------------------------------------------- #
# Scan and diff execution
# --------------------------------------------------------------------------- #
def execute_scan(
    options: ScanOptions,
    *,
    on_event: Optional[EventCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> ScanOutcome:
    """Run one external host scan and write host-report.json/.md/.html,
    host-inventory.csv and the host-report.zip bundle.

    Emits presentation-neutral events:
    ``target``, ``scope``, ``ports``, ``cve_setup``, ``open``, ``cancelled``.
    """
    def emit(name: str, **data: Any) -> None:
        if on_event is not None:
            try:
                on_event(name, data)
            except Exception:
                pass

    cancel_event = cancel_event or threading.Event()
    base_dir = options.base_dir
    target = str(options.target or "").strip()
    if not target:
        raise ScanInputError(TARGET_REQUIRED, field="target")
    ports = list(options.ports) if options.ports else list(DEFAULT_PORTS)

    scope_file = ""
    if options.scope_file:
        scope_file = str(resolve_against(base_dir, options.scope_file))
    try:
        scope = (HostScope.from_file(scope_file) if scope_file
                 else HostScope.for_target(target))
    except HostScopeError as exc:
        raise ScanInputError(
            f"Scope: {exc}", field="scope", detail=str(exc)) from None
    try:
        expansion = expand_target(target, scope, max_hosts=options.max_hosts)
    except (HostScopeError, ScopeViolation) as exc:
        raise ScanInputError(
            f"Scope: {exc}", field="scope", detail=str(exc)) from None

    baseline_path = (resolve_against(base_dir, options.baseline_report)
                     if options.baseline_report else None)
    exceptions_path = (resolve_against(base_dir, options.exceptions_file)
                       if options.exceptions_file else None)
    baseline_entries = []
    baseline_sources = []
    if baseline_path is not None or exceptions_path is not None:
        try:
            baseline_entries, baseline_sources = load_baseline_sources(
                str(baseline_path) if baseline_path is not None else "",
                str(exceptions_path) if exceptions_path is not None else "")
        except BaselineError as exc:
            raise ScanInputError(
                str(exc), field=exc.field, detail=str(exc)) from None

    cve_engine = None
    if options.cve_enabled:
        cache_path = resolve_against(
            base_dir, options.cve_cache or DEFAULT_CVE_CACHE)
        try:
            from .cve.matcher import CveEngine
            cve_engine = CveEngine(
                str(cache_path), offline=options.cve_offline,
                max_age_hours=options.cve_max_age_hours)
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            raise ScanInputError(
                f"CVE setup failed: {detail}", field="cve",
                detail=detail) from None

    emit("target", target=target)
    emit("scope", scope=scope, expansion=expansion)
    emit("ports", ports=ports, rate=options.rate, jitter=options.jitter,
         timeout=options.timeout, workers=options.workers)
    if cve_engine is not None:
        emit("cve_setup", cache=cache_path, offline=options.cve_offline,
             max_age_hours=options.cve_max_age_hours)

    def show_open(host, port_result) -> None:
        emit("open", host=host, port_result=port_result)

    scanner = HostScanner(
        ports=ports, rate=options.rate, jitter=options.jitter,
        timeout=options.timeout, workers=options.workers,
        on_open=show_open, cancel_event=cancel_event)
    started = time.time()
    results = scanner.scan(expansion.hosts)
    finished = time.time()
    cancelled = bool(scanner.cancelled or cancel_event.is_set())
    if cancelled:
        emit("cancelled")

    notes = list(NOTES)
    cve_summary = None
    if cve_engine is not None:
        assessments = []
        for host in results:
            if cancel_event.is_set():
                cancelled = True
                break
            for port_result in host.ports:
                if cancel_event.is_set():
                    cancelled = True
                    break
                if port_result.service is None:
                    continue
                try:
                    assessment = cve_engine.assess_service(
                        port_result.service)
                except Exception as exc:
                    assessment = CveAssessment(
                        checked=False,
                        reason=("CVE matching error: "
                                f"{type(exc).__name__}: {exc}"))
                port_result.cve = assessment
                assessments.append(assessment)
            if cancelled:
                break
        cve_summary = cve_engine.summary(assessments)
        notes.append(CVE_NOTE)

    entry_paths = build_entry_paths(results, observed_at=finished)
    baseline_info = None
    if baseline_path is not None or exceptions_path is not None:
        entry_paths, baseline_info = apply_exclusions(
            entry_paths, baseline_entries, baseline_sources)
        if baseline_info is not None:
            notes.append(
                "Baseline/exclusions: "
                f"{baseline_info.get('accepted_count', 0)} finding(s) "
                "accepted; they are excluded from Jalur Masuk and fail-on.")
    entry_summary = summarize_entry_paths(entry_paths)

    report = HostScanReport(
        target=target,
        scope_summary=scope.describe(),
        scope_rules=scope.rules_text(),
        ports=ports,
        rate=options.rate,
        jitter=options.jitter,
        timeout=options.timeout,
        workers=options.workers,
        max_hosts=options.max_hosts,
        connections=scanner.limiter.count,
        started_at=started,
        finished_at=finished,
        hosts=results,
        skipped_hosts=expansion.skipped,
        notes=notes,
        cve_summary=cve_summary,
        entry_paths=entry_paths,
        entry_summary=entry_summary,
        baseline=baseline_info,
    )
    folder = resolve_out_dir(options.out_dir, base_dir, target, now=finished)
    custom_json = (resolve_against(base_dir, options.json_path)
                   if options.json_path else None)
    custom_md = (resolve_against(base_dir, options.md_path)
                 if options.md_path else None)
    custom_sarif = (resolve_against(base_dir, options.sarif_path)
                    if options.sarif_path else None)
    custom_html = (resolve_against(base_dir, options.html_path)
                   if options.html_path else None)
    custom_csv = (resolve_against(base_dir, options.csv_path)
                  if options.csv_path else None)
    custom_zip = (resolve_against(base_dir, options.zip_path)
                  if options.zip_path else None)
    payload = report.to_dict()
    write_target = folder
    try:
        folder.mkdir(parents=True, exist_ok=True)
        report_writer.write_json(report, folder / "host-report.json")
        report_writer.write_markdown(report, folder / "host-report.md")
        report_writer.write_html(report, folder / "host-report.html")
        report_writer.write_csv(report, folder / "host-inventory.csv")
        bundle = [
            ("host-report.json", (folder / "host-report.json").read_bytes()),
            ("host-report.md", (folder / "host-report.md").read_bytes()),
            ("host-report.html", (folder / "host-report.html").read_bytes()),
            ("host-inventory.csv",
             (folder / "host-inventory.csv").read_bytes()),
            ("host-report.sarif", report_writer.render_sarif(payload)),
        ]
        report_writer.write_zip(folder / "host-report.zip", bundle)
        if custom_json is not None:
            write_target = custom_json
            report_writer.write_json(report, custom_json)
        if custom_md is not None:
            write_target = custom_md
            report_writer.write_markdown(report, custom_md)
        if custom_sarif is not None:
            write_target = custom_sarif
            report_writer.write_sarif(report, custom_sarif)
        if custom_html is not None:
            write_target = custom_html
            report_writer.write_html(report, custom_html)
        if custom_csv is not None:
            write_target = custom_csv
            report_writer.write_csv(report, custom_csv)
        if custom_zip is not None:
            write_target = custom_zip
            report_writer.write_zip(custom_zip, bundle)
    except OSError as exc:
        raise ScanInputError(
            f"Cannot write reports to {write_target}: {exc}", field="output",
            detail=str(exc)) from None

    threshold = report_writer.evaluate_fail_on(payload, options.fail_on)
    return ScanOutcome(
        report=report,
        out_dir=folder,
        payload=payload,
        entry_paths=entry_paths,
        entry_summary=entry_summary,
        cve_summary=cve_summary,
        cancelled=cancelled,
        json_path=custom_json,
        md_path=custom_md,
        sarif_path=custom_sarif,
        html_path=custom_html,
        csv_path=custom_csv,
        zip_path=custom_zip,
        fail_on=options.fail_on,
        threshold_exceeded=bool(threshold.get("exceeded")),
        threshold_hits=int(threshold.get("hits") or 0),
    )


def execute_diff(
    old_path: Any,
    new_path: Any,
    *,
    out_dir: Any = "",
    json_path: Any = "",
    md_path: Any = "",
    html_path: Any = "",
    zip_path: Any = "",
    base_dir: Any = None,
) -> DiffOutcome:
    """Compare two hostscan-report/1 files; optionally write diff reports
    (host-diff.json/.md/.html and host-diff.zip, plus custom copies)."""
    old_text = str(old_path or "").strip()
    new_text = str(new_path or "").strip()
    if not old_text or not new_text:
        raise ScanInputError(
            "Choose both the old and new host-report.json files.",
            field="diff")
    base = Path(base_dir).expanduser() if base_dir else None
    old_file = resolve_against(base, old_text)
    new_file = resolve_against(base, new_text)
    old_report = load_report(old_file)
    new_report = load_report(new_file)
    data = diff_reports(
        old_report, new_report, old_path=str(old_file),
        new_path=str(new_file))
    folder = None
    raw_out = str(out_dir or "").strip()
    if raw_out:
        folder = resolve_against(base, raw_out)
    raw_json = str(json_path or "").strip()
    raw_md = str(md_path or "").strip()
    raw_html = str(html_path or "").strip()
    raw_zip = str(zip_path or "").strip()
    custom_json = resolve_against(base, raw_json) if raw_json else None
    custom_md = resolve_against(base, raw_md) if raw_md else None
    custom_html = resolve_against(base, raw_html) if raw_html else None
    custom_zip = resolve_against(base, raw_zip) if raw_zip else None
    write_target = folder or custom_json or custom_md or custom_html or custom_zip
    try:
        if folder is not None:
            folder.mkdir(parents=True, exist_ok=True)
            write_diff_json(data, folder / "host-diff.json")
            write_diff_markdown(data, folder / "host-diff.md")
            write_diff_html(data, folder / "host-diff.html")
            write_diff_zip(data, folder / "host-diff.zip")
        if custom_json is not None:
            write_target = custom_json
            write_diff_json(data, custom_json)
        if custom_md is not None:
            write_target = custom_md
            write_diff_markdown(data, custom_md)
        if custom_html is not None:
            write_target = custom_html
            write_diff_html(data, custom_html)
        if custom_zip is not None:
            write_target = custom_zip
            write_diff_zip(data, custom_zip)
    except OSError as exc:
        raise ScanInputError(
            f"Cannot write diff reports to {write_target}: {exc}",
            field="output", detail=str(exc)) from None
    return DiffOutcome(
        data=data, out_dir=folder, old_path=str(old_file),
        new_path=str(new_file), json_path=custom_json, md_path=custom_md,
        html_path=custom_html, zip_path=custom_zip)
