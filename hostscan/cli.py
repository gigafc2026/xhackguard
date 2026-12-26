"""CLI surface for the external host scanner (wired from main.py)."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from . import report as report_writer
from .entrypath import build_entry_paths, summarize_entry_paths
from .models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CveAssessment,
    HostScanReport,
)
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

HOSTSCAN_FLAGS = (
    "hostscan_scope", "hostscan_ports", "hostscan_rate", "hostscan_jitter",
    "hostscan_timeout", "hostscan_workers", "hostscan_max_hosts",
    "hostscan_out", "hostscan_json", "hostscan_md",
    "hostscan_cve", "hostscan_cve_offline", "hostscan_cve_cache",
    "hostscan_cve_max_age",
)

NOTES = (
    "External view only: TCP connect scan and read-only protocol probes from "
    "this machine.",
    "No exploitation, authentication, brute force or state changes are "
    "performed.",
    "TLS certificates are not verified or inspected in stage 1; the TLS "
    "handshake and protocol/HTTP banner are read.",
    "Service and version labels carry confidence levels; low means a "
    "standard-port hint only.",
)


def add_arguments(parser) -> None:
    group = parser.add_argument_group("Host scan (external, read-only)")
    group.add_argument("--hostscan", metavar="TARGET",
                       help="external host scan of a hostname, IP or CIDR you own")
    group.add_argument("--hostscan-scope", metavar="FILE",
                       help="scope file (IP, CIDR, host, *.domain, !deny); "
                            "authoritative when given")
    group.add_argument("--hostscan-ports", metavar="SPEC",
                       help="comma separated ports/ranges "
                            "(default: common TCP ports)")
    group.add_argument("--hostscan-rate", type=float, default=None, metavar="N",
                       help="maximum connection attempts per second "
                            f"(default {DEFAULT_RATE:g})")
    group.add_argument("--hostscan-jitter", type=float, default=None,
                       metavar="SEC",
                       help="random extra spacing between connections in "
                            "seconds (default 0)")
    group.add_argument("--hostscan-timeout", type=float, default=None,
                       metavar="SEC",
                       help="connect/read timeout per probe "
                            f"(default {DEFAULT_TIMEOUT:g})")
    group.add_argument("--hostscan-workers", type=int, default=None, metavar="N",
                       help="parallel worker threads, 1-"
                            f"{MAX_WORKERS} (default {DEFAULT_WORKERS})")
    group.add_argument("--hostscan-max-hosts", type=int, default=None,
                       metavar="N",
                       help="maximum hosts from a CIDR, 1-"
                            f"{MAX_HOSTS_LIMIT} (default {MAX_HOSTS_DEFAULT})")
    group.add_argument("--hostscan-out", metavar="DIR",
                       help="artifact folder for host-report.json and "
                            "host-report.md")
    group.add_argument("--hostscan-json", metavar="FILE",
                       help="write the host scan JSON report")
    group.add_argument("--hostscan-md", metavar="FILE",
                       help="write the host scan Markdown report")
    group.add_argument("--hostscan-cve", action="store_true",
                       help="match detected services/versions against external "
                            "CVE data (NVD, CISA KEV, EPSS, vendor advisories)")
    group.add_argument("--hostscan-cve-offline", action="store_true",
                       help="use only the local CVE cache; make no feed "
                            "downloads (implies --hostscan-cve)")
    group.add_argument("--hostscan-cve-cache", metavar="DIR",
                       help="CVE feed cache folder "
                            f"(default {DEFAULT_CVE_CACHE})")
    group.add_argument("--hostscan-cve-max-age", type=float, default=None,
                       metavar="HOURS",
                       help="refresh cached CVE feeds older than this "
                            f"(default {DEFAULT_CVE_MAX_AGE_HOURS:g})")


def hostscan_requested(args) -> bool:
    """True when any host-scan flag was given (even an empty target)."""
    if getattr(args, "hostscan", None) is not None:
        return True
    for name in HOSTSCAN_FLAGS:
        value = getattr(args, name, None)
        if value is None:
            continue
        if isinstance(value, bool):
            if value:
                return True
        else:
            return True
    return False


def _bounded_float(value, default: float, low: float, high: float,
                   label: str):
    if value is None:
        return default, ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None, f"{label} must be a number"
    if not low <= number <= high:
        return None, f"{label} must be between {low:g} and {high:g}"
    return number, ""


def _bounded_int(value, default: int, low: int, high: int, label: str):
    if value is None:
        return default, ""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None, f"{label} must be an integer"
    if not low <= number <= high:
        return None, f"{label} must be between {low} and {high}"
    return number, ""


def _endpoint(ip: str, port: int) -> str:
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _safe_folder_name(text: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                      for ch in str(text or ""))
    return cleaned.strip("._")[:80] or "target"


def _print_cve_summary(results, summary) -> None:
    totals = summary.get("totals") or {}
    by_conf = totals.get("by_confidence") or {}
    print(f"\nCVE    : checked={totals.get('services_checked', 0)}/"
          f"{totals.get('services_seen', 0)}  "
          f"matches={totals.get('matched_cves', 0)} "
          f"({totals.get('unique_cves', 0)} unique)  "
          f"high={by_conf.get('high', 0)} medium={by_conf.get('medium', 0)} "
          f"low={by_conf.get('low', 0)}  KEV={totals.get('kev', 0)}  "
          f"EPSS={totals.get('epss', 0)}")
    for warning in summary.get("warnings") or []:
        print(f"  warning: {warning}")
    for host in results:
        for port_result in host.ports:
            assessment = port_result.cve
            if assessment is None:
                continue
            label = (port_result.service.label
                     if port_result.service else "unknown")
            endpoint = f"{_endpoint(host.ip, port_result.port)}/tcp"
            if not assessment.checked or not assessment.matches:
                print(f"  {endpoint} {label}: {assessment.reason}")
                continue
            print(f"  {endpoint} {label}: {len(assessment.matches)} CVE "
                  f"match(es) [{assessment.product} "
                  f"{assessment.version}]")
            for match in assessment.matches:
                flags = []
                if match.kev:
                    flags.append("KEV")
                if match.epss:
                    try:
                        flags.append(
                            f"EPSS {float(match.epss.get('score')):.3f}")
                    except (TypeError, ValueError):
                        flags.append("EPSS")
                if match.cvss_score is not None:
                    flags.append(f"CVSS {match.cvss_score:g}")
                suffix = ("  " + ", ".join(flags)) if flags else ""
                print(f"    {match.cve_id}  confidence={match.confidence}"
                      f"{suffix}")
                first_line = " ".join(
                    (match.description or "").split())[:140]
                if first_line:
                    print(f"      {first_line}")


def _print_entry_summary(paths, summary) -> None:
    totals = summary.get("totals") or {}
    by_conf = totals.get("by_confidence") or {}
    print(f"\nJalur Masuk: paths={totals.get('paths', len(paths))}  "
          f"findings={totals.get('findings', 0)}  "
          f"high={by_conf.get('high', 0)} medium={by_conf.get('medium', 0)} "
          f"low={by_conf.get('low', 0)}  KEV={totals.get('kev', 0)}")
    if not paths:
        print("  no services with CVE matches; no entry path cards")
        return
    for path in paths:
        findings = path.get("findings") or []
        top = findings[0] if findings else {}
        print(f"  #{path.get('rank', '?')} {path.get('host')} "
              f"({path.get('ip')}) {path.get('port')}/tcp "
              f"{path.get('service')}  [confidence: {path.get('confidence')}]  "
              f"findings={len(findings)}  top={top.get('cve_id', '-')}")


def cmd_hostscan(args) -> int:
    target = str(getattr(args, "hostscan", None) or "").strip()
    if not target:
        print("hostscan error: --hostscan TARGET is required", file=sys.stderr)
        return 2

    try:
        ports = (parse_ports(args.hostscan_ports)
                 if getattr(args, "hostscan_ports", None) else list(DEFAULT_PORTS))
    except PortSpecError as exc:
        print(f"ports error: {exc}", file=sys.stderr)
        return 2

    rate, problem = _bounded_float(
        getattr(args, "hostscan_rate", None), DEFAULT_RATE,
        MIN_RATE, MAX_RATE, "--hostscan-rate")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2
    timeout, problem = _bounded_float(
        getattr(args, "hostscan_timeout", None), DEFAULT_TIMEOUT,
        MIN_TIMEOUT, MAX_TIMEOUT, "--hostscan-timeout")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2
    jitter, problem = _bounded_float(
        getattr(args, "hostscan_jitter", None), DEFAULT_JITTER,
        0.0, MAX_JITTER, "--hostscan-jitter")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2
    workers, problem = _bounded_int(
        getattr(args, "hostscan_workers", None), DEFAULT_WORKERS,
        1, MAX_WORKERS, "--hostscan-workers")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2
    max_hosts, problem = _bounded_int(
        getattr(args, "hostscan_max_hosts", None), MAX_HOSTS_DEFAULT,
        1, MAX_HOSTS_LIMIT, "--hostscan-max-hosts")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2

    cve_enabled = (
        bool(getattr(args, "hostscan_cve", False))
        or bool(getattr(args, "hostscan_cve_offline", False))
        or getattr(args, "hostscan_cve_cache", None) is not None
        or getattr(args, "hostscan_cve_max_age", None) is not None)
    cve_offline = bool(getattr(args, "hostscan_cve_offline", False))
    cve_cache_dir = str(getattr(args, "hostscan_cve_cache", None)
                        or DEFAULT_CVE_CACHE).strip() or DEFAULT_CVE_CACHE
    cve_max_age, problem = _bounded_float(
        getattr(args, "hostscan_cve_max_age", None),
        DEFAULT_CVE_MAX_AGE_HOURS, MIN_CVE_MAX_AGE_HOURS,
        MAX_CVE_MAX_AGE_HOURS, "--hostscan-cve-max-age")
    if problem:
        print(f"hostscan error: {problem}", file=sys.stderr)
        return 2
    cve_engine = None
    if cve_enabled:
        try:
            from .cve.matcher import CveEngine
            cve_engine = CveEngine(
                cve_cache_dir, offline=cve_offline,
                max_age_hours=cve_max_age)
        except Exception as exc:
            print(f"cve error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2

    try:
        if getattr(args, "hostscan_scope", None):
            scope = HostScope.from_file(args.hostscan_scope)
        else:
            scope = HostScope.for_target(target)
    except HostScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2
    try:
        expansion = expand_target(target, scope, max_hosts=max_hosts)
    except (HostScopeError, ScopeViolation) as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2

    print(f"Target : {target}")
    print(f"Scope  : {scope.describe()} -> {len(expansion.hosts)} host(s)")
    if expansion.skipped:
        print(f"Skipped: {len(expansion.skipped)} address(es) outside scope")
    print(f"Ports  : {len(ports)} TCP  Rate: {rate:g}/s  "
          f"Timeout: {timeout:g}s  Workers: {workers}")
    if jitter:
        print(f"Jitter : 0 to {jitter:g}s")
    if cve_engine is not None:
        print(f"CVE    : enabled  cache={cve_cache_dir}  "
              f"offline={'yes' if cve_offline else 'no'}  "
              f"max-age={cve_max_age:g}h")

    def show_open(host, port_result) -> None:
        service = port_result.service
        suffix = ""
        if service is not None:
            suffix = f"  {service.label}  [confidence: {service.confidence}]"
        print(f"  open  {_endpoint(host.ip, port_result.port)}/tcp{suffix}",
              flush=True)

    scanner = HostScanner(ports=ports, rate=rate, jitter=jitter,
                          timeout=timeout, workers=workers, on_open=show_open)
    started = time.time()
    try:
        results = scanner.scan(expansion.hosts)
    except KeyboardInterrupt:
        print("\nhost scan: cancelled", file=sys.stderr)
        return 130
    finished = time.time()

    cve_summary = None
    entry_paths = None
    entry_summary = None
    notes = list(NOTES)
    if cve_engine is not None:
        assessments = []
        for host in results:
            for port_result in host.ports:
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
        cve_summary = cve_engine.summary(assessments)
        entry_paths = build_entry_paths(results, observed_at=finished)
        entry_summary = summarize_entry_paths(entry_paths)
        notes.append(
            "CVE matches are based on banner versions and external feeds "
            "(NVD, CISA KEV, FIRST EPSS, vendor advisories); they are not "
            "proof of exploitability. Verify distribution backports before "
            "acting.")

    report = HostScanReport(
        target=target,
        scope_summary=scope.describe(),
        scope_rules=scope.rules_text(),
        ports=ports,
        rate=rate,
        jitter=jitter,
        timeout=timeout,
        workers=workers,
        max_hosts=max_hosts,
        connections=scanner.limiter.count,
        started_at=started,
        finished_at=finished,
        hosts=results,
        skipped_hosts=expansion.skipped,
        notes=notes,
        cve_summary=cve_summary,
        entry_paths=entry_paths,
        entry_summary=entry_summary,
    )

    counts = report.confidence_counts()
    print(f"\nHosts: {len(results)}  Open ports: {report.open_ports}  "
          f"Ports scanned: {report.ports_scanned}  "
          f"Connections: {report.connections}")
    print("Confidence: " + "  ".join(
        f"{name}={counts.get(name, 0)}"
        for name in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_LOW)))
    for host in results:
        if not host.ports:
            print(f"\n{host.host} ({host.ip}): no open TCP ports in the "
                  "scanned set")
        else:
            print(f"\n{host.host} ({host.ip}): {len(host.ports)} open, "
                  f"{host.closed} closed, {host.filtered} filtered")
            for port_result in host.ports:
                service = port_result.service
                if service is None:
                    print(f"  {port_result.port:>5}/tcp  open  (not probed)")
                    continue
                print(f"  {port_result.port:>5}/tcp  open  {service.label}  "
                      f"[confidence: {service.confidence}, "
                      f"version: {service.version_confidence}]")
                if service.reason:
                    print(f"         {service.reason}")
                if service.evidence:
                    for line in service.evidence.splitlines()[:2]:
                        print(f"         > {line[:160]}")
        for error in host.errors:
            print(f"  error: {error}")

    if cve_summary is not None:
        _print_cve_summary(results, cve_summary)
    if entry_summary is not None:
        _print_entry_summary(entry_paths or [], entry_summary)

    folder = (Path(args.hostscan_out) if getattr(args, "hostscan_out", None)
              else Path("host_out") /
              f"{_safe_folder_name(target)}-{int(time.time())}")
    try:
        folder.mkdir(parents=True, exist_ok=True)
        report_writer.write_json(report, folder / "host-report.json")
        report_writer.write_markdown(report, folder / "host-report.md")
    except OSError as exc:
        print(f"report write failed: {exc}", file=sys.stderr)
        return 1
    if getattr(args, "hostscan_json", None):
        try:
            report_writer.write_json(report, Path(args.hostscan_json))
        except OSError as exc:
            print(f"report write failed: {exc}", file=sys.stderr)
            return 1
        print(f"JSON      -> {args.hostscan_json}")
    if getattr(args, "hostscan_md", None):
        try:
            report_writer.write_markdown(report, Path(args.hostscan_md))
        except OSError as exc:
            print(f"report write failed: {exc}", file=sys.stderr)
            return 1
        print(f"MD        -> {args.hostscan_md}")
    print(f"Artifacts -> {folder}")
    return 0
