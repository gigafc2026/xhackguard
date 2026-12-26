"""CLI surface for the external host scanner (wired from main.py)."""

from __future__ import annotations

import sys

from .diff import (
    DIFF_AREAS,
    DiffError,
    describe_entry,
)
from .models import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM
from .scanner import (
    DEFAULT_RATE,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    MAX_WORKERS,
    HostScanner,
)
from .scope import MAX_HOSTS_DEFAULT, MAX_HOSTS_LIMIT
from .service import (
    DEFAULT_CVE_CACHE,
    DEFAULT_CVE_MAX_AGE_HOURS,
    MAX_CVE_MAX_AGE_HOURS,
    MAX_JITTER,
    MAX_RATE,
    MAX_TIMEOUT,
    MIN_CVE_MAX_AGE_HOURS,
    MIN_RATE,
    MIN_TIMEOUT,
    NOTES,
    ScanInputError,
    execute_diff,
    execute_scan,
    format_endpoint,
    parse_scan_options,
)
from .httpcheck import (
    check_summary as http_check_summary,
    cookie_summary as http_cookie_summary,
    fingerprint_summary as http_fingerprint_summary,
)
from .tlscheck import certificate_summary, check_summary

# HostScanner is re-exported here so tests can patch
# hostscan.cli.HostScanner.scan; execute_scan() uses the same class object.

HOSTSCAN_FLAGS = (
    "hostscan_scope", "hostscan_ports", "hostscan_rate", "hostscan_jitter",
    "hostscan_timeout", "hostscan_workers", "hostscan_max_hosts",
    "hostscan_out", "hostscan_json", "hostscan_md", "hostscan_sarif",
    "hostscan_html", "hostscan_csv", "hostscan_zip",
    "hostscan_fail_on", "hostscan_baseline", "hostscan_exceptions",
    "hostscan_diff", "hostscan_cve", "hostscan_cve_offline",
    "hostscan_cve_cache", "hostscan_cve_max_age",
)

# Shared constants live in hostscan.service; the names above are re-exported
# so existing CLI callers keep working.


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
                       help="artifact folder (host-report.* and "
                            "host-report.zip for a scan; host-diff.* and "
                            "host-diff.zip for diff mode)")
    group.add_argument("--hostscan-json", metavar="FILE",
                       help="write the host scan or diff JSON report")
    group.add_argument("--hostscan-md", metavar="FILE",
                       help="write the host scan or diff Markdown report")
    group.add_argument("--hostscan-sarif", metavar="FILE",
                       help="write the host scan SARIF 2.1.0 report")
    group.add_argument("--hostscan-html", metavar="FILE",
                       help="write the standalone host scan or diff HTML "
                            "report")
    group.add_argument("--hostscan-csv", metavar="FILE",
                       help="write the host scan CSV inventory")
    group.add_argument("--hostscan-zip", metavar="FILE",
                       help="write a ZIP bundle of the host scan or diff "
                            "artifacts")
    group.add_argument("--hostscan-fail-on", metavar="LEVEL",
                       help="exit 1 when a host scan finding meets the level: "
                            "kev, critical, high, medium, low or any "
                            "(CVSS for critical..low; any = CVE or exposure)")
    group.add_argument("--hostscan-baseline", metavar="FILE",
                       help="old host-report.json; accept its Jalur Masuk "
                            "findings (excluded from Jalur Masuk and fail-on)")
    group.add_argument("--hostscan-exceptions", metavar="FILE",
                       help="exception file (JSON exceptions list or text "
                            "lines: HOST PORT RULE [REASON]); accepted "
                            "findings are excluded from Jalur Masuk and "
                            "fail-on")
    group.add_argument("--hostscan-diff", nargs=2, metavar=("OLD", "NEW"),
                       help="compare two host-report.json files (OLD -> NEW) "
                            "without scanning; show new, removed and changed "
                            "ports, services, CVE, KEV and EPSS")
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
            endpoint = f"{format_endpoint(host.ip, port_result.port)}/tcp"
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


def _print_entry_summary(paths, summary, accepted_count: int = 0) -> None:
    totals = summary.get("totals") or {}
    by_conf = totals.get("by_confidence") or {}
    by_kind = summary.get("by_kind") or {}
    line = (f"\nJalur Masuk: paths={totals.get('paths', len(paths))}  "
            f"findings={totals.get('findings', 0)}  "
            f"high={by_conf.get('high', 0)} medium={by_conf.get('medium', 0)} "
            f"low={by_conf.get('low', 0)}  KEV={totals.get('kev', 0)}  "
            f"exposure={by_kind.get('exposure', 0)}")
    if accepted_count:
        line += f"  accepted={accepted_count}"
    print(line)
    if not paths:
        print("  no CVE or exposure findings; no entry path cards")
        return
    for path in paths:
        findings = path.get("findings") or []
        top = findings[0] if findings else {}
        top_label = top.get("cve_id") or top.get("title") or "-"
        print(f"  #{path.get('rank', '?')} {path.get('host')} "
              f"({path.get('ip')}) {path.get('port')}/tcp "
              f"{path.get('service')}  [confidence: {path.get('confidence')}]  "
              f"findings={len(findings)}  top={top_label}")


def _print_baseline(baseline) -> None:
    if not isinstance(baseline, dict):
        return
    print(f"\nBaseline: entries={baseline.get('entries', 0)}  "
          f"accepted={baseline.get('accepted_count', 0)}  "
          f"unmatched={baseline.get('unmatched_count', 0)}")
    for source in baseline.get("sources") or []:
        if not isinstance(source, dict):
            continue
        print(f"  source {source.get('type') or '-'}: "
              f"{source.get('path') or '-'} "
              f"({source.get('entries', 0)} entr"
              f"{'y' if source.get('entries') == 1 else 'ies'})")
    for item in baseline.get("accepted") or []:
        if not isinstance(item, dict):
            continue
        label = (item.get("title") or item.get("cve_id")
                 or item.get("rule") or "finding")
        source = str(item.get("source") or "-")
        if item.get("source_file"):
            source += f": {item.get('source_file')}"
        print(f"  accepted  {item.get('endpoint') or '-'}  {label}  "
              f"[confidence: {item.get('confidence') or '-'}]  "
              f"{source}  reason: {item.get('reason') or '-'}")
    for item in baseline.get("unmatched") or []:
        if not isinstance(item, dict):
            continue
        print(f"  unmatched {item.get('rule') or '-'} "
              f"host={item.get('host') or '*'} "
              f"port={item.get('port') or '*'} "
              f"({item.get('source') or '-'})")


def _print_diff(diff_data) -> None:
    old = diff_data.get("old") or {}
    new = diff_data.get("new") or {}
    print("Host scan diff")
    print(f"Old    : {old.get('path') or '-'}  "
          f"target={old.get('target') or '-'}  "
          f"generated={old.get('generated_at') or '-'}")
    print(f"New    : {new.get('path') or '-'}  "
          f"target={new.get('target') or '-'}  "
          f"generated={new.get('generated_at') or '-'}")
    summary = diff_data.get("summary") or {}
    has_changes = False
    for key, label, kind in DIFF_AREAS:
        counts = summary.get(key) or {}
        added = counts.get("added", 0)
        removed = counts.get("removed", 0)
        changed = counts.get("changed", 0)
        unchanged = counts.get("unchanged", 0)
        if added or removed or changed:
            has_changes = True
        print(f"\n{label:<9}: +{added} -{removed} ~{changed}  "
              f"unchanged={unchanged}")
        area = diff_data.get(key) or {}
        for status, marker in (("added", "+"), ("removed", "-"),
                               ("changed", "~")):
            for entry in area.get(status) or []:
                print(f"  {marker} {describe_entry(kind, entry)}")
    if not has_changes:
        print("\nNo differences between the two reports.")


_SCAN_ERROR_PREFIXES = {
    "ports": "ports error",
    "scope": "scope error",
    "cve": "cve error",
    "output": "report write failed",
}


def _scan_error_text(exc: ScanInputError) -> str:
    """Map a shared ScanInputError field to the CLI error wording."""
    if exc.field == "target":
        return "--hostscan TARGET is required"
    prefix = _SCAN_ERROR_PREFIXES.get(exc.field)
    if prefix:
        return f"{prefix}: {exc.detail}"
    flag = "--hostscan-" + str(exc.field or "input").replace("_", "-")
    return f"hostscan error: {flag} {exc.detail}"


def _cmd_hostscan_diff(args, paths) -> int:
    if getattr(args, "hostscan", None) is not None:
        print("hostscan error: --hostscan-diff cannot be combined with "
              "--hostscan", file=sys.stderr)
        return 2
    if getattr(args, "hostscan_csv", None):
        print("diff error: --hostscan-csv is only for --hostscan",
              file=sys.stderr)
        return 2
    old_path, new_path = paths
    try:
        outcome = execute_diff(
            old_path, new_path,
            out_dir=getattr(args, "hostscan_out", None) or "",
            json_path=getattr(args, "hostscan_json", None) or "",
            md_path=getattr(args, "hostscan_md", None) or "",
            html_path=getattr(args, "hostscan_html", None) or "",
            zip_path=getattr(args, "hostscan_zip", None) or "",
            base_dir=None)
    except ScanInputError as exc:
        if exc.field == "output":
            print(f"diff write failed: {exc.detail}", file=sys.stderr)
            return 1
        print(f"diff error: {exc.detail}", file=sys.stderr)
        return 2
    except DiffError as exc:
        print(f"diff error: {exc}", file=sys.stderr)
        return 2
    _print_diff(outcome.data)
    if outcome.out_dir is not None:
        print(f"Artifacts -> {outcome.out_dir}")
    if outcome.json_path is not None:
        print(f"JSON      -> {outcome.json_path}")
    if outcome.md_path is not None:
        print(f"MD        -> {outcome.md_path}")
    if outcome.html_path is not None:
        print(f"HTML      -> {outcome.html_path}")
    if outcome.zip_path is not None:
        print(f"ZIP       -> {outcome.zip_path}")
    return 0


def cmd_hostscan(args) -> int:
    diff_paths = getattr(args, "hostscan_diff", None)
    if diff_paths:
        return _cmd_hostscan_diff(args, diff_paths)
    target = str(getattr(args, "hostscan", None) or "").strip()
    if not target:
        print("hostscan error: --hostscan TARGET is required", file=sys.stderr)
        return 2

    cve_requested = (
        bool(getattr(args, "hostscan_cve", False))
        or bool(getattr(args, "hostscan_cve_offline", False))
        or getattr(args, "hostscan_cve_cache", None) is not None
        or getattr(args, "hostscan_cve_max_age", None) is not None)
    try:
        options = parse_scan_options(
            target=target,
            scope_file=getattr(args, "hostscan_scope", None) or "",
            ports_spec=getattr(args, "hostscan_ports", None),
            rate=getattr(args, "hostscan_rate", None),
            jitter=getattr(args, "hostscan_jitter", None),
            timeout=getattr(args, "hostscan_timeout", None),
            workers=getattr(args, "hostscan_workers", None),
            max_hosts=getattr(args, "hostscan_max_hosts", None),
            out_dir=getattr(args, "hostscan_out", None) or "",
            json_path=getattr(args, "hostscan_json", None) or "",
            md_path=getattr(args, "hostscan_md", None) or "",
            sarif_path=getattr(args, "hostscan_sarif", None) or "",
            html_path=getattr(args, "hostscan_html", None) or "",
            csv_path=getattr(args, "hostscan_csv", None) or "",
            zip_path=getattr(args, "hostscan_zip", None) or "",
            fail_on=getattr(args, "hostscan_fail_on", None) or "",
            baseline_report=(getattr(args, "hostscan_baseline", None)
                             or ""),
            exceptions_file=(getattr(args, "hostscan_exceptions", None)
                             or ""),
            cve_enabled=cve_requested,
            cve_offline=bool(getattr(args, "hostscan_cve_offline", False)),
            cve_cache=getattr(args, "hostscan_cve_cache", None),
            cve_max_age=getattr(args, "hostscan_cve_max_age", None),
            base_dir=None,
        )
    except ScanInputError as exc:
        print(_scan_error_text(exc), file=sys.stderr)
        return 2

    def on_event(name, data) -> None:
        if name == "target":
            print(f"Target : {data['target']}")
        elif name == "scope":
            scope = data["scope"]
            expansion = data["expansion"]
            print(f"Scope  : {scope.describe()} -> {len(expansion.hosts)} "
                  "host(s)")
            if expansion.skipped:
                print(f"Skipped: {len(expansion.skipped)} address(es) "
                      "outside scope")
        elif name == "ports":
            print(f"Ports  : {len(data['ports'])} TCP  "
                  f"Rate: {data['rate']:g}/s  Timeout: {data['timeout']:g}s  "
                  f"Workers: {data['workers']}")
            if data["jitter"]:
                print(f"Jitter : 0 to {data['jitter']:g}s")
        elif name == "cve_setup":
            print(f"CVE    : enabled  cache={data['cache']}  "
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
            print(f"  open  {format_endpoint(host.ip, port_result.port)}/tcp"
                  f"{suffix}", flush=True)

    try:
        outcome = execute_scan(options, on_event=on_event)
    except ScanInputError as exc:
        print(_scan_error_text(exc), file=sys.stderr)
        return 1 if exc.field == "output" else 2
    except KeyboardInterrupt:
        print("\nhost scan: cancelled", file=sys.stderr)
        return 130

    results = outcome.report.hosts
    report = outcome.report
    cve_summary = outcome.cve_summary
    entry_paths = outcome.entry_paths
    entry_summary = outcome.entry_summary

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
                if service.tls:
                    tls = service.tls
                    base = " / ".join(
                        str(tls.get(key)) for key in
                        ("version", "cipher", "alpn") if tls.get(key))
                    if base:
                        print(f"         TLS: {base}")
                    cert = tls.get("certificate")
                    if isinstance(cert, dict) and cert:
                        print("         TLS certificate: "
                              + certificate_summary(cert))
                    weak = [str(item) for item in
                            (tls.get("weak_protocols") or []) if item]
                    if weak:
                        print("         Weak TLS protocols: "
                              + ", ".join(weak))
                    for check in tls.get("checks") or []:
                        if isinstance(check, dict):
                            print("         TLS check "
                                  + check_summary(check))
                details = (service.details
                           if isinstance(service.details, dict) else {})
                http_audit = details.get("http")
                if isinstance(http_audit, dict) and http_audit:
                    scheme = str(http_audit.get("scheme") or "http").upper()
                    head = (f"{scheme} {http_audit.get('status')}"
                            if http_audit.get("status") else scheme)
                    if http_audit.get("title"):
                        head += f"; title: {http_audit.get('title')}"
                    if scheme == "HTTP":
                        location = http_audit.get("redirect_location") or ""
                        if http_audit.get("https_redirect"):
                            head += f"; redirect to HTTPS: {location}"
                        elif location:
                            head += f"; redirect: {location} (not HTTPS)"
                        else:
                            head += "; no HTTPS redirect"
                    print("         HTTP: " + head[:300])
                    fingerprints = http_fingerprint_summary(
                        http_audit.get("fingerprints"))
                    if fingerprints:
                        print("         Version fingerprint: "
                              + fingerprints[:300])
                    cookies = http_cookie_summary(http_audit.get("cookies"))
                    if cookies:
                        print("         Cookies: " + cookies[:300])
                    for check in http_audit.get("checks") or []:
                        if isinstance(check, dict):
                            print("         HTTP check "
                                  + http_check_summary(check))
        for error in host.errors:
            print(f"  error: {error}")

    if cve_summary is not None:
        _print_cve_summary(results, cve_summary)
    baseline = outcome.payload.get("baseline")
    accepted_count = (int(baseline.get("accepted_count") or 0)
                      if isinstance(baseline, dict) else 0)
    if entry_summary is not None:
        _print_entry_summary(entry_paths or [], entry_summary,
                             accepted_count)
    _print_baseline(baseline)

    if outcome.json_path is not None:
        print(f"JSON      -> {outcome.json_path}")
    if outcome.md_path is not None:
        print(f"MD        -> {outcome.md_path}")
    if outcome.sarif_path is not None:
        print(f"SARIF     -> {outcome.sarif_path}")
    if outcome.html_path is not None:
        print(f"HTML      -> {outcome.html_path}")
    if outcome.csv_path is not None:
        print(f"CSV       -> {outcome.csv_path}")
    if outcome.zip_path is not None:
        print(f"ZIP       -> {outcome.zip_path}")
    if outcome.fail_on:
        if outcome.threshold_exceeded:
            print(f"FAIL      : fail-on={outcome.fail_on} matched "
                  f"{outcome.threshold_hits} finding(s)")
        else:
            suffix = (f" ({accepted_count} accepted excluded)"
                      if accepted_count else "")
            print(f"PASS      : fail-on={outcome.fail_on}; no finding at or "
                  f"above threshold{suffix}")
    print(f"Artifacts -> {outcome.out_dir}")
    return 1 if outcome.threshold_exceeded else 0
