"""CLI surface for PoC mode (wired from main.py).

Only profiles is imported at module level, because argument registration needs
the profile names. Everything heavier is imported inside cmd_poc so a broken
engine can never stop --poc from being recognised.

Target and credentials
----------------------
--poc may be a bare host; the scheme is resolved before anything else runs.
--creds fills login URL, fields, account A and cookie from a store keyed by
host, but never overrides a flag you passed yourself.

Login
-----
Either name the form with --login-url or let --auto-login look for it on the
target, bounded to three pages. A manual URL always wins over discovery. The
form is never submitted without an account, so --auto-login insists on --as-a
(or a store entry that carries one).

The gate settings go to auth.configure rather than into the options dataclass,
so the engine stays untouched. A PIN is validated before it is sent and sent
once; a captcha is fetched, written into the artifact folder and asked for on
the terminal. --pin-b carries a separate code for account B.

Baseline discipline
-------------------
--baseline suppresses findings already accepted, so the gate only fires on
something new. --write-baseline merges the current run into a baseline file,
which is meant to be committed and reviewed.
"""

from __future__ import annotations

import dataclasses
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import profiles


def add_arguments(parser) -> None:
    group = parser.add_argument_group("PoC mode (active)")
    group.add_argument("--poc", metavar="URL", help="target URL or bare host")
    group.add_argument("--creds", metavar="FILE",
                       help="credential store; fills login URL, user and cookie")
    group.add_argument("--poc-only", help="comma separated module ids to run")
    group.add_argument("--poc-out", metavar="DIR", help="artifact folder")
    group.add_argument("--poc-json", metavar="FILE", help="write JSON results")
    group.add_argument("--poc-md", metavar="FILE", help="write Markdown results")
    group.add_argument("--poc-html", metavar="FILE", help="write an HTML PoC report")
    group.add_argument("--poc-sarif", metavar="FILE", help="write a SARIF 2.1.0 PoC report")
    group.add_argument("--poc-har", metavar="FILE", help="write the raw traffic as HAR")
    group.add_argument("--baseline", metavar="FILE",
                       help="suppress findings already recorded in this baseline")
    group.add_argument("--write-baseline", metavar="FILE",
                       help="merge this run's findings into a baseline file")
    group.add_argument("--fail-on", choices=["none", "medium", "high", "critical"],
                       default="none",
                       help="exit 3 when a new confirmed finding reaches this severity")
    group.add_argument("--profile", choices=sorted(profiles.PROFILES),
                       default=profiles.DEFAULT_PROFILE,
                       help="pacing/reach preset (default: normal)")
    group.add_argument("--scope", metavar="FILE",
                       help="scope file; URLs outside it are never requested")
    group.add_argument("--resume", metavar="FILE",
                       help="state file; skip completed modules and reuse cache")
    group.add_argument("--no-cache", action="store_true",
                       help="ignore the response cache from the state file")
    group.add_argument("--cache-ttl", type=float, default=300.0,
                       help="cache lifetime in seconds (default 300)")
    group.add_argument("--force", action="store_true",
                       help="reuse a state file recorded for another target")
    group.add_argument("--from-spec", metavar="FILE",
                       help="map routes from an OpenAPI/Swagger JSON document")
    group.add_argument("--spec-limit", type=int, default=200,
                       help="maximum routes taken from the spec (default 200)")
    group.add_argument("--from-har", metavar="FILE",
                       help="map routes from a HAR capture")
    group.add_argument("--har-limit", type=int, default=200,
                       help="maximum routes taken from the capture (default 200)")
    group.add_argument("--from-scan", metavar="FILE",
                       help="map static findings from a JSON scan report to URLs")
    group.add_argument("--map-root", metavar="DIR",
                       help="source root for --from-scan if the report target is gone")
    group.add_argument("--map-limit", type=int, default=200,
                       help="maximum mapped URLs (default 200)")
    group.add_argument("--rate", type=float, default=None, help="requests per second")
    group.add_argument("--max-requests", type=int, default=None)
    group.add_argument("--max-pages", type=int, default=None)
    group.add_argument("--module-budget", type=int, default=None,
                       help="request cap per module (default: a share of the budget)")
    group.add_argument("--workers", type=int, default=1,
                       help="modules run in parallel (default 1)")
    group.add_argument("--retries", type=int, default=2,
                       help="retries on 429/503 or network failure (default 2)")
    group.add_argument("--no-soft404", action="store_true",
                       help="skip the missing-path reference probe")
    group.add_argument("--http-timeout", type=float, default=None,
                       help="per-request timeout in seconds")
    group.add_argument("--insecure", action="store_true", help="skip TLS verification")
    group.add_argument("--follow-redirects", action="store_true", default=None)
    group.add_argument("--state-changing", action="store_true", default=None,
                       help="allow POST/PUT/DELETE probes")
    group.add_argument("--allow-external", action="store_true",
                       help="let the crawler leave the origin (scope still applies)")
    group.add_argument("--no-crawl", action="store_true")
    group.add_argument("--show-coverage", action="store_true",
                       help="print every URL that was used or skipped, with the reason")
    group.add_argument("--shell-dir", default="", metavar="DIR",
                       help="write the shell here first (comma separated)")
    group.add_argument("--shell-url", default="", metavar="URL",
                       help="URL prefix for fetching the shell written to --shell-dir")
    group.add_argument("--header", action="append", default=[],
                       metavar="K: V", help="extra header (repeatable)")
    group.add_argument("--cookie", default="", help="raw Cookie header")
    group.add_argument("--collab", default="",
                       help="external collector base URL (also enables OOB)")
    group.add_argument("--jwt", default="", help="JWT to replay with alg:none")
    group.add_argument("--oob", action="store_true",
                       help="start a local out-of-band listener")
    group.add_argument("--oob-host", default="0.0.0.0",
                       help="bind address for the listener (default 0.0.0.0)")
    group.add_argument("--oob-port", type=int, default=0,
                       help="fixed listener port (default: random)")
    group.add_argument("--oob-advertise", default="",
                       help="address the target should use to reach the listener")
    group.add_argument("--oob-timeout", type=float, default=15.0,
                       help="seconds to wait for a callback (default 15)")
    group.add_argument("--login-url", metavar="URL", help="login form to submit first")
    group.add_argument("--login-field", action="append", default=[],
                       metavar="NAME=VALUE",
                       help="form field, {user}/{pass} placeholders (repeatable)")
    group.add_argument("--login-ok", default="", help="text proving a successful login")
    group.add_argument("--login-fail", default="", help="text proving a failed login")
    group.add_argument("--login-json", action="store_true", help="send the login as JSON")
    group.add_argument("--auto-login", action="store_true",
                       help="find the login form on the target instead of --login-url")
    group.add_argument("--as-a", metavar="USER:PASS", help="account A")
    group.add_argument("--as-b", metavar="USER:PASS", help="second account for IDOR")
    group.add_argument("--pin", metavar="PIN",
                       help="PIN or verification code asked after account A logs in; "
                            "remembered per host once it works")
    group.add_argument("--pin-b", metavar="PIN",
                       help="same for account B, so A's attempts are not spent")
    group.add_argument("--headed", action="store_true",
                       help="show the browser window (needed for a captcha widget)")
    group.add_argument("--no-require-login", action="store_true",
                       help="continue even if account A cannot log in")
    group.add_argument("--idor-limit", type=int, default=30,
                       help="maximum resources compared for IDOR (default 30)")
    group.add_argument("--list-poc", action="store_true")


def _headers(values) -> dict:
    out = {}
    for raw in values:
        if ":" in raw:
            key, value = raw.split(":", 1)
            out[key.strip()] = value.strip()
    return out


def _validate_login(args) -> str:
    if args.login_field and not (args.login_url or args.auto_login):
        return "--login-field needs --login-url or --auto-login"
    if (args.as_a or args.as_b) and not (args.login_url or args.auto_login):
        return "--as-a/--as-b need --login-url or --auto-login"
    if args.auto_login and not args.as_a:
        return "--auto-login needs --as-a (or a credential store with a user)"
    if args.auto_login and args.login_json:
        return "--login-json is ignored with --auto-login (a discovered form is urlencoded)"
    if args.as_b and not args.as_a:
        return "--as-b needs --as-a"
    if args.pin and not (args.login_url or args.auto_login):
        return "--pin needs --login-url or --auto-login"
    if args.pin_b and not args.as_b:
        return "--pin-b needs --as-b"
    for raw in (args.as_a, args.as_b):
        if raw and ":" not in raw:
            return f"'{raw}' must be user:password"
    for raw in args.login_field:
        if "=" not in raw:
            return f"login field without '=': {raw}"
    return ""


def _apply_creds(args, store) -> None:
    """Fill empty login settings from a matched entry."""
    entry = store
    if not args.login_url and entry.get("login_url"):
        args.login_url = entry["login_url"]
    if not args.login_field and entry.get("login_fields"):
        args.login_field = list(entry["login_fields"])
    if not args.as_a and entry.get("user"):
        args.as_a = f"{entry['user']}:{entry.get('password', '')}"
    if not args.cookie and entry.get("cookie"):
        args.cookie = entry["cookie"]


def _captcha_asker(folder: Path):
    """Write the captcha image out and read the answer from the terminal."""
    def ask(image_url: str, blob: bytes) -> str:
        target = folder / "captcha.png"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
        except OSError:
            pass
        print(f"  captcha: {image_url}")
        if target.is_file():
            print(f"  gambar : {target}")
        try:
            return input("  jawaban captcha: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return ""
    return ask


def _build_options(PocOptions, values: dict):
    """Keep only the fields the engine actually declares."""
    try:
        known = {item.name for item in dataclasses.fields(PocOptions)}
    except TypeError:
        return PocOptions(**values), []
    unknown = sorted(set(values) - known)
    return PocOptions(**{k: v for k, v in values.items() if k in known}), unknown


def cmd_poc(args) -> int:
    try:
        from core import baseline
        from core.baseline import BaselineError
        from core.scope import Scope, ScopeError
        from . import auth, crawler
        from . import creds as cred_store
        from . import exporters, report as report_writer
        from . import target as target_mod
        from .engine import PocEngine, PocOptions
        from .registry import PocRegistry
        from .state import RunState, StateError
    except Exception as exc:
        print(f"poc import failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    registry = PocRegistry()
    plugins = registry.discover()
    for error in registry.errors:
        print(f"load warning: {error.splitlines()[0]}", file=sys.stderr)
    if args.list_poc:
        for plugin in plugins:
            print(f"{plugin.id:<28} {plugin.version:<8} {plugin.name}")
        return 0
    if not plugins:
        print("no PoC modules loaded", file=sys.stderr)
        return 2

    if target_mod.looks_bare(args.poc):
        try:
            args.poc, how = target_mod.normalize(
                args.poc, timeout=args.http_timeout or 8.0,
                verify_tls=not args.insecure)
        except target_mod.TargetError as exc:
            print(f"target error: {exc}", file=sys.stderr)
            return 2
        print(f"target resolved: {args.poc} ({how} answered)")

    try:
        scope = Scope.from_file(args.scope, args.poc) if args.scope else None
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2

    if args.from_spec and not Path(args.from_spec).is_file():
        print(f"spec not found: {args.from_spec}", file=sys.stderr)
        return 2
    if args.from_har and not Path(args.from_har).is_file():
        print(f"capture not found: {args.from_har}", file=sys.stderr)
        return 2

    if args.creds:
        try:
            entries = cred_store.load(args.creds)
        except cred_store.CredsError as exc:
            print(f"credentials error: {exc}", file=sys.stderr)
            return 2
        entry = cred_store.match(entries, args.poc)
        if entry:
            _apply_creds(args, entry)
            args.login_url = cred_store.absolute(args.login_url, args.poc)
            print("credentials: " + cred_store.describe(entry, "matched entry"))
        else:
            print("credentials: no entry for this host")

    problem = _validate_login(args)
    if problem:
        print(f"login error: {problem}", file=sys.stderr)
        return 2

    known = set()
    details = {}
    if args.baseline:
        try:
            known = baseline.load(args.baseline)
            details = baseline.load_items(args.baseline)
        except BaselineError as exc:
            print(f"baseline error: {exc}", file=sys.stderr)
            return 2

    state = None
    if args.resume:
        try:
            state = RunState.load(args.resume, args.poc, force=args.force)
        except StateError as exc:
            print(f"state error: {exc}", file=sys.stderr)
            return 2
        if args.no_cache:
            state.cache.clear()
            args.cache_ttl = 0.0

    host = urlsplit(args.poc).netloc.replace(":", "_") or "target"
    folder = (Path(args.poc_out) if args.poc_out
              else Path("poc_out") / f"{host}-{int(time.time())}")

    asker = _captcha_asker(folder)
    auth.configure(pin=args.pin, pin_b=args.pin_b, ask=asker, headed=args.headed)
    crawler.LEDGER.clear()

    os.environ["XHG_SHELL_DIR"] = args.shell_dir or ""
    os.environ["XHG_SHELL_URL"] = args.shell_url or ""

    values = dict(
        url=args.poc,
        profile=args.profile,
        scope=scope,
        state=state,
        force=args.force,
        cache_ttl=args.cache_ttl,
        from_spec=args.from_spec,
        spec_limit=args.spec_limit,
        from_har=args.from_har,
        har_limit=args.har_limit,
        har_out=args.poc_har,
        from_scan=args.from_scan,
        map_root=args.map_root,
        map_limit=args.map_limit,
        timeout=args.http_timeout,
        rate=args.rate,
        max_requests=args.max_requests,
        max_pages=args.max_pages,
        module_budget=args.module_budget,
        workers=max(1, args.workers),
        retries=max(0, args.retries),
        soft404=not args.no_soft404,
        verify_tls=not args.insecure,
        follow_redirects=args.follow_redirects,
        allow_state_changing=args.state_changing,
        allow_external=args.allow_external,
        crawl=False if args.no_crawl else None,
        headers=_headers(args.header),
        cookie=args.cookie,
        collab=args.collab,
        jwt=args.jwt,
        oob_enabled=args.oob,
        oob_host=args.oob_host,
        oob_port=args.oob_port,
        oob_advertise=args.oob_advertise,
        oob_timeout=args.oob_timeout,
        oob_poll=args.collab,
        login_url=args.login_url,
        login_fields=args.login_field,
        login_ok=args.login_ok,
        login_fail=args.login_fail,
        login_json=args.login_json,
        auto_login=args.auto_login,
        account_a=args.as_a or "",
        account_b=args.as_b or "",
        pin=args.pin or "",
        pin_b=args.pin_b or "",
        headed=args.headed,
        captcha_ask=asker,
        require_login=not args.no_require_login,
        idor_limit=args.idor_limit,
        artifacts_dir=folder,
        plugin_ids=args.poc_only.split(",") if args.poc_only else None,
    )

    options, unknown = _build_options(PocOptions, values)
    if unknown:
        print("engine belum mengenal: " + ", ".join(unknown), file=sys.stderr)

    engine = PocEngine(registry)
    try:
        report = engine.run(options, on_log=lambda m: print("  " + m, flush=True))
    except StateError as exc:
        print(f"state error: {exc}", file=sys.stderr)
        return 2

    from . import retest as retest_mod
    retest_mod.apply(report, known, details)

    counts = report.counts()
    print(f"\nProfile: {report.profile}  Requests: {report.requests}  "
          f"Endpoints: {report.endpoints}")
    if report.retried:
        print(f"Retries: {report.retried}")
    if report.mapped:
        print(f"Mapped: {report.mapped}")
    if report.cached:
        print(f"Cached responses reused: {report.cached}")
    if report.blocked:
        print(f"Blocked by scope: {report.blocked}")
    if report.login_source:
        print(f"Login source: {report.login_source}")
    if report.login:
        print(f"Login A: {report.login}")
    if report.login_b:
        print(f"Login B: {report.login_b}")
    if report.skipped:
        print(f"Skipped (already done): {', '.join(report.skipped)}")
    print("Severity: " + "  ".join(f"{k}={v}" for k, v in counts.items() if v))
    retest_counts = report.retest_counts()
    print(f"Retest: baru={retest_counts['baru']}  "
          f"masih ada={retest_counts['masih ada']}  "
          f"hilang={retest_counts['hilang']}")

    coverage = list(crawler.LEDGER)
    if coverage:
        used = sum(1 for row in coverage if row.get("status") == "pakai")
        hosts = [row for row in coverage if row.get("status") == "host"]
        print(f"\nCoverage: {used} used, {len(coverage) - used - len(hosts)} skipped")
        for row in hosts:
            print(f"  + host {row.get('url', '')}")
        if args.show_coverage:
            for row in coverage:
                if row.get("status") == "host":
                    continue
                mark = "+" if row.get("status") == "pakai" else "-"
                reason = row.get("reason") or ""
                print(f"  {mark} {row.get('url', '')}"
                      + (f"  [{reason}]" if reason else ""))
        else:
            print("  (--show-coverage untuk daftarnya)")

    for finding in report.sorted_findings():
        head = (f"\n[{finding.status.value.upper():<9}] "
                f"[{finding.severity.value.upper():<8}] {finding.title}")
        if finding.retest:
            head += f"  [{finding.retest}]"
        print(head)
        print(f"            {finding.location()}")
        if finding.evidence:
            print("            " + finding.evidence.splitlines()[0][:160])
        for art in finding.artifacts:
            print(f"            artifact: {art}")
    for finding in report.resolved:
        print(f"\n[HILANG   ] "
              f"[{finding.severity.value.upper():<8}] {finding.title}")
        print(f"            {finding.location()}")

    folder.mkdir(parents=True, exist_ok=True)
    report_writer.write_markdown(report, folder / "poc-report.md")
    if args.poc_json:
        report_writer.write_json(report, Path(args.poc_json))
        print(f"JSON      -> {args.poc_json}")
    if args.poc_html:
        exporters.export_poc_html(report, args.poc_html)
        print(f"HTML      -> {args.poc_html}")
    if args.poc_sarif:
        exporters.export_poc_sarif(report, args.poc_sarif)
        print(f"SARIF     -> {args.poc_sarif}")
    if args.poc_har:
        print(f"HAR       -> {args.poc_har}")
    print(f"\nArtifacts -> {folder}")
    if args.resume:
        print(f"State     -> {args.resume}")

    errors = [r for r in report.results if not r.ok]
    for result in errors:
        first = (result.error or "?").splitlines()[0]
        print(f"module error {result.plugin_id}: {first}")

    if args.write_baseline:
        merged_details = dict(details)
        for finding in report.findings:
            merged_details[finding.fingerprint()] = baseline.item_from_finding(finding)
        try:
            baseline.save(args.write_baseline,
                          baseline.merge(known, report.findings), args.poc,
                          details=merged_details)
        except OSError as exc:
            print(f"baseline write failed: {exc}", file=sys.stderr)
        else:
            print(f"Baseline  -> {args.write_baseline} "
                  f"({len(known)} known, {len(report.findings)} live)")

    gating = exporters.gating_findings(report, args.fail_on)
    if known:
        fresh = [f for f in gating if f.fingerprint() not in known]
        if len(fresh) < len(gating):
            print(f"Suppressed by baseline: {len(gating) - len(fresh)}")
        gating = fresh
    if gating:
        print(f"\nGate tripped: {len(gating)} new confirmed finding(s) at or above "
              f"{args.fail_on}")
        for finding in gating:
            print(f"  [{finding.severity.value}] {finding.title} - {finding.location()}")
        return 3
    return 0 if not errors else 1
