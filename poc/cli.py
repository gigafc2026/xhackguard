"""CLI surface for PoC mode (wired from main.py)."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from core.scope import Scope, ScopeError

from . import profiles
from .engine import PocEngine, PocOptions
from .registry import PocRegistry
from .state import RunState, StateError
from . import report as report_writer


def add_arguments(parser) -> None:
    group = parser.add_argument_group("PoC mode (active)")
    group.add_argument("--poc", metavar="URL", help="verify findings against a running URL")
    group.add_argument("--poc-only", help="comma separated module ids to run")
    group.add_argument("--poc-out", metavar="DIR", help="artifact folder")
    group.add_argument("--poc-json", metavar="FILE", help="write JSON results")
    group.add_argument("--poc-md", metavar="FILE", help="write Markdown results")
    group.add_argument("--from-scan", metavar="FILE",
                       help="map static findings from a JSON scan report to URLs")
    group.add_argument("--map-root", metavar="DIR",
                       help="source root for --from-scan if the report target is gone")
    group.add_argument("--map-limit", type=int, default=200,
                       help="maximum mapped URLs (default 200)")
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
    group.add_argument("--rate", type=float, default=None, help="requests per second")
    group.add_argument("--max-requests", type=int, default=None)
    group.add_argument("--max-pages", type=int, default=None)
    group.add_argument("--http-timeout", type=float, default=None,
                       help="per-request timeout in seconds")
    group.add_argument("--insecure", action="store_true", help="skip TLS verification")
    group.add_argument("--follow-redirects", action="store_true", default=None)
    group.add_argument("--state-changing", action="store_true", default=None,
                       help="allow POST/PUT/DELETE probes")
    group.add_argument("--allow-external", action="store_true",
                       help="let the crawler leave the origin (scope still applies)")
    group.add_argument("--no-crawl", action="store_true")
    group.add_argument("--header", action="append", default=[],
                       metavar="K: V", help="extra header (repeatable)")
    group.add_argument("--cookie", default="", help="raw Cookie header")
    group.add_argument("--collab", default="", help="collaborator base URL for SSRF")
    group.add_argument("--jwt", default="", help="JWT to replay with alg:none")
    group.add_argument("--list-poc", action="store_true")


def _headers(values) -> dict:
    out = {}
    for raw in values:
        if ":" in raw:
            key, value = raw.split(":", 1)
            out[key.strip()] = value.strip()
    return out


def cmd_poc(args) -> int:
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

    try:
        scope = Scope.from_file(args.scope, args.poc) if args.scope else None
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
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

    options = PocOptions(
        url=args.poc,
        profile=args.profile,
        from_scan=args.from_scan,
        map_root=args.map_root,
        map_limit=args.map_limit,
        scope=scope,
        state=state,
        force=args.force,
        cache_ttl=args.cache_ttl,
        timeout=args.http_timeout,
        rate=args.rate,
        max_requests=args.max_requests,
        max_pages=args.max_pages,
        verify_tls=not args.insecure,
        follow_redirects=args.follow_redirects,
        allow_state_changing=args.state_changing,
        allow_external=args.allow_external,
        crawl=False if args.no_crawl else None,
        headers=_headers(args.header),
        cookie=args.cookie,
        collab=args.collab,
        jwt=args.jwt,
        artifacts_dir=folder,
        plugin_ids=args.poc_only.split(",") if args.poc_only else None,
    )

    engine = PocEngine(registry)
    try:
        report = engine.run(options, on_log=lambda m: print("  " + m, flush=True))
    except StateError as exc:
        print(f"state error: {exc}", file=sys.stderr)
        return 2

    counts = report.counts()
    print(f"\nProfile: {report.profile}  Requests: {report.requests}  "
          f"Endpoints: {report.endpoints}")
    if report.mapped:
        print(f"Mapped from static report: {report.mapped}")
    if report.cached:
        print(f"Cached responses reused: {report.cached}")
    if report.blocked:
        print(f"Blocked by scope: {report.blocked}")
    if report.skipped:
        print(f"Skipped (already done): {', '.join(report.skipped)}")
    print("Severity: " + "  ".join(f"{k}={v}" for k, v in counts.items() if v))

    for finding in report.sorted_findings():
        print(f"\n[{finding.status.value.upper():<9}] "
              f"[{finding.severity.value.upper():<8}] {finding.title}")
        print(f"            {finding.location()}")
        if finding.evidence:
            print("            " + finding.evidence.splitlines()[0][:160])
        for art in finding.artifacts:
            print(f"            artifact: {art}")

    folder.mkdir(parents=True, exist_ok=True)
    report_writer.write_markdown(report, folder / "poc-report.md")
    if args.poc_json:
        report_writer.write_json(report, Path(args.poc_json))
    print(f"\nArtifacts -> {folder}")
    if args.resume:
        print(f"State     -> {args.resume}")

    errors = [r for r in report.results if not r.ok]
    for result in errors:
        first = (result.error or "?").splitlines()[0]
        print(f"module error {result.plugin_id}: {first}")
    return 0 if not errors else 1
