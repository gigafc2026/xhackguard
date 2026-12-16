"""CLI surface for PoC mode (wired from main.py)."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from core.poc_api import Status
from core.plugin_api import Severity

from .engine import PocEngine, PocOptions
from .registry import PocRegistry
from . import report as report_writer


def add_arguments(parser) -> None:
    group = parser.add_argument_group("PoC mode (active)")
    group.add_argument("--poc", metavar="URL", help="verify findings against a running URL")
    group.add_argument("--poc-only", help="comma separated module ids to run")
    group.add_argument("--poc-out", metavar="DIR", help="artifact folder")
    group.add_argument("--poc-json", metavar="FILE", help="write JSON results")
    group.add_argument("--poc-md", metavar="FILE", help="write Markdown results")
    group.add_argument("--rate", type=float, default=4.0, help="requests per second")
    group.add_argument("--max-requests", type=int, default=400)
    group.add_argument("--max-pages", type=int, default=40)
    group.add_argument("--http-timeout", type=float, default=10.0,
                       help="per-request timeout in seconds")
    group.add_argument("--insecure", action="store_true", help="skip TLS verification")
    group.add_argument("--follow-redirects", action="store_true")
    group.add_argument("--state-changing", action="store_true",
                       help="allow POST/PUT/DELETE probes")
    group.add_argument("--allow-external", action="store_true",
                       help="let the crawler leave the origin")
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

    host = urlsplit(args.poc).netloc.replace(":", "_") or "target"
    folder = Path(args.poc_out) if args.poc_out else Path("poc_out") / f"{host}-{int(time.time())}"

    options = PocOptions(
        url=args.poc,
        timeout=args.http_timeout, rate=args.rate, max_requests=args.max_requests,
        max_pages=args.max_pages, verify_tls=not args.insecure,
        follow_redirects=args.follow_redirects,
        allow_state_changing=args.state_changing,
        allow_external=args.allow_external, crawl=not args.no_crawl,
        headers=_headers(args.header), cookie=args.cookie, collab=args.collab,
        jwt=args.jwt, artifacts_dir=folder,
        plugin_ids=args.poc_only.split(",") if args.poc_only else None)

    engine = PocEngine(registry)
    report = engine.run(options, on_log=lambda m: print("  " + m, flush=True))

    counts = report.counts()
    print(f"\nRequests: {report.requests}  Endpoints: {report.endpoints}")
    print("Severity: " + "  ".join(f"{k}={v}" for k, v in counts.items() if v))

    for finding in report.sorted_findings():
        print(f"\n[{finding.status.value.upper():<9}] [{finding.severity.value.upper():<8}] "
              f"{finding.title}")
        print(f"            {finding.location()}")
        if finding.evidence:
            print("            " + finding.evidence.splitlines()[0][:160])
        for art in finding.artifacts:
            print(f"            artifact: {art}")

    report_writer.write_markdown(report, folder / "poc-report.md")
    if args.poc_json:
        report_writer.write_json(report, Path(args.poc_json))
    print(f"\nArtifacts -> {folder}")

    errors = [r for r in report.results if not r.ok]
    for result in errors:
        print(f"module error {result.plugin_id}: {result.error.splitlines()[0] if result.error else '?'}")
    return 0 if not errors else 1
