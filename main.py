"""
XHackGuard entry point.

Usage
-----
    python main.py                     # launch the GUI
    python main.py --scan PATH         # headless scan, print summary
    python main.py --scan PATH --html out.html
    python main.py --scan PATH --show-evidence
    python main.py --poc URL --poc-confirm-owned --scope scope.txt  # active PoC
    python main.py --poc URL --poc-dry-run  # list planned requests, send nothing
    python main.py --hostscan HOST     # external host scan (stage 1)
    python main.py --hostscan-diff OLD NEW  # compare two host scan reports
    python main.py --list-plugins      # show discovered modules
    python main.py --self-test         # verify the install works

``--show-evidence`` prints the evidence, the attack method and the patch for
each finding. Without it the console output stays a one-line-per-finding
summary.
"""

from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

BASE = Path(__file__).resolve().parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core import APP_NAME, APP_TAGLINE, APP_VERSION  # noqa: E402
from core.engine import ScanEngine, ScanOptions  # noqa: E402
from core.registry import PluginRegistry  # noqa: E402
from reports.exporters import (export_html, export_json, export_markdown,  # noqa: E402
                               export_sarif)

INDENT = " " * 12


def build_registry() -> PluginRegistry:
    reg = PluginRegistry(BASE / "plugins")
    reg.discover()
    return reg


def _block(label: str, text: str, limit: int = 40) -> None:
    """Print an indented labelled block, capped by lines."""
    if not text:
        return
    print(f"{INDENT}-- {label} --")
    for line in text.strip().splitlines()[:limit]:
        print(INDENT + line)


# --------------------------------------------------------------------------- #
def cmd_list(reg: PluginRegistry) -> int:
    print(f"{APP_NAME} {APP_VERSION} - {len(reg.records)} module(s)\n")
    print(f"{'ID':<28} {'VERSION':<9} {'CATEGORY':<13} {'STATUS':<8} NAME")
    print("-" * 100)
    for rec in reg.records.values():
        p = rec.plugin
        status = "ready" if rec.available else "error"
        print(f"{p.id:<28} {p.version:<9} {p.category:<13} {status:<8} {p.name}")
    if reg.load_errors:
        print("\nLoad errors:")
        for err in reg.load_errors:
            print(" - " + err.splitlines()[0])
    return 0


def cmd_scan(reg: PluginRegistry, args) -> int:
    target = Path(args.scan)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2

    engine = ScanEngine(reg)
    opts = ScanOptions(
        path=str(target),
        include=args.include.split(",") if args.include else None,
        exclude=args.exclude.split(",") if args.exclude else None,
        min_severity=args.min_severity,
        plugin_timeout=args.timeout,
    )
    report = engine.scan(opts, on_log=lambda m: print("  " + m, flush=True))

    counts = report.counts()
    print()
    print(f"Target      : {report.target}")
    print(f"Files       : {report.files_scanned}")
    print(f"Duration    : {report.duration:.1f}s")
    print(f"Findings    : {len(report.findings)}")
    print("  " + "  ".join(f"{k}={v}" for k, v in counts.items() if v))

    for f in report.sorted_findings()[:args.show]:
        print(f"\n[{f.severity.value.upper():<8}] {f.title}")
        print(f"{INDENT}{f.location()}")
        if not args.show_evidence:
            continue
        if f.evidence:
            for line in f.evidence.strip().splitlines()[:6]:
                print(INDENT + line)
        extra = f.extra if isinstance(f.extra, dict) else {}
        _block("cara serang", extra.get("attack") or "")
        _block("perbaikan", extra.get("patch") or "")

    if args.html:
        export_html(report, args.html); print(f"\nHTML   -> {args.html}")
    if args.md:
        export_markdown(report, args.md); print(f"Markdown -> {args.md}")
    if args.json:
        export_json(report, args.json); print(f"JSON   -> {args.json}")
    if args.sarif:
        export_sarif(report, args.sarif); print(f"SARIF  -> {args.sarif}")

    return 0


def cmd_self_test(reg: PluginRegistry) -> int:
    """Scan a deliberately vulnerable fixture and assert the checks fire."""
    from tests.fixtures import materialize, cleanup

    fixture_src = BASE / "tests" / "fixtures" / "vulnerable_app"
    if not fixture_src.exists():
        print("fixture missing: tests/fixtures/vulnerable_app", file=sys.stderr)
        return 1
    fixture = materialize(fixture_src)

    print(f"{APP_NAME} self-test\n")
    print(f"plugins discovered : {len(reg.records)}")
    for err in reg.load_errors:
        print("  LOAD ERROR: " + err.splitlines()[0])

    engine = ScanEngine(reg)
    report = engine.scan(ScanOptions(path=str(fixture), plugin_timeout=60))
    counts = report.counts()
    print(f"files scanned      : {report.files_scanned}")
    print(f"findings           : {len(report.findings)}")
    print(f"  critical {counts['critical']}  high {counts['high']}  "
          f"medium {counts['medium']}  low {counts['low']}  info {counts['info']}")

    titles = {f.title for f in report.findings}
    expected = [
        "SQL injection",
        "reflected XSS",
        "hardcoded credential",
        "AWS Access Key",
    ]
    ok = True
    for needle in expected:
        hit = any(needle.lower() in t.lower() for t in titles)
        print(f"  {'PASS' if hit else 'FAIL'}  detects: {needle}")
        ok = ok and hit

    errors = [r for r in report.results if not r.ok and not r.cancelled]
    for r in errors:
        ok = False
        print(f"  FAIL  plugin {r.plugin_id} errored: {(r.error or '').splitlines()[0]}")

    cleanup(fixture)
    print("\n" + ("SELF-TEST PASSED" if ok else "SELF-TEST FAILED"))
    return 0 if ok else 1


# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="xhackguard",
        description=f"{APP_NAME} {APP_VERSION} - {APP_TAGLINE}",
    )
    parser.add_argument("--scan", metavar="PATH", help="headless scan of a file or folder")
    parser.add_argument("--include", help="comma separated include globs, e.g. '*.py,*.php'")
    parser.add_argument("--exclude", help="comma separated exclude globs, e.g. 'tests/*'")
    parser.add_argument("--min-severity", default="info",
                        choices=["info", "low", "medium", "high", "critical"])
    parser.add_argument("--timeout", type=float, default=180.0,
                        help="per-plugin timeout in seconds")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument("--md", metavar="FILE", help="write a Markdown report")
    parser.add_argument("--json", metavar="FILE", help="write a JSON report")
    parser.add_argument("--sarif", metavar="FILE", help="write a SARIF 2.1.0 report")
    parser.add_argument("--show", type=int, default=40,
                        help="how many findings to print (default 40)")
    parser.add_argument("--show-evidence", action="store_true",
                        help="print the evidence, the attack method and the patch")
    parser.add_argument("--list-plugins", action="store_true", help="list modules and exit")
    parser.add_argument("--self-test", action="store_true",
                        help="scan the bundled vulnerable fixture and verify detection")

    cmd_poc = None
    poc_error = ""
    try:
        from poc.cli import add_arguments, cmd_poc as _cmd_poc
        add_arguments(parser)
        cmd_poc = _cmd_poc
    except Exception as exc:
        poc_error = f"{type(exc).__name__}: {exc}"

    cmd_hostscan = None
    hostscan_requested = None
    hostscan_error = ""
    try:
        from hostscan.cli import (add_arguments as add_hostscan_arguments,
                                  cmd_hostscan as _cmd_hostscan,
                                  hostscan_requested as _hostscan_requested)
        add_hostscan_arguments(parser)
        cmd_hostscan = _cmd_hostscan
        hostscan_requested = _hostscan_requested
    except Exception as exc:
        hostscan_error = f"{type(exc).__name__}: {exc}"

    args = parser.parse_args(argv)

    wants_hostscan = (bool(hostscan_requested(args))
                      if hostscan_requested is not None
                      else bool(getattr(args, "hostscan", None)))
    if wants_hostscan:
        if cmd_hostscan is None:
            print("Host scan is unavailable: "
                  + (hostscan_error or "hostscan package missing"),
                  file=sys.stderr)
            return 2
        return cmd_hostscan(args)

    try:
        reg = build_registry()
    except Exception:
        print("failed to load plugins:\n" + traceback.format_exc(), file=sys.stderr)
        return 1

    if args.list_plugins:
        return cmd_list(reg)

    if (getattr(args, "list_poc", False) or getattr(args, "poc", None)
            or getattr(args, "poc_follow", None)
            or getattr(args, "poc_dry_run", False)):
        if cmd_poc is None:
            print("PoC mode is unavailable: " + (poc_error or "poc package missing"),
                  file=sys.stderr)
            return 2
        return cmd_poc(args)

    if args.self_test:
        return cmd_self_test(reg)
    if args.scan:
        return cmd_scan(reg, args)

    # default: GUI
    try:
        from ui.app import run
        run()
        return 0
    except Exception:
        print("failed to start the GUI:\n" + traceback.format_exc(), file=sys.stderr)
        print("\nTip: run with --scan PATH for headless mode.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
