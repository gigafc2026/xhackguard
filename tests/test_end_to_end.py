"""
End-to-end test: run a scan, export all four formats, and validate the output.

Run with:  python tests/test_end_to_end.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from core.engine import ScanEngine, ScanOptions
from core.registry import PluginRegistry
from reports.exporters import export_html, export_json, export_markdown, export_sarif

from tests.fixtures import cleanup, materialize

OUT = BASE / "tests" / "_out"


def check(cond: bool, msg: str, problems: list) -> None:
    print(f"  {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        problems.append(msg)


def main() -> int:
    problems: list = []
    OUT.mkdir(exist_ok=True)

    print("1. registry")
    reg = PluginRegistry(BASE / "plugins")
    reg.discover()
    check(len(reg.records) >= 8, f"{len(reg.records)} modules discovered", problems)
    check(not reg.load_errors, "no plugin load errors", problems)

    print("2. scan")
    fixture = materialize()
    engine = ScanEngine(reg)
    t0 = time.time()
    report = engine.scan(ScanOptions(path=str(fixture), plugin_timeout=60))
    elapsed = time.time() - t0
    check(report.files_scanned >= 5, f"{report.files_scanned} files scanned", problems)
    check(len(report.findings) >= 40, f"{len(report.findings)} findings", problems)
    check(elapsed < 60, f"scan completed in {elapsed:.2f}s", problems)
    for r in report.results:
        check(r.ok or r.cancelled, f"plugin {r.plugin_id} ran clean", problems)

    counts = report.counts()
    check(counts["critical"] > 0, f"criticals reported ({counts['critical']})", problems)
    check(counts["high"] > 0, f"highs reported ({counts['high']})", problems)

    # de-duplication must not have collapsed distinct findings
    fps = [f.fingerprint() for f in report.findings]
    check(len(fps) == len(set(fps)), "no duplicate findings", problems)

    # every finding must carry the fields a report needs
    thin = [f.title for f in report.findings
            if not f.description or not f.remediation]
    check(not thin, f"all findings have description + remediation"
                    + (f" (missing: {thin[:3]})" if thin else ""), problems)

    # every finding with a file must point at a real path
    missing = []
    for f in report.findings:
        if f.file:
            p = Path(f.file)
            if not p.is_absolute():
                p = fixture / f.file
            if not p.exists():
                missing.append(f.file)
    check(not missing, f"all finding paths exist"
                       + (f" (bad: {set(missing)})" if missing else ""), problems)

    print("3. exporters")
    html_path = OUT / "report.html"
    html = export_html(report, str(html_path))
    check(html_path.exists() and html_path.stat().st_size > 5000,
          f"HTML report written ({html_path.stat().st_size // 1024} KB)", problems)
    check(html.startswith("<!DOCTYPE html>"), "HTML is a complete document", problems)
    check(html.count("<details") >= 10, "HTML has expandable findings", problems)

    md_path = OUT / "report.md"
    export_markdown(report, str(md_path))
    md = md_path.read_text(encoding="utf-8")
    check("# XHackGuard Security Report" in md, "Markdown has a title", problems)
    check(md.count("### ") >= 10, "Markdown lists findings", problems)

    json_path = OUT / "report.json"
    export_json(report, str(json_path))
    data = json.loads(json_path.read_text(encoding="utf-8"))
    check(data["app"] == "XHackGuard", "JSON identifies the tool", problems)
    check(len(data["findings_flat"]) == len(report.findings),
          "JSON contains every finding", problems)
    check(all(isinstance(f["severity"], str) for f in data["findings_flat"]),
          "JSON severities are strings", problems)

    sarif_path = OUT / "report.sarif"
    export_sarif(report, str(sarif_path))
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    check(sarif["version"] == "2.1.0", "SARIF version is 2.1.0", problems)
    check(len(sarif["runs"][0]["results"]) == len(report.findings),
          "SARIF contains every result", problems)
    check(sarif["runs"][0]["tool"]["driver"]["name"] == "XHackGuard",
          "SARIF names the tool", problems)
    levels = {r["level"] for r in sarif["runs"][0]["results"]}
    check(levels <= {"error", "warning", "note", "none"},
          f"SARIF levels are valid {sorted(levels)}", problems)

    cleanup(fixture)

    print()
    if problems:
        print(f"{len(problems)} FAILURE(S)")
        return 1
    print("END-TO-END TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
