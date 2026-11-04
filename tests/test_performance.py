"""
Performance + robustness test on a large real tree.

Run with:  python tests/test_performance.py [PATH] [MAX_FILES]

Defaults to the Python standard library, which is a good stand-in for "a big
codebase with lots of unrelated code": thousands of files, many extensions, and
plenty of patterns that must NOT be reported as vulnerabilities.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from core.engine import ScanEngine, ScanOptions
from core.registry import PluginRegistry

BUDGET_SECONDS = 120.0


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(sys.prefix) / "Lib"
    max_files = int(sys.argv[2]) if len(sys.argv) > 2 else 1500

    if not target.exists():
        print(f"skip: {target} not found")
        return 0

    print(f"target    : {target}")
    print(f"max files : {max_files}\n")

    reg = PluginRegistry(BASE / "plugins")
    reg.discover()
    engine = ScanEngine(reg)

    t0 = time.time()
    report = engine.scan(ScanOptions(path=str(target), max_files=max_files,
                                     plugin_timeout=90))
    elapsed = time.time() - t0

    print(f"files     : {report.files_scanned}")
    print(f"findings  : {len(report.findings)}")
    print(f"elapsed   : {elapsed:.2f}s")
    print()
    for r in report.results:
        status = "ok" if r.ok else ("cancelled" if r.cancelled else "ERROR")
        print(f"  {r.plugin_id:<22} {status:<9} {r.duration:>7.2f}s  "
              f"{len(r.findings):>4} finding(s)")

    problems = []
    if elapsed > BUDGET_SECONDS:
        problems.append(f"scan took {elapsed:.1f}s, budget is {BUDGET_SECONDS:.0f}s")
    for r in report.results:
        if not r.ok and not r.cancelled:
            problems.append(f"{r.plugin_id} errored: {(r.error or '').splitlines()[0]}")
    if report.files_scanned and elapsed > 0:
        rate = report.files_scanned / elapsed
        print(f"\nthroughput: {rate:.0f} files/s")
        if rate < 5:
            problems.append(f"throughput {rate:.1f} files/s is too slow")

    print()
    if problems:
        for p in problems:
            print("FAIL: " + p)
        return 1
    print("PERFORMANCE TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
