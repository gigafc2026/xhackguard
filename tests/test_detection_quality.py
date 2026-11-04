"""
Detection quality test - both directions.

Few tests check that a scanner does NOT fire. This one does, because a scanner
that reports "keyboard = 'QWERTY...'" as a hardcoded credential is worse than
useless: it trains the user to ignore the tool.

Run with:  python tests/test_detection_quality.py
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from core.engine import ScanEngine, ScanOptions
from core.plugin_api import collect_files
from core.registry import PluginRegistry
from plugins.secrets.secrets import ASSIGN_RX, KEYWORD_RX

from tests.fixtures import CLEAN, cleanup, materialize

problems: list = []


def check(cond: bool, msg: str) -> None:
    print(f"  {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        problems.append(msg)


def main() -> int:
    reg = PluginRegistry(BASE / "plugins")
    reg.discover()
    engine = ScanEngine(reg)

    print("1. must not fire (identifier naming)")
    probes = [
        ('keyboard = "QWERTYUIOP123456"', False),
        ("max_tokens = 4096", False),
        ("tokens_per_second = 1000", False),
        ('monkey = "banana12345"', False),
        ('keyboard_layout: "qwerty-abc123"', False),
        ('SECRET_KEY = "a8f5f167f44f4964e6c998dee827110c"', True),
        ("jwtSecret = 'x1y2z3a4b5c6'", True),
        ('api_key: "q8w9e7r6t5y4u3i2"', True),
        ('password = "Tr0ub4dor&3xK9mQ"', True),
        ('DB_PASSWORD="Sup3rS3cret!42"', True),
    ]
    for line, should_hit in probes:
        m = ASSIGN_RX.search(line)
        hit = bool(m and KEYWORD_RX.search(m.group("key")))
        check(hit == should_hit, f"{'fires' if should_hit else 'silent'}: {line}")

    print("\n2. vulnerable fixture is detected")
    vuln_dir = materialize()
    vuln = engine.scan(ScanOptions(path=str(vuln_dir), plugin_timeout=60))
    titles = " ".join(f.title for f in vuln.findings).lower()
    for needle, label in [
        ("sql injection", "SQL injection"),
        ("xss", "XSS"),
        ("command injection", "command injection"),
        ("path traversal", "path traversal"),
        ("ssrf", "SSRF"),
        ("deserial", "deserialisation"),
        ("template injection", "SSTI"),
        ("aws access key", "hardcoded AWS key"),
        ("mass assignment", "mass assignment"),
        ("idor", "IDOR shape"),
        ("open redirect", "open redirect"),
        ("cors", "CORS misconfiguration"),
        ("cve-", "vulnerable dependency"),
        (".env", ".env exposure"),
    ]:
        check(needle in titles, f"detects {label}")

    print("\n3. clean code stays quiet")
    if CLEAN.exists():
        clean = engine.scan(ScanOptions(path=str(CLEAN), plugin_timeout=60))
        noisy = [f for f in clean.findings
                 if f.severity.value in ("critical", "high")]
        for f in noisy[:10]:
            print(f"       unexpected: [{f.severity.value}] {f.title} @ {f.location()}")
        check(not noisy, f"no critical/high on clean code ({len(noisy)} false positives)")
        check(len(clean.findings) <= 3,
              f"at most 3 low-noise findings on clean code (got {len(clean.findings)})")
    else:
        print("       (fixture missing, skipped)")

    print("\n4. every finding is explainable")
    for f in vuln.findings:
        if not (f.description and f.remediation and f.title):
            problems.append(f"thin finding: {f.title}")
    check(not problems or all(not p.startswith("thin") for p in problems),
          "all findings carry title + description + remediation")

    cleanup(vuln_dir)

    print()
    if problems:
        print(f"{len(problems)} FAILURE(S)")
        return 1
    print("DETECTION QUALITY TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
