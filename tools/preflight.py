"""
Pre-publish check.

Scans the repository itself for strings that secret scanners and GitHub push
protection would flag: complete provider token literals, real private key
blocks, and committed credential files. Run this before every push.

The fixture files intentionally contain credential *detection targets*, but they
are assembled from fragments at test time (tests/fixtures/secret_samples.py), so
no single file in this tree holds a complete literal.

Run with:  python tools/preflight.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

# matched against the relative posix path, so nested entries work
SKIP_PATHS = (".git/", "__pycache__/", "tests/_out/", "reports_out/",
              ".venv/", "venv/", ".pytest_cache/")

# Complete literals that a secret scanner will flag. Keep this list in sync with
# PROVIDER_PATTERNS in plugins/secrets/secrets.py.
LEAK_PATTERNS = [
    (r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b", "AWS access key id"),
    (r"\bsk_live_[0-9A-Za-z]{24,}\b", "Stripe live secret key"),
    (r"\bpk_live_[0-9A-Za-z]{24,}\b", "Stripe live publishable key"),
    (r"\brk_live_[0-9A-Za-z]{24,}\b", "Stripe live restricted key"),
    (r"\bAIza[0-9A-Za-z\-_]{35}\b", "Google API key"),
    (r"\bxox[baprs]-[0-9A-Za-z\-]{10,72}\b", "Slack token"),
    (r"\bgh[pousr]_[0-9A-Za-z]{36,255}\b", "GitHub token"),
    (r"\bglpat-[0-9A-Za-z\-_]{20,}\b", "GitLab token"),
    (r"\bnpm_[0-9A-Za-z]{36}\b", "npm token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private key block"),
    (r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b", "SendGrid key"),
    (r"\bsk-proj-[A-Za-z0-9\-_]{20,}\b", "OpenAI project key"),
]

# Files that must never be committed with real values.
FORBIDDEN_FILES = {".env.local", ".env.production", "id_rsa", "id_ed25519",
                   ".npmrc", ".pypirc", "credentials.json", "secrets.json"}

problems: list[str] = []


def main() -> int:
    files = []
    for p in BASE.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(BASE).as_posix()
        if rel.startswith(SKIP_PATHS) or "/__pycache__/" in rel:
            continue
        files.append(p)

    print(f"checking {len(files)} file(s)\n")

    # 1. provider literals
    print("1. provider token literals")
    hits = 0
    for path in files:
        if path.suffix.lower() in {".png", ".jpg", ".ico", ".zip", ".pyc"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(BASE)
        for pattern, label in LEAK_PATTERNS:
            for m in re.finditer(pattern, text):
                line = text.count("\n", 0, m.start()) + 1
                print(f"   LEAK  {rel}:{line}  {label}")
                problems.append(f"{rel}:{line} {label}")
                hits += 1
    if not hits:
        print("   none found")

    # 2. forbidden credential files
    print("\n2. committed credential files")
    found = [f for f in files if f.name in FORBIDDEN_FILES]
    for f in found:
        print(f"   FOUND {f.relative_to(BASE)}")
        problems.append(f"committed credential file: {f.relative_to(BASE)}")
    if not found:
        print("   none found")

    # 3. fixture placeholders are actually in place
    print("\n3. fixtures use placeholders, not literals")
    from tests.fixtures.secret_samples import SAMPLES
    fixture_root = BASE / "tests" / "fixtures" / "vulnerable_app"
    replaced = 0
    for path in fixture_root.rglob("*"):
        if path.is_file():
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if any(tok in text for tok in SAMPLES):
                replaced += 1
    if replaced:
        print(f"   {replaced} fixture file(s) use injected placeholders")
    else:
        print("   WARNING: no placeholders found in the fixture")
        problems.append("fixture no longer uses placeholder injection")

    # 4. things a private repo still should not ship
    print("\n4. build and scan output excluded")
    gitignore = (BASE / ".gitignore").read_text(encoding="utf-8")
    for entry in ("tests/_out", "reports_out", "__pycache__", ".venv"):
        if entry not in gitignore:
            print(f"   MISSING from .gitignore: {entry}")
            problems.append(f".gitignore missing {entry}")
        else:
            print(f"   ok: {entry}")

    print()
    if problems:
        print(f"PREFLIGHT FAILED - {len(problems)} issue(s)")
        return 1
    print("PREFLIGHT PASSED - safe to push")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
