"""Run the whole verification set and print a compact summary.

Usage: python tools/verify_all.py
Exit code is 0 only when every step passes.
"""

import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIMEOUT = 300

COMPILE_TARGETS = [
    os.path.join(ROOT, "main.py"),
    os.path.join(ROOT, "core", "plugin_api.py"),
    os.path.join(ROOT, "core", "engine.py"),
    os.path.join(ROOT, "core", "registry.py"),
    os.path.join(ROOT, "core", "attack.py"),
    os.path.join(ROOT, "reports", "exporters.py"),
    os.path.join(ROOT, "core", "http_client.py"),
    os.path.join(ROOT, "core", "scope.py"),
    os.path.join(ROOT, "core", "poc_api.py"),
    os.path.join(ROOT, "core", "poc_util.py"),
    os.path.join(ROOT, "core", "display_trim.py"),
    os.path.join(ROOT, "core", "baseline.py"),
    os.path.join(ROOT, "core", "response_sig.py"),
    os.path.join(ROOT, "core", "response_diff.py"),
    os.path.join(ROOT, "poc", "engine.py"),
    os.path.join(ROOT, "poc", "crawler.py"),
    os.path.join(ROOT, "poc", "auth.py"),
    os.path.join(ROOT, "poc", "login_form.py"),
    os.path.join(ROOT, "poc", "wp_common.py"),
    os.path.join(ROOT, "poc", "oob.py"),
    os.path.join(ROOT, "poc", "routes.py"),
    os.path.join(ROOT, "poc", "spec.py"),
    os.path.join(ROOT, "poc", "har.py"),
    os.path.join(ROOT, "poc", "target.py"),
    os.path.join(ROOT, "poc", "safety.py"),
    os.path.join(ROOT, "poc", "creds.py"),
    os.path.join(ROOT, "poc", "exporters.py"),
    os.path.join(ROOT, "ui", "poc_tab.py"),
    os.path.join(ROOT, "ui", "hostscan_tab.py"),
    os.path.join(ROOT, "hostscan", "gui_backend.py"),
    os.path.join(ROOT, "hostscan", "service.py"),
    os.path.join(ROOT, "tests", "fixtures", "poc_server.py"),
    os.path.join(ROOT, "tests", "fixtures", "safe_server.py"),
    os.path.join(ROOT, "tests", "fixtures", "soft_server.py"),
    os.path.join(ROOT, "tests", "fixtures", "cms_server.py"),
]

TAIL = 25


def run_step(label, argv):
    print("-" * 60)
    print("STEP", label)
    try:
        proc = subprocess.run(
            argv,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        print("TIMEOUT after %ds" % TIMEOUT)
        return label, "TIMEOUT"
    text = proc.stdout.decode("utf-8", "replace")
    lines = text.splitlines()
    if proc.returncode != 0:
        for line in lines[-TAIL:]:
            print(line)
        return label, "FAIL(%d)" % proc.returncode
    for line in lines[-3:]:
        print(line)
    return label, "PASS"


def main():
    steps = []

    tests = sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
    targets = list(COMPILE_TARGETS) + tests

    for path in targets:
        if not os.path.exists(path):
            steps.append((os.path.relpath(path, ROOT), "MISSING"))
            continue
        steps.append(run_step(
            "compile " + os.path.relpath(path, ROOT),
            [sys.executable, "-m", "py_compile", path],
        ))

    if not tests:
        print("no tests found under tests/")
    for path in tests:
        steps.append(run_step(
            "test " + os.path.basename(path),
            [sys.executable, path],
        ))

    print("=" * 60)
    print("SUMMARY")
    failed = 0
    for label, verdict in steps:
        if verdict != "PASS":
            failed += 1
        print("%-8s %s" % (verdict, label))
    print("=" * 60)
    print("%d step(s), %d not passing" % (len(steps), failed))

    if failed:
        print("")
        print("Note: failures print the last %d lines above." % TAIL)
        return 1
    print("")
    print("All green. Manual check left: open main.py, PoC tab,")
    print("confirm Replay / Open artifacts / Export JSON sit at the")
    print("bottom and the Requests tab fills while a run is going.")
    print("Also open Host Scan and Host Diff tabs and follow")
    print("docs/CHECKLIST-HOSTSCAN-GUI.md on a machine with tkinter.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
