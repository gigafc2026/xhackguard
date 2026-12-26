"""
GUI smoke test - builds the full window, exercises the widget tree, and tears
it down. Run with:  python tests/smoke_gui.py

This catches the two things that break a Tkinter app in practice: a bad style
name (raises TclError at build time) and a callback that touches a widget from
the worker thread.
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from tkinter import Tk

from ui.app import XHackGuardApp


def main() -> int:
    root = Tk()
    root.withdraw()  # don't flash a window during the test
    app = XHackGuardApp(root)
    root.update_idletasks()
    root.update()

    problems = []

    # --- modules loaded ------------------------------------------------- #
    n = len(app.registry.records)
    print(f"modules discovered : {n}")
    if n < 8:
        problems.append(f"expected at least 8 modules, got {n}")

    for err in app.registry.load_errors:
        problems.append("plugin load error: " + err.splitlines()[0])

    # --- widget tree ---------------------------------------------------- #
    for name, widget in (
        ("plugin checklist", app.plugin_frame),
        ("findings tree", app.tree),
        ("modules tree", app.mod_tree),
        ("log text", app.log_text),
        ("target entry", app.entry_target),
    ):
        if not widget.winfo_exists():
            problems.append(f"{name} was not built")

    rows = len(app.plugin_vars)
    print(f"plugin checkboxes  : {rows}")
    if rows != n:
        problems.append(f"checkbox count {rows} != module count {n}")

    mod_rows = len(app.mod_tree.get_children())
    print(f"module table rows  : {mod_rows}")
    if mod_rows < n:
        problems.append("module table is missing rows")

    # --- tabs ----------------------------------------------------------- #
    tabs = [app.nb.tab(i, "text").strip() for i in range(app.nb.index("end"))]
    print(f"tabs               : {tabs}")
    for wanted in ("Scan", "Findings", "PoC", "Host Scan", "Host Diff",
                   "Modules", "Log", "About"):
        if wanted not in tabs:
            problems.append(f"missing tab: {wanted}")

    # --- poc widgets ---------------------------------------------------- #
    if app.poc_tab is None:
        problems.append("PoC tab was not built")
    else:
        for name, widget in (
                ("poc run button", app.poc_tab.btn_run),
                ("poc dry-run checkbox", app.poc_tab.btn_dry_run),
                ("poc ownership checkbox", app.poc_tab.chk_confirm),
                ("poc request tree", app.poc_tab.req_tree),
        ):
            if not widget.winfo_exists():
                problems.append(f"{name} was not built")

    # --- host scan widgets ---------------------------------------------- #
    if app.hostscan_tab is None:
        problems.append("Host Scan tab was not built")
    else:
        for name, widget in (
                ("host target entry", app.hostscan_tab.entry_target),
                ("host ports entry", app.hostscan_tab.entry_ports),
                ("host json path entry", app.hostscan_tab.entry_json),
                ("host md path entry", app.hostscan_tab.entry_md),
                ("host sarif path entry", app.hostscan_tab.entry_sarif),
                ("host html path entry", app.hostscan_tab.entry_html),
                ("host csv path entry", app.hostscan_tab.entry_csv),
                ("host open html button", app.hostscan_tab.btn_open_html),
                ("host open csv button", app.hostscan_tab.btn_open_csv),
                ("host zip path entry", app.hostscan_tab.entry_zip),
                ("host open zip button", app.hostscan_tab.btn_open_zip),
                ("host baseline entry", app.hostscan_tab.entry_baseline),
                ("host exceptions entry", app.hostscan_tab.entry_exceptions),
                ("host fail-on selector", app.hostscan_tab.cmb_fail_on),
                ("host port tree", app.hostscan_tab.port_tree),
                ("jalur masuk tree", app.hostscan_tab.entry_tree),
                ("accepted tree", app.hostscan_tab.accepted_tree),
                ("host log text", app.hostscan_tab.log_text),
        ):
            if not widget.winfo_exists():
                problems.append(f"{name} was not built")
    if app.hostdiff_tab is None:
        problems.append("Host Diff tab was not built")
    else:
        if not app.hostdiff_tab.tree.winfo_exists():
            problems.append("host diff tree was not built")
        for name, widget in (
                ("diff json path entry", app.hostdiff_tab.entry_json),
                ("diff md path entry", app.hostdiff_tab.entry_md),
                ("diff html path entry", app.hostdiff_tab.entry_html),
                ("diff open html button", app.hostdiff_tab.btn_open_html),
                ("diff zip path entry", app.hostdiff_tab.entry_zip),
                ("diff open zip button", app.hostdiff_tab.btn_open_zip),
        ):
            if not widget.winfo_exists():
                problems.append(f"{name} was not built")

    # --- interaction smoke ---------------------------------------------- #
    app._set_all_plugins(False)
    if any(v.get() for v in app.plugin_vars.values()):
        problems.append("'None' button did not clear the plugin selection")
    app._set_all_plugins(True)
    # the example plugin ships off by default and must stay off
    off = [pid for pid, v in app.plugin_vars.items() if not v.get()]
    if off and set(off) - {"example.todo"}:
        problems.append(f"unexpected unresolved plugins: {off}")

    app._log("smoke test line")
    if "smoke test line" not in app.log_text.get("1.0", "end"):
        problems.append("log view did not receive the message")

    # an empty report must not crash the findings view
    app.refresh_findings()

    root.destroy()

    print()
    if problems:
        for p in problems:
            print("FAIL: " + p)
        print("GUI SMOKE TEST FAILED")
        return 1
    print("GUI SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
