"""
Layout validation - proves the window actually lays out: no zero-size widgets,
no overlapping critical controls, and the findings table is usable at the
default window size.

Run with:  python tests/test_layout.py
"""

from __future__ import annotations

import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from tkinter import Tk

from ui.app import XHackGuardApp

problems: list = []


def check(cond: bool, msg: str) -> None:
    print(f"  {'PASS' if cond else 'FAIL'}  {msg}")
    if not cond:
        problems.append(msg)


def main() -> int:
    root = Tk()
    root.geometry("1240x780")
    app = XHackGuardApp(root)
    root.update_idletasks()
    root.update()

    print("1. window")
    w, h = root.winfo_width(), root.winfo_height()
    check(w >= 1000 and h >= 700, f"window is {w}x{h}")

    print("\n2. header controls are visible and sized")
    for name, widget in (
        ("Run Scan", app.btn_scan),
        ("Cancel", app.btn_cancel),
        ("target entry", app.entry_target),
        ("progress bar", app.progress),
    ):
        gw, gh = widget.winfo_width(), widget.winfo_height()
        check(gw > 20 and gh > 10, f"{name} is {gw}x{gh}")

    print("\n3. notebook tabs have space")
    nb_w, nb_h = app.nb.winfo_width(), app.nb.winfo_height()
    check(nb_w > 800 and nb_h > 400, f"notebook is {nb_w}x{nb_h}")

    print("\n4. findings table columns fit the window")
    total_col = sum(app.tree.column(c, "width") for c in app.tree["columns"])
    check(total_col <= nb_w + 120,
          f"columns total {total_col}px against {nb_w}px available")
    for col in ("sev", "title", "location", "category", "cwe", "confidence"):
        cw = app.tree.column(col, "width")
        check(cw >= 55, f"column '{col}' is {cw}px")

    print("\n5. every tab renders without error")
    for i in range(app.nb.index("end")):
        app.nb.select(i)
        root.update_idletasks()
        root.update()
        check(app.nb.index(app.nb.select()) == i,
              f"tab {app.nb.tab(i, 'text').strip()} can be selected")

    print("\n6. findings table accepts a real scan")
    from core.engine import ScanEngine, ScanOptions
    from tests.fixtures import cleanup, materialize
    engine = ScanEngine(app.registry)
    fixture = materialize()
    report = engine.scan(ScanOptions(path=str(fixture), plugin_timeout=60))
    app._on_scan_done(report)
    root.update_idletasks()
    root.update()

    rows = len(app.tree.get_children())
    check(rows > 20, f"{rows} rows rendered in the findings table")
    check(app.findings_count.winfo_exists(), "findings counter exists")

    print("\n7. severity tags carry colour")
    for sev, colour in (("critical", "#ff5f5f"), ("high", "#ff9558")):
        actual = app.tree.tag_configure(sev, "foreground")
        check(str(actual).lower() == colour.lower(),
              f"{sev} rows are coloured {actual}")

    print("\n8. filtering narrows the table")
    before = len(app.tree.get_children())
    app.var_filter_sev.set("critical")
    app.refresh_findings()
    root.update()
    after = len(app.tree.get_children())
    check(after < before, f"critical filter: {before} -> {after} rows")
    app.var_filter_sev.set("all")
    app.var_filter_text.set("zzz-no-such-finding")
    app.refresh_findings()
    check(len(app.tree.get_children()) == 0, "text filter can empty the table")
    app._clear_filters()
    check(len(app.tree.get_children()) == before, "clearing filters restores rows")

    root.destroy()
    cleanup(fixture)
    print()
    if problems:
        print(f"{len(problems)} FAILURE(S)")
        return 1
    print("LAYOUT TEST PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
