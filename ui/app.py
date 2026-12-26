"""
XHackGuard - GUI
================

Tkinter desktop application (stdlib only, ships with Python on Windows so there
is nothing to install).

Layout
------
+----------------------------------------------------------------------+
| header: name + version | Scan | Cancel | Export | Reload Plugins     |
+----------------------------------------------------------------------+
| tabs: Scan | Findings | PoC | Host Scan | Host Diff | Modules | Log |   |
|       About                                                          |
|                                                                      |
|  Scan tab:  target path / picker, filters, plugin checklist,         |
|             severity floor, run button, live progress bar            |
|  Findings:  sortable tree, severity colouring, double-click detail   |
|  PoC:       active verification against a running URL + artifacts    |
|  Host Scan: external read-only host scan, CVE matching, Jalur Masuk  |
|             cards, and host-report.json/.md output                   |
|  Host Diff: compare two host-report.json files without network access |
|  Modules:   table of discovered plugins + versions + load errors     |
|  Log:       raw engine log                                           |
+----------------------------------------------------------------------+

Tk event names are built with ``_key`` and ``_ev`` instead of being written as
literals, so angle brackets cannot be lost when the source is pasted around.

Threading model: the engine runs in a worker thread; UI updates are marshalled
through a queue that the Tk main loop drains every 80ms. Nothing touches Tk
from the worker. The PoC, Host Scan, and Host Diff tabs own their own
queues/threads (Host Diff reads files on the UI thread) and follow the same
rule.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from pathlib import Path
from tkinter import (BOTH, END, HORIZONTAL, LEFT, RIGHT, VERTICAL, X, Y,
                     BooleanVar, DoubleVar, IntVar, StringVar, Tk, filedialog,
                     messagebox, ttk)
import tkinter as tk
from tkinter import font as tkfont
from typing import Dict, List, Optional

from core import APP_NAME, APP_TAGLINE, APP_VERSION
from core.engine import ScanEngine, ScanOptions
from core.plugin_api import Finding, Severity
from core.registry import PluginRegistry
from reports.exporters import (export_html, export_json, export_markdown,
                               export_sarif)

# --------------------------------------------------------------------------- #
# palette
# --------------------------------------------------------------------------- #
BG = "#10151b"
BG_ALT = "#161d25"
BG_PANEL = "#1b232d"
FG = "#e6edf3"
FG_DIM = "#93a1b0"
ACCENT = "#3b82f6"
ACCENT_DIM = "#1e3a8a"
OK = "#2f9e6b"
WARN = "#d9a404"
ERR = "#e05252"

MONO = ("Cascadia Mono", "Consolas", "Courier New")

LT = chr(60)
GT = chr(62)

SEV_COLOR = {
    "critical": "#ff5f5f",
    "high": "#ff9558",
    "medium": "#e8bf4a",
    "low": "#5aa9f0",
    "info": "#8b9aab",
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _key(name: str) -> str:
    """Plain Tk event name, e.g. KeyRelease, built without angle brackets."""
    return LT + name + GT


def _ev(name: str) -> str:
    """Virtual Tk event name, e.g. ComboboxSelected, without angle brackets."""
    return LT * 2 + name + GT * 2


def app_dir() -> Path:
    """Directory containing main.py, whether run from source or a bundle."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent.parent


def open_path(path: str) -> None:
    try:
        if sys.platform.startswith("win"):
            os.startfile(path)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception:
        pass


def severity_chip(sev: str) -> str:
    return {"critical": "CRIT", "high": "HIGH", "medium": "MED",
            "low": "LOW", "info": "INFO"}.get(sev, sev.upper())


# --------------------------------------------------------------------------- #
# Main application
# --------------------------------------------------------------------------- #
class XHackGuardApp:
    def __init__(self, root: Tk):
        self.root = root
        self.base = app_dir()
        self.ui_queue: "queue.Queue[tuple]" = queue.Queue()

        self.registry = PluginRegistry(self.base / "plugins")
        self.load_errors: List[str] = []
        self.startup_errors: List[str] = []
        try:
            self.registry.discover()
        except Exception:
            self.load_errors.append(traceback.format_exc())
        self.engine = ScanEngine(self.registry)

        self.report = None
        self.scan_thread: Optional[threading.Thread] = None
        self.filtered_findings: List[Finding] = []
        self._findings_by_iid: Dict[str, Finding] = {}

        self.poc_tab = None
        self.hostscan_tab = None
        self.hostdiff_tab = None

        self.var_target = StringVar()
        self.var_include = StringVar()
        self.var_exclude = StringVar()
        self.var_minsev = StringVar(value="info")
        self.var_progress = DoubleVar(value=0.0)
        self.var_status = StringVar(value="Ready")
        self.var_recursive = BooleanVar(value=True)
        self.var_open_report = BooleanVar(value=False)
        self.var_filter_text = StringVar()
        self.var_filter_sev = StringVar(value="all")
        self.plugin_vars: Dict[str, BooleanVar] = {}

        self._build_style()
        self._build_layout()
        self._populate_plugins()
        self._populate_modules()
        for err in self.startup_errors:
            self._log(err)
        self.root.after(80, self._drain_queue)

    # ------------------------------------------------------------------ #
    # Styling
    # ------------------------------------------------------------------ #
    def _build_style(self):
        self.root.title(f"{APP_NAME} {APP_VERSION} - Static Security Analyzer")
        self.root.geometry("1240x780")
        self.root.minsize(960, 620)
        self.root.configure(bg=BG)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=BG, foreground=FG, fieldbackground=BG_PANEL,
                        bordercolor="#2a323d", focuscolor=ACCENT)
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure("Dim.TLabel", background=BG, foreground=FG_DIM)
        style.configure("H1.TLabel", background=BG, foreground=FG,
                        font=("Segoe UI Semibold", 15))
        style.configure("H2.TLabel", background=BG, foreground=FG,
                        font=("Segoe UI Semibold", 10))
        style.configure("TButton", background=BG_PANEL, foreground=FG,
                        borderwidth=1, padding=(12, 6))
        style.map("TButton",
                  background=[("active", "#243040"), ("disabled", BG_PANEL)],
                  foreground=[("disabled", "#5a6b7b")])
        style.configure("Accent.TButton", background=ACCENT_DIM, foreground="#ffffff",
                        font=("Segoe UI Semibold", 9), padding=(16, 7))
        style.map("Accent.TButton", background=[("active", ACCENT)])
        style.configure("TEntry", fieldbackground=BG_PANEL, foreground=FG,
                        insertcolor=FG, bordercolor="#2a323d", padding=5)
        style.configure("TCombobox", fieldbackground=BG_PANEL, foreground=FG,
                        background=BG_PANEL, arrowcolor=FG, padding=4)
        style.map("TCombobox", fieldbackground=[("readonly", BG_PANEL)])
        style.configure("TCheckbutton", background=BG, foreground=FG)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        style.configure("TNotebook.Tab", background=BG_ALT, foreground=FG_DIM,
                        padding=(18, 8), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG_PANEL)],
                  foreground=[("selected", FG)])
        style.configure("Treeview", background=BG_PANEL, fieldbackground=BG_PANEL,
                        foreground=FG, borderwidth=0, rowheight=24)
        style.configure("Treeview.Heading", background=BG_ALT, foreground=FG_DIM,
                        relief="flat", font=("Segoe UI Semibold", 9))
        style.map("Treeview.Heading", background=[("active", BG_ALT)])
        style.map("Treeview", background=[("selected", "#25384f")],
                  foreground=[("selected", "#ffffff")])
        style.configure("TProgressbar", background=ACCENT, troughcolor=BG_PANEL,
                        borderwidth=0, thickness=6)
        style.configure("TSeparator", background="#242c36")
        style.configure("TLabelframe", background=BG, foreground=FG_DIM,
                        bordercolor="#242c36")
        style.configure("TLabelframe.Label", background=BG, foreground=FG_DIM)

    # ------------------------------------------------------------------ #
    # Layout
    # ------------------------------------------------------------------ #
    def _build_layout(self):
        header = ttk.Frame(self.root)
        header.pack(fill=X, padx=16, pady=(12, 4))

        left = ttk.Frame(header)
        left.pack(side=LEFT)
        ttk.Label(left, text=APP_NAME, style="H1.TLabel").pack(anchor="w")
        ttk.Label(left, text=f"v{APP_VERSION}  ·  {APP_TAGLINE}",
                  style="Dim.TLabel").pack(anchor="w")

        right = ttk.Frame(header)
        right.pack(side=RIGHT)
        self.btn_scan = ttk.Button(right, text="Run Scan", style="Accent.TButton",
                                   command=self.start_scan)
        self.btn_scan.pack(side=LEFT, padx=(0, 6))
        self.btn_cancel = ttk.Button(right, text="Cancel", command=self.cancel_scan,
                                     state="disabled")
        self.btn_cancel.pack(side=LEFT, padx=(0, 6))
        ttk.Button(right, text="Export Report", command=self.export_report).pack(side=LEFT, padx=(0, 6))
        ttk.Button(right, text="Reload Plugins", command=self.reload_plugins).pack(side=LEFT)

        ttk.Separator(self.root).pack(fill=X, padx=16, pady=(8, 8))

        self.progress = ttk.Progressbar(self.root, variable=self.var_progress,
                                        mode="determinate", maximum=100)
        self.progress.pack(fill=X, padx=16, pady=(0, 2))

        status_bar = ttk.Frame(self.root)
        status_bar.pack(fill=X, padx=16, pady=(0, 6))
        ttk.Label(status_bar, textvariable=self.var_status,
                  style="Dim.TLabel").pack(side=LEFT)
        self.counts_label = ttk.Label(status_bar, text="", style="Dim.TLabel")
        self.counts_label.pack(side=RIGHT)

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill=BOTH, expand=True, padx=16, pady=(0, 12))

        self._build_scan_tab()
        self._build_findings_tab()
        self._build_poc_tab()
        self._build_hostscan_tabs()
        self._build_modules_tab()
        self._build_log_tab()
        self._build_about_tab()

    # ------------------------------------------------------------------ #
    def _build_scan_tab(self):
        outer = ttk.Frame(self.nb)
        self.scan_tab = outer
        self.nb.add(outer, text="  Scan  ")

        # --- target ---------------------------------------------------- #
        box = ttk.LabelFrame(outer, text=" Target ")
        box.pack(fill=X, padx=14, pady=(14, 8))

        row = ttk.Frame(box)
        row.pack(fill=X, padx=12, pady=10)
        ttk.Label(row, text="Path", width=8).pack(side=LEFT)
        self.entry_target = ttk.Entry(row, textvariable=self.var_target)
        self.entry_target.pack(side=LEFT, fill=X, expand=True, padx=(0, 8))
        ttk.Button(row, text="Folder...", command=self.pick_folder).pack(side=LEFT, padx=2)
        ttk.Button(row, text="File...", command=self.pick_file).pack(side=LEFT, padx=2)

        row2 = ttk.Frame(box)
        row2.pack(fill=X, padx=12, pady=(0, 6))
        ttk.Label(row2, text="Include", width=8).pack(side=LEFT)
        ttk.Entry(row2, textvariable=self.var_include).pack(side=LEFT, fill=X, expand=True,
                                                           padx=(0, 8))
        ttk.Label(row2, text="Exclude", width=8).pack(side=LEFT)
        ttk.Entry(row2, textvariable=self.var_exclude).pack(side=LEFT, fill=X, expand=True)
        ttk.Label(box, text="Glob patterns, comma separated. Example include: *.py, *.php   "
                            "exclude: tests/*, vendor/*",
                  style="Dim.TLabel").pack(anchor="w", padx=20, pady=(0, 10))

        # --- options + plugins ----------------------------------------- #
        mid = ttk.Frame(outer)
        mid.pack(fill=BOTH, expand=True, padx=14, pady=(0, 8))

        left = ttk.LabelFrame(mid, text=" Options ")
        left.pack(side=LEFT, fill=Y, padx=(0, 8))
        body = ttk.Frame(left)
        body.pack(fill=X, padx=12, pady=10)

        sevrow = ttk.Frame(body)
        sevrow.pack(fill=X, pady=(0, 8))
        ttk.Label(sevrow, text="Minimum severity").pack(anchor="w")
        ttk.Combobox(sevrow, textvariable=self.var_minsev, state="readonly",
                     values=["info", "low", "medium", "high", "critical"],
                     width=16).pack(anchor="w", pady=(2, 0))

        ttk.Checkbutton(body, text="Recurse into subfolders",
                        variable=self.var_recursive).pack(anchor="w", pady=2)
        ttk.Checkbutton(body, text="Open HTML report when finished",
                        variable=self.var_open_report).pack(anchor="w", pady=2)

        ttk.Separator(body).pack(fill=X, pady=8)
        ttk.Label(body, text="Quick choose", style="H2.TLabel").pack(anchor="w")
        quick = ttk.Frame(body)
        quick.pack(fill=X, pady=(4, 0))
        ttk.Button(quick, text="All", width=7,
                   command=lambda: self._set_all_plugins(True)).pack(side=LEFT, padx=(0, 4))
        ttk.Button(quick, text="None", width=7,
                   command=lambda: self._set_all_plugins(False)).pack(side=LEFT, padx=(0, 4))

        right = ttk.LabelFrame(mid, text=" Modules to run ")
        right.pack(side=LEFT, fill=BOTH, expand=True)
        self.plugin_frame = ttk.Frame(right)
        self.plugin_frame.pack(fill=BOTH, expand=True, padx=12, pady=10)

    # ------------------------------------------------------------------ #
    def _build_findings_tab(self):
        outer = ttk.Frame(self.nb)
        self.findings_tab = outer
        self.nb.add(outer, text="  Findings  ")

        bar = ttk.Frame(outer)
        bar.pack(fill=X, padx=14, pady=(12, 6))
        ttk.Label(bar, text="Filter", style="H2.TLabel").pack(side=LEFT, padx=(0, 8))
        ent = ttk.Entry(bar, textvariable=self.var_filter_text, width=34)
        ent.pack(side=LEFT, padx=(0, 10))
        ent.bind(_key("KeyRelease"), lambda e: self.refresh_findings())
        ttk.Label(bar, text="Severity").pack(side=LEFT, padx=(0, 6))
        cb = ttk.Combobox(bar, textvariable=self.var_filter_sev, state="readonly",
                          width=12, values=["all", "critical", "high", "medium", "low", "info"])
        cb.pack(side=LEFT, padx=(0, 10))
        cb.bind(_ev("ComboboxSelected"), lambda e: self.refresh_findings())
        ttk.Button(bar, text="Clear", command=self._clear_filters).pack(side=LEFT)
        self.findings_count = ttk.Label(bar, text="", style="Dim.TLabel")
        self.findings_count.pack(side=RIGHT)

        columns = ("sev", "title", "location", "category", "cwe", "confidence")
        self.tree = ttk.Treeview(outer, columns=columns, show="headings", selectmode="browse")
        headings = {
            "sev": ("Sev", 62), "title": ("Finding", 470), "location": ("Location", 300),
            "category": ("Category", 120), "cwe": ("CWE", 82), "confidence": ("Conf", 62),
        }
        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text,
                              command=lambda c=col: self._sort_tree(c))
            self.tree.column(col, width=width, anchor="w",
                             stretch=(col == "title"))
        for sev, color in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.tag_configure("odd", background="#182029")

        scroll = ttk.Scrollbar(outer, orient=VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side=LEFT, fill=BOTH, expand=True, padx=(14, 0), pady=(0, 10))
        scroll.pack(side=LEFT, fill=Y, pady=(0, 10))
        self.tree.bind(_key("Double-1"), self._open_finding_detail)
        self.tree.bind(_key("Return"), self._open_finding_detail)

        hint = ttk.Label(outer, text="Double-click a row for full detail, evidence and fix",
                         style="Dim.TLabel")
        hint.pack(side="bottom", anchor="w", padx=16, pady=(0, 12))

        self._sort_state = {}

    # ------------------------------------------------------------------ #
    def _build_poc_tab(self):
        """Host the active verification tab. Missing poc package is survivable."""
        try:
            from .poc_tab import PocTab
        except Exception:
            self.startup_errors.append(
                "PoC tab unavailable:\n" + traceback.format_exc(limit=3))
            frame = ttk.Frame(self.nb)
            ttk.Label(frame, text="PoC modules are not installed - see the Log tab.",
                      style="Dim.TLabel").pack(anchor="w", padx=16, pady=16)
            self.nb.add(frame, text="  PoC  ")
            self.poc_tab = None
            return
        self.poc_tab = PocTab(self.nb, app=self)
        self.nb.add(self.poc_tab, text="  PoC  ")

    # ------------------------------------------------------------------ #
    def _build_hostscan_tabs(self):
        """Add the external host scan and report diff tabs.

        A broken import or widget build must not take the static scanner or
        PoC tab down, so each tab is handled separately.
        """
        try:
            from .hostscan_tab import HostDiffTab, HostScanTab
        except Exception:
            self.startup_errors.append(
                "Host scan tabs unavailable:\n"
                + traceback.format_exc(limit=3))
            for title in ("  Host Scan  ", "  Host Diff  "):
                frame = ttk.Frame(self.nb)
                ttk.Label(
                    frame,
                    text="Host scan is not available - see the Log tab.",
                    style="Dim.TLabel").pack(anchor="w", padx=16, pady=16)
                self.nb.add(frame, text=title)
            self.hostscan_tab = None
            self.hostdiff_tab = None
            return

        try:
            self.hostscan_tab = HostScanTab(self.nb, app=self)
            self.nb.add(self.hostscan_tab, text="  Host Scan  ")
        except Exception:
            self.startup_errors.append(
                "Host Scan tab unavailable:\n"
                + traceback.format_exc(limit=3))
            frame = ttk.Frame(self.nb)
            ttk.Label(frame,
                      text="Host Scan tab is not available - see the Log tab.",
                      style="Dim.TLabel").pack(anchor="w", padx=16, pady=16)
            self.nb.add(frame, text="  Host Scan  ")
            self.hostscan_tab = None

        try:
            self.hostdiff_tab = HostDiffTab(self.nb, app=self)
            self.nb.add(self.hostdiff_tab, text="  Host Diff  ")
        except Exception:
            self.startup_errors.append(
                "Host Diff tab unavailable:\n"
                + traceback.format_exc(limit=3))
            frame = ttk.Frame(self.nb)
            ttk.Label(frame,
                      text="Host Diff tab is not available - see the Log tab.",
                      style="Dim.TLabel").pack(anchor="w", padx=16, pady=16)
            self.nb.add(frame, text="  Host Diff  ")
            self.hostdiff_tab = None

    # ------------------------------------------------------------------ #
    def _build_modules_tab(self):
        outer = ttk.Frame(self.nb)
        self.modules_tab = outer
        self.nb.add(outer, text="  Modules  ")

        info = ttk.Label(
            outer,
            text="Every feature is a plugin. Drop a new folder into "
                 "plugins\\ and press \"Reload Plugins\" - no code changes needed.",
            style="Dim.TLabel")
        info.pack(anchor="w", padx=16, pady=(14, 8))

        cols = ("name", "id", "version", "category", "status", "description")
        self.mod_tree = ttk.Treeview(outer, columns=cols, show="headings")
        for col, text, width in (
                ("name", "Module", 250), ("id", "ID", 170), ("version", "Version", 70),
                ("category", "Category", 110), ("status", "Status", 90),
                ("description", "Description", 520)):
            self.mod_tree.heading(col, text=text)
            self.mod_tree.column(col, width=width, anchor="w",
                                 stretch=(col == "description"))
        self.mod_tree.tag_configure("bad", foreground=ERR)
        self.mod_tree.tag_configure("good", foreground=FG)
        self.mod_tree.pack(fill=BOTH, expand=True, padx=16, pady=(0, 10))

    # ------------------------------------------------------------------ #
    def _build_log_tab(self):
        outer = ttk.Frame(self.nb)
        self.log_tab = outer
        self.nb.add(outer, text="  Log  ")

        bar = ttk.Frame(outer)
        bar.pack(fill=X, padx=14, pady=(12, 4))
        ttk.Button(bar, text="Clear", command=lambda: self._clear_log()).pack(side=LEFT)
        ttk.Button(bar, text="Copy", command=self._copy_log).pack(side=LEFT, padx=6)

        wrap = ttk.Frame(outer)
        wrap.pack(fill=BOTH, expand=True, padx=14, pady=(0, 12))
        self.log_text = tk.Text(wrap, bg="#0c1116", fg="#c8d4e0", insertbackground=FG,
                                font=(MONO[0], 9), relief="flat", wrap="none",
                                padx=10, pady=8)
        sb = ttk.Scrollbar(wrap, orient=VERTICAL, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        self.log_text.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)

    # ------------------------------------------------------------------ #
    def _build_about_tab(self):
        outer = ttk.Frame(self.nb)
        self.about_tab = outer
        self.nb.add(outer, text="  About  ")

        wrap = ttk.Frame(outer)
        wrap.pack(fill=BOTH, expand=True, padx=24, pady=20)

        ttk.Label(wrap, text=f"{APP_NAME} {APP_VERSION}", style="H1.TLabel").pack(anchor="w")
        ttk.Label(wrap, text="Security analyzer for applications and websites "
                             "you own or are authorised to test.",
                  style="Dim.TLabel").pack(anchor="w", pady=(2, 16))

        about = (
            "What it does\n"
            "  Reads the source tree of an app (PHP, JS/TS, Python, Java, Go, Ruby,\n"
            "  C#, .NET, config files, dependency manifests) and reports weaknesses:\n"
            "  injection, XSS, secrets, broken access control, unsafe configuration,\n"
            "  vulnerable dependencies and supply-chain risks.\n\n"
            "PoC mode\n"
            "  The PoC tab is opt-in and active: it sends rate-limited requests to a\n"
            "  running instance you own, confirms a finding with a marker or a\n"
            "  differential, and writes a reproducible artifact (curl, shell, HTML).\n"
            "  Active runs need an ownership confirmation, a scope allowlist and a\n"
            "  request cap (default 200, maximum 500), and show a dry-run plan\n"
            "  summary before the first request. Bootstrap and auto-login traffic\n"
            "  use the same scope check, request limit and plan summary; browser\n"
            "  subresources count toward the limit, later requests stop when it\n"
            "  is reached, and a failed route filter falls back to one request\n"
            "  or skips the page when no budget is left. Replay,\n"
            "  GUI sqlmap follow-up and active --poc-follow use the same guard\n"
            "  before sending. Defaults are\n"
            "  GET/HEAD/OPTIONS\n"
            "  only, same-origin crawl, redirects not followed. Supply a cookie or\n"
            "  header for authenticated areas, and --state-changing for POST probes.\n"
            "  The static tabs stay fully offline.\n\n"
            "Login\n"
            "  Give the login URL directly, or tick Auto and let the engine find the\n"
            "  form: the target page first, then at most two login-ish links. A manual\n"
            "  URL always wins over discovery. Submitting the form is a POST, so it\n"
            "  happens even with --state-changing off. A captcha field is left empty,\n"
            "  so a session from such a form is reported as unproven rather than good.\n\n"
            "Host scan and Host diff\n"
            "  The Host Scan tab runs an external, read-only TCP connect scan and\n"
            "  protocol banner check against hosts you own. Optional CVE matching\n"
            "  uses NVD, CISA KEV, FIRST EPSS and vendor advisories with a local\n"
            "  cache. The Jalur Masuk sub-tab shows CVE and exposure cards (RDP, SMB,\n"
            "  FTP, Telnet, databases and more) with safe evidence and fixes.\n"
            "  Reports are written as host-report.json and host-report.md in the\n"
            "  chosen output folder or host_out/. The Host Diff tab compares two\n"
            "  host-report.json files without network access and can write\n"
            "  host-diff.json and host-diff.md.\n\n"
            "How features are added later\n"
            "  Every check is a plugin under plugins\\ (static) or poc\\plugins\\\n"
            "  (active). Each plugin is one Python package exposing a subclass. Add a\n"
            "  folder, press Reload Plugins, and the new check is available. See\n"
            "  plugins\\example_plugin\\ and docs\\PLUGIN_GUIDE.md, or docs\\POC_GUIDE.md\n"
            "  for the active API.\n\n"
            "What it is not\n"
            "  Findings are leads to verify, not proven exploits. Confirm each one\n"
            "  before you act on it, and fix in priority order: critical and high\n"
            "  first. The PoC tab covers a slice of classes; blind SSRF, stored XSS,\n"
            "  race conditions and business logic still need a human.\n\n"
            "Scope\n"
            "  Only test what you own or are authorised to assess. Static scans never\n"
            "  modify files; PoC runs only send requests and write into poc_out\\."
        )
        txt = tk.Text(wrap, bg=BG_PANEL, fg=FG, relief="flat", font=(MONO[0], 9),
                      wrap="word", padx=14, pady=12, height=22)
        txt.insert("1.0", about)
        txt.configure(state="disabled")
        txt.pack(fill=BOTH, expand=True)

        btns = ttk.Frame(wrap)
        btns.pack(fill=X, pady=(10, 0))
        ttk.Button(btns, text="Open project folder",
                   command=lambda: open_path(str(self.base))).pack(side=LEFT)
        ttk.Button(btns, text="Open plugins folder",
                   command=lambda: open_path(str(self.base / "plugins"))).pack(side=LEFT, padx=8)
        ttk.Button(btns, text="Open plugin guide",
                   command=lambda: open_path(str(self.base / "docs" / "PLUGIN_GUIDE.md"))
                   ).pack(side=LEFT)
        ttk.Button(btns, text="Open PoC guide",
                   command=lambda: open_path(str(self.base / "docs" / "POC_GUIDE.md"))
                   ).pack(side=LEFT, padx=8)

    # ------------------------------------------------------------------ #
    # Plugin list
    # ------------------------------------------------------------------ #
    def _populate_plugins(self):
        for w in self.plugin_frame.winfo_children():
            w.destroy()
        self.plugin_vars.clear()

        records = list(self.registry.records.values())
        if not records:
            ttk.Label(self.plugin_frame,
                      text="No plugins found in the plugins folder.",
                      style="Dim.TLabel").pack(anchor="w")
            return

        for rec in records:
            p = rec.plugin
            row = ttk.Frame(self.plugin_frame)
            row.pack(fill=X, pady=1)
            var = BooleanVar(value=p.enabled_by_default and rec.available)
            self.plugin_vars[p.id] = var
            cb = ttk.Checkbutton(row, variable=var)
            cb.pack(side=LEFT)
            if not rec.available:
                cb.state(["disabled"])
            label = ttk.Label(row, text=p.name, style="H2.TLabel")
            label.pack(side=LEFT)
            ttk.Label(row, text=f"  v{p.version} · {p.category}",
                      style="Dim.TLabel").pack(side=LEFT)
            if not rec.available:
                ttk.Label(row, text="  unavailable", foreground=ERR).pack(side=LEFT)

        if self.registry.load_errors:
            ttk.Separator(self.plugin_frame).pack(fill=X, pady=8)
            ttk.Label(self.plugin_frame, text="Plugin load problems:",
                      foreground=ERR).pack(anchor="w")
            for err in self.registry.load_errors[:6]:
                ttk.Label(self.plugin_frame, text=err.splitlines()[0][:140],
                          style="Dim.TLabel").pack(anchor="w")

    def _set_all_plugins(self, value: bool):
        for pid, var in self.plugin_vars.items():
            rec = self.registry.records.get(pid)
            if rec and rec.available:
                var.set(value)

    def _populate_modules(self):
        for item in self.mod_tree.get_children():
            self.mod_tree.delete(item)
        for row in self.registry.catalogue():
            status = "ready" if row["available"] else "error"
            self.mod_tree.insert(
                "", END,
                values=(row["name"], row["id"], row["version"], row["category"],
                        status, row["description"][:200]),
                tags=("good",) if row["available"] else ("bad",),
            )
        for err in self.registry.load_errors:
            self.mod_tree.insert("", END, values=("(load error)", "", "", "", "error",
                                                  err.splitlines()[0][:200]),
                                 tags=("bad",))

    # ------------------------------------------------------------------ #
    # Target pickers
    # ------------------------------------------------------------------ #
    def pick_folder(self):
        d = filedialog.askdirectory(title="Select the project folder to scan")
        if d:
            self.var_target.set(d)

    def pick_file(self):
        f = filedialog.askopenfilename(title="Select a file to scan")
        if f:
            self.var_target.set(f)

    # ------------------------------------------------------------------ #
    # Scanning
    # ------------------------------------------------------------------ #
    def start_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            return
        target = self.var_target.get().strip()
        if not target:
            messagebox.showinfo(APP_NAME, "Choose a folder or file to scan first.")
            return
        if not Path(target).exists():
            messagebox.showerror(APP_NAME, f"Path not found:\n{target}")
            return

        selected = [pid for pid, var in self.plugin_vars.items() if var.get()]
        if not selected:
            messagebox.showinfo(APP_NAME, "Select at least one module to run.")
            return

        include = self._split_globs(self.var_include.get())
        exclude = self._split_globs(self.var_exclude.get())

        opts = ScanOptions(
            path=target,
            include=include or None,
            exclude=exclude or None,
            plugin_ids=selected,
            min_severity=self.var_minsev.get(),
        )

        self.var_progress.set(0)
        self.var_status.set("Starting scan...")
        self.counts_label.configure(text="")
        self.btn_scan.state(["disabled"])
        self.btn_cancel.state(["!disabled"])
        self._clear_log()
        self._log(f"=== {APP_NAME} {APP_VERSION} scan ===")
        self.nb.select(self.log_tab)

        def worker():
            try:
                report = self.engine.scan(
                    opts,
                    on_log=lambda m: self.ui_queue.put(("log", m)),
                    on_progress=lambda d, t, m: self.ui_queue.put(("progress", d, t, m)),
                )
                self.ui_queue.put(("done", report))
            except Exception:
                self.ui_queue.put(("error", traceback.format_exc()))

        self.scan_thread = threading.Thread(target=worker, name="scan", daemon=True)
        self.scan_thread.start()

    def cancel_scan(self):
        self.engine.cancel()
        self.var_status.set("Cancelling...")
        self._log("!! cancel requested")

    @staticmethod
    def _split_globs(text: str) -> List[str]:
        return [p.strip() for p in text.replace(";", ",").split(",") if p.strip()]

    # ------------------------------------------------------------------ #
    # Queue pump (worker -> UI)
    # ------------------------------------------------------------------ #
    def _drain_queue(self):
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]
                if kind == "log":
                    self._log(msg[1])
                elif kind == "progress":
                    _, done, total, label = msg
                    if total:
                        self.var_progress.set(done / total * 100)
                    if label:
                        self.var_status.set(label)
                elif kind == "done":
                    self._on_scan_done(msg[1])
                elif kind == "error":
                    self._on_scan_error(msg[1])
        except queue.Empty:
            pass
        self.root.after(80, self._drain_queue)

    def _on_scan_done(self, report):
        self.report = report
        self.var_progress.set(100)
        self.btn_scan.state(["!disabled"])
        self.btn_cancel.state(["disabled"])

        counts = report.counts()
        summary = "  ·  ".join(
            f"{counts[s.value]} {s.value}" for s in Severity if counts.get(s.value)
        ) or "no findings"
        self.var_status.set(
            f"Scan finished in {report.duration:.1f}s  ·  {report.files_scanned} files  ·  {summary}"
        )
        self.counts_label.configure(
            text=f"critical {counts['critical']}  high {counts['high']}  "
                 f"medium {counts['medium']}  low {counts['low']}  info {counts['info']}"
        )

        errors = [r for r in report.results if not r.ok and not r.cancelled]
        for r in errors:
            self._log(f"ERROR in {r.plugin_name}: {(r.error or '').splitlines()[0]}")

        self.refresh_findings()
        self.nb.select(self.findings_tab)

        if self.var_open_report.get() and report.findings:
            self._export_and_open("html")

    def _on_scan_error(self, tb: str):
        self.btn_scan.state(["!disabled"])
        self.btn_cancel.state(["disabled"])
        self.var_status.set("Scan failed")
        self._log(tb)
        messagebox.showerror(APP_NAME, "The scan crashed. Details are in the Log tab.")

    # ------------------------------------------------------------------ #
    # Findings view
    # ------------------------------------------------------------------ #
    def refresh_findings(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._findings_by_iid.clear()
        if not self.report:
            self.findings_count.configure(text="")
            return

        needle = self.var_filter_text.get().strip().lower()
        sev_filter = self.var_filter_sev.get()

        rows: List[Finding] = []
        for f in self.report.sorted_findings():
            if sev_filter != "all" and f.severity.value != sev_filter:
                continue
            if needle:
                haystack = " ".join([
                    f.title, f.file, f.category, f.cwe, f.description, f.plugin_id,
                    " ".join(f.tags or []),
                ]).lower()
                if needle not in haystack:
                    continue
            rows.append(f)

        self.filtered_findings = rows
        for i, f in enumerate(rows):
            tags = [f.severity.value]
            if i % 2:
                tags.append("odd")
            iid = self.tree.insert(
                "", END, tags=tags,
                values=(severity_chip(f.severity.value), f.title,
                        f.location(), f.category, f.cwe, f.confidence),
            )
            self._findings_by_iid[iid] = f

        total = len(self.report.findings)
        self.findings_count.configure(
            text=f"showing {len(rows)} of {total}"
        )

    def _clear_filters(self):
        self.var_filter_text.set("")
        self.var_filter_sev.set("all")
        self.refresh_findings()

    def _sort_tree(self, col: str):
        reverse = self._sort_state.get(col, False)
        self._sort_state[col] = not reverse
        keymap = {
            "sev": lambda f: -f.severity.rank,
            "title": lambda f: f.title.lower(),
            "location": lambda f: f.location().lower(),
            "category": lambda f: f.category.lower(),
            "cwe": lambda f: f.cwe,
            "confidence": lambda f: f.confidence,
        }
        self.filtered_findings.sort(key=keymap.get(col, lambda f: 0), reverse=reverse)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._findings_by_iid.clear()
        for i, f in enumerate(self.filtered_findings):
            tags = [f.severity.value] + (["odd"] if i % 2 else [])
            iid = self.tree.insert(
                "", END, tags=tags,
                values=(severity_chip(f.severity.value), f.title, f.location(),
                        f.category, f.cwe, f.confidence))
            self._findings_by_iid[iid] = f

    def _open_finding_detail(self, event=None):
        sel = self.tree.selection()
        if not sel:
            return
        f = self._findings_by_iid.get(sel[0])
        if not f:
            return
        FindingDialog(self.root, f, self.base)

    # ------------------------------------------------------------------ #
    # Export
    # ------------------------------------------------------------------ #
    def export_report(self):
        if not self.report or not self.report.findings:
            messagebox.showinfo(APP_NAME, "Run a scan first - there is no report to export.")
            return

        dlg = tk.Toplevel(self.root)
        dlg.title("Export report")
        dlg.configure(bg=BG)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.geometry("420x260")
        dlg.resizable(False, False)

        ttk.Label(dlg, text="Choose a format", style="H1.TLabel").pack(anchor="w", padx=18, pady=(16, 2))
        ttk.Label(dlg, text="JSON for tooling · Markdown for tickets · HTML for people · "
                            "SARIF for CI",
                  style="Dim.TLabel").pack(anchor="w", padx=18, pady=(0, 12))

        for key, label, desc in (
                ("html", "HTML report", "self-contained, opens in any browser"),
                ("md", "Markdown report", "paste into a PR, ticket or docs page"),
                ("json", "JSON export", "machine readable, diff between runs"),
                ("sarif", "SARIF 2.1.0", "GitHub code scanning / Azure DevOps")):
            row = ttk.Frame(dlg)
            row.pack(fill=X, padx=18, pady=3)
            ttk.Button(row, text=label, width=18,
                       command=lambda k=key: (dlg.destroy(), self._export(k))
                       ).pack(side=LEFT)
            ttk.Label(row, text=desc, style="Dim.TLabel").pack(side=LEFT, padx=(8, 0))

        ttk.Button(dlg, text="Cancel", command=dlg.destroy).pack(anchor="e", padx=18, pady=12)

    def _export(self, fmt: str):
        exts = {"html": ".html", "md": ".md", "json": ".json", "sarif": ".sarif"}
        default = f"xhackguard-report-{time.strftime('%Y%m%d-%H%M%S')}{exts[fmt]}"
        path = filedialog.asksaveasfilename(
            title="Save report", defaultextension=exts[fmt],
            initialfile=default, initialdir=str(Path.home() / "Documents"),
            filetypes=[(fmt.upper(), "*" + exts[fmt]), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            fn = {"html": export_html, "md": export_markdown,
                  "json": export_json, "sarif": export_sarif}[fmt]
            fn(self.report, path)
        except Exception:
            messagebox.showerror(APP_NAME, "Export failed:\n" + traceback.format_exc(limit=2))
            return
        self._log(f"report written: {path}")
        self.var_status.set(f"Report saved: {path}")
        if fmt == "html" and messagebox.askyesno(APP_NAME, "Report saved. Open it now?"):
            open_path(path)
        else:
            messagebox.showinfo(APP_NAME, f"Report saved:\n{path}")

    def _export_and_open(self, fmt: str):
        out = self.base / "reports_out"
        out.mkdir(exist_ok=True)
        path = out / f"report-{time.strftime('%Y%m%d-%H%M%S')}.{fmt}"
        try:
            {"html": export_html, "md": export_markdown,
             "json": export_json, "sarif": export_sarif}[fmt](self.report, str(path))
            open_path(str(path))
        except Exception:
            self._log("auto-export failed: " + traceback.format_exc(limit=2))

    # ------------------------------------------------------------------ #
    # Plugins reload
    # ------------------------------------------------------------------ #
    def reload_plugins(self):
        try:
            self.registry.discover()
        except Exception:
            messagebox.showerror(APP_NAME, "Plugin reload failed:\n"
                                 + traceback.format_exc(limit=3))
            return
        self._populate_plugins()
        self._populate_modules()
        if self.poc_tab is not None:
            try:
                self.poc_tab.reload_modules()
                for err in self.poc_tab.registry.errors:
                    self._log("poc module error: " + err.splitlines()[0])
            except Exception:
                self._log("poc module reload failed: "
                          + traceback.format_exc(limit=2))
        n = len(self.registry.records)
        self.var_status.set(f"{n} module(s) loaded")
        self._log(f"plugins reloaded: {n} module(s)")
        for err in self.registry.load_errors:
            self._log("plugin error: " + err.splitlines()[0])

    # ------------------------------------------------------------------ #
    # Log helpers
    # ------------------------------------------------------------------ #
    def _log(self, message: str):
        self.log_text.configure(state="normal")
        self.log_text.insert(END, f"{time.strftime('%H:%M:%S')}  {message}\n")
        self.log_text.see(END)
        self.log_text.configure(state="disabled")

    def _clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", END)
        self.log_text.configure(state="disabled")

    def _copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log_text.get("1.0", END))
        self.var_status.set("Log copied to clipboard")


# --------------------------------------------------------------------------- #
# Finding detail dialog
# --------------------------------------------------------------------------- #
class FindingDialog:
    def __init__(self, parent, finding: Finding, base: Path):
        self.finding = finding
        self.base = base

        dlg = tk.Toplevel(parent)
        self.dlg = dlg
        dlg.title(finding.title[:90])
        dlg.configure(bg=BG)
        dlg.geometry("820x680")
        dlg.transient(parent)

        head = ttk.Frame(dlg)
        head.pack(fill=X, padx=20, pady=(18, 8))

        chip = tk.Label(head, text=severity_chip(finding.severity.value).upper(),
                        bg=SEV_COLOR.get(finding.severity.value, FG_DIM), fg="#0b0f14",
                        font=("Segoe UI Semibold", 9), padx=8, pady=2)
        chip.pack(side=LEFT, padx=(0, 10))
        ttk.Label(head, text=finding.title, style="H1.TLabel",
                  wraplength=680).pack(side=LEFT, anchor="w")

        meta = ttk.Frame(dlg)
        meta.pack(fill=X, padx=20)
        rows = [
            ("Location", finding.location()),
            ("Category", finding.category),
            ("CWE", finding.cwe or "-"),
            ("OWASP", finding.owasp or "-"),
            ("Confidence", finding.confidence),
            ("Detected by", finding.plugin_id),
        ]
        for i, (k, v) in enumerate(rows):
            ttk.Label(meta, text=k, width=12, style="Dim.TLabel").grid(
                row=i // 3, column=(i % 3) * 2, sticky="w", pady=2)
            ttk.Label(meta, text=str(v)[:70]).grid(
                row=i // 3, column=(i % 3) * 2 + 1, sticky="w", padx=(0, 18), pady=2)

        ttk.Separator(dlg).pack(fill=X, padx=20, pady=12)

        body_wrap = ttk.Frame(dlg)
        body_wrap.pack(fill=BOTH, expand=True, padx=20, pady=(0, 8))

        text = tk.Text(body_wrap, bg=BG_PANEL, fg=FG, relief="flat", wrap="word",
                       font=("Segoe UI", 9), padx=14, pady=12,
                       insertbackground=FG)
        sb = ttk.Scrollbar(body_wrap, orient=VERTICAL, command=text.yview)
        text.configure(yscrollcommand=sb.set)
        text.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)

        def section(title, content, mono=False):
            if not content:
                return
            text.insert(END, f"{title}\n", ("h",))
            text.insert(END, f"{content}\n\n", ("mono",) if mono else ())

        text.tag_configure("h", font=("Segoe UI Semibold", 10), foreground=ACCENT,
                           spacing1=8, spacing3=4)
        text.tag_configure("mono", font=(MONO[0], 9), background="#12181f",
                           lmargin1=8, lmargin2=8, spacing3=2)

        section("DESCRIPTION", finding.description)
        section("IMPACT", finding.impact)
        section("EVIDENCE", (finding.evidence or "").strip()[:6000], mono=True)
        section("REMEDIATION", finding.remediation)
        if finding.references:
            section("REFERENCES", "\n".join(finding.references))
        if finding.tags:
            section("TAGS", ", ".join(finding.tags))
        text.configure(state="disabled")

        footer = ttk.Frame(dlg)
        footer.pack(fill=X, padx=20, pady=(4, 16))
        ttk.Button(footer, text="Copy details",
                   command=self._copy).pack(side=LEFT)
        if finding.file:
            ttk.Button(footer, text="Open containing folder",
                       command=self._open_folder).pack(side=LEFT, padx=8)
        ttk.Button(footer, text="Close", command=dlg.destroy).pack(side=RIGHT)

    def _copy(self):
        f = self.finding
        text = (
            f"{f.title}\n"
            f"Severity: {f.severity.value}\n"
            f"Location: {f.location()}\n"
            f"CWE: {f.cwe}   OWASP: {f.owasp}\n\n"
            f"Description:\n{f.description}\n\n"
            f"Impact:\n{f.impact}\n\n"
            f"Evidence:\n{f.evidence}\n\n"
            f"Remediation:\n{f.remediation}\n"
        )
        self.dlg.clipboard_clear()
        self.dlg.clipboard_append(text)

    def _open_folder(self):
        f = self.finding
        p = Path(f.file)
        if not p.is_absolute():
            p = self.base / f.file
        folder = p.parent if p.suffix else p
        if folder.exists():
            open_path(str(folder))


# --------------------------------------------------------------------------- #
def run():
    root = Tk()
    try:
        root.iconbitmap(default="")
    except Exception:
        pass
    XHackGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    run()
