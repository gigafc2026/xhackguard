"""Host Scan and Host Diff tabs for the desktop GUI.

The Host Scan tab runs the external read-only host scan (stage 1), optional
CVE matching (stage 2), and builds Jalur Masuk cards (CVE and exposure). The
Host Diff tab compares two existing host-report.json files without network
access. Both tabs call the headless helpers in hostscan/gui_backend.py, which
wrap the shared pipeline in hostscan/service.py; worker threads never touch
Tk widgets directly.
"""

from __future__ import annotations

import queue
import threading
import traceback
import webbrowser
from pathlib import Path
from tkinter import (BOTH, END, LEFT, RIGHT, VERTICAL, X, Y, filedialog,
                     messagebox, ttk)
import tkinter as tk

from hostscan.diff import DiffError
from hostscan.scanner import (DEFAULT_JITTER, DEFAULT_RATE, DEFAULT_TIMEOUT,
                               DEFAULT_WORKERS)
from hostscan.scope import MAX_HOSTS_DEFAULT
from hostscan.service import (
    DEFAULT_CVE_CACHE,
    DEFAULT_CVE_MAX_AGE_HOURS,
    FAIL_ON_CHOICES,
)
from hostscan.gui_backend import (
    HostScanInputError,
    build_accepted_rows,
    build_entry_rows,
    build_port_rows,
    diff_rows,
    diff_summary_text,
    entry_summary_text,
    format_accepted_detail,
    format_diff_text,
    format_entry_card,
    format_port_detail,
    format_scan_text,
    parse_scan_request,
    run_host_diff,
    run_host_scan,
    scan_summary_text,
)

BG = "#10151b"
BG_TEXT = "#0c1116"
FG = "#e6edf3"
FG_DIM = "#93a1b0"
ERR = "#e05252"
CONF_COLOR = {
    "high": "#ff9558",
    "medium": "#e8bf4a",
    "low": "#5aa9f0",
}

LT = chr(60)
GT = chr(62)


def _ev(name: str) -> str:
    """Virtual Tk event name, built without literal angle brackets."""
    return LT * 2 + name + GT * 2


def _open_path(path: str) -> None:
    """Open a file or folder with the OS handler registered in ui.app."""
    try:
        from .app import open_path
        open_path(path)
    except Exception:
        try:
            webbrowser.open(Path(path).resolve().as_uri())
        except Exception:
            pass


class HostScanTab(ttk.Frame):
    """External host scan, CVE matching, Jalur Masuk cards and reports."""

    def __init__(self, master, app=None):
        super().__init__(master, padding=10)
        self.app = app
        self.queue: "queue.Queue[tuple]" = queue.Queue()
        self._result = None
        self._out_dir = None
        self._running = False
        self._worker = None
        self._cancel_event = None
        self._port_rows = {}
        self._entry_rows = {}
        self._accepted_rows = {}
        self._build()
        self.after(80, self._drain)

    def _base_dir(self) -> Path:
        base = getattr(self.app, "base", None)
        return Path(base) if base else Path.cwd()

    # ------------------------------------------------------------------ #
    # Layout
    # ------------------------------------------------------------------ #
    def _build(self):
        self.var_target = tk.StringVar()
        self.var_scope = tk.StringVar()
        self.var_ports = tk.StringVar()
        self.var_rate = tk.StringVar(value=f"{DEFAULT_RATE:g}")
        self.var_jitter = tk.StringVar(value=f"{DEFAULT_JITTER:g}")
        self.var_timeout = tk.StringVar(value=f"{DEFAULT_TIMEOUT:g}")
        self.var_workers = tk.StringVar(value=str(DEFAULT_WORKERS))
        self.var_max_hosts = tk.StringVar(value=str(MAX_HOSTS_DEFAULT))
        self.var_out = tk.StringVar()
        self.var_json = tk.StringVar()
        self.var_md = tk.StringVar()
        self.var_sarif = tk.StringVar()
        self.var_html = tk.StringVar()
        self.var_csv = tk.StringVar()
        self.var_zip = tk.StringVar()
        self.var_fail_on = tk.StringVar(value="none")
        self.var_baseline = tk.StringVar()
        self.var_exceptions = tk.StringVar()
        self.var_cve = tk.BooleanVar(value=False)
        self.var_cve_offline = tk.BooleanVar(value=False)
        self.var_cve_cache = tk.StringVar(value=DEFAULT_CVE_CACHE)
        self.var_cve_age = tk.StringVar(value=f"{DEFAULT_CVE_MAX_AGE_HOURS:g}")
        self.var_status = tk.StringVar(value="Ready")
        self.var_entry_summary = tk.StringVar(
            value="Jalur Masuk cards appear after a host scan.")

        # Row 1: target and optional scope file.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="Target").pack(side=LEFT)
        self.entry_target = ttk.Entry(row, textvariable=self.var_target)
        self.entry_target.pack(side=LEFT, fill=X, expand=True, padx=(4, 10))
        ttk.Label(row, text="Scope file (optional)").pack(side=LEFT)
        self.entry_scope = ttk.Entry(row, textvariable=self.var_scope, width=26)
        self.entry_scope.pack(side=LEFT, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_scope).pack(side=LEFT)

        # Row 2: ports and pacing.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="Ports").pack(side=LEFT)
        self.entry_ports = ttk.Entry(row, textvariable=self.var_ports)
        self.entry_ports.pack(side=LEFT, fill=X, expand=True, padx=(4, 10))
        for label, var, width in (
                ("Rate/s", self.var_rate, 6),
                ("Jitter s", self.var_jitter, 5),
                ("Timeout s", self.var_timeout, 5),
                ("Workers", self.var_workers, 4),
                ("Max hosts", self.var_max_hosts, 5)):
            ttk.Label(row, text=label).pack(side=LEFT)
            ttk.Entry(row, textvariable=var, width=width).pack(
                side=LEFT, padx=(4, 8))

        # Row 3: output folder and CVE matching toggles.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="Output folder").pack(side=LEFT)
        self.entry_out = ttk.Entry(row, textvariable=self.var_out)
        self.entry_out.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_out).pack(
            side=LEFT, padx=(0, 10))
        ttk.Checkbutton(row, text="Match CVEs", variable=self.var_cve).pack(
            side=LEFT, padx=(0, 6))
        ttk.Checkbutton(row, text="Offline cache only",
                        variable=self.var_cve_offline).pack(side=LEFT)

        # Row 4: optional custom JSON and Markdown report paths.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="JSON report (optional)").pack(side=LEFT)
        self.entry_json = ttk.Entry(row, textvariable=self.var_json, width=30)
        self.entry_json.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_json).pack(
            side=LEFT, padx=(0, 10))
        ttk.Label(row, text="MD report (optional)").pack(side=LEFT)
        self.entry_md = ttk.Entry(row, textvariable=self.var_md, width=30)
        self.entry_md.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_md).pack(side=LEFT)

        # Row 5: optional SARIF report path and fail threshold.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="SARIF report (optional)").pack(side=LEFT)
        self.entry_sarif = ttk.Entry(row, textvariable=self.var_sarif,
                                     width=30)
        self.entry_sarif.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_sarif).pack(
            side=LEFT, padx=(0, 10))
        ttk.Label(row, text="Fail on").pack(side=LEFT)
        self.cmb_fail_on = ttk.Combobox(
            row, textvariable=self.var_fail_on, values=FAIL_ON_CHOICES,
            state="readonly", width=10)
        self.cmb_fail_on.pack(side=LEFT, padx=(4, 10))
        ttk.Label(
            row,
            text="kev = CISA KEV; critical..low = CVSS; any = CVE or exposure",
            style="Dim.TLabel").pack(side=LEFT)

        # Row 5a: optional standalone HTML report and CSV inventory paths.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="HTML report (optional)").pack(side=LEFT)
        self.entry_html = ttk.Entry(row, textvariable=self.var_html, width=30)
        self.entry_html.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_html).pack(
            side=LEFT, padx=(0, 10))
        ttk.Label(row, text="CSV inventory (optional)").pack(side=LEFT)
        self.entry_csv = ttk.Entry(row, textvariable=self.var_csv, width=30)
        self.entry_csv.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_csv).pack(
            side=LEFT)

        # Row 5a2: optional ZIP bundle path.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="ZIP bundle (optional)").pack(side=LEFT)
        self.entry_zip = ttk.Entry(row, textvariable=self.var_zip, width=30)
        self.entry_zip.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_zip).pack(side=LEFT)

        # Row 5b: baseline report and exception file.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 5))
        ttk.Label(row, text="Baseline report (optional)").pack(side=LEFT)
        self.entry_baseline = ttk.Entry(row, textvariable=self.var_baseline,
                                        width=26)
        self.entry_baseline.pack(side=LEFT, fill=X, expand=True, padx=(4, 4))
        ttk.Button(row, text="Browse...", command=self._pick_baseline).pack(
            side=LEFT, padx=(0, 10))
        ttk.Label(row, text="Exceptions file (optional)").pack(side=LEFT)
        self.entry_exceptions = ttk.Entry(
            row, textvariable=self.var_exceptions, width=26)
        self.entry_exceptions.pack(side=LEFT, fill=X, expand=True,
                                   padx=(4, 4))
        ttk.Button(row, text="Browse...",
                   command=self._pick_exceptions).pack(side=LEFT)

        # Row 6: CVE cache settings and hint.
        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 4))
        ttk.Label(row, text="CVE cache").pack(side=LEFT)
        ttk.Entry(row, textvariable=self.var_cve_cache, width=24).pack(
            side=LEFT, padx=(4, 10))
        ttk.Label(row, text="Max cache age (hours)").pack(side=LEFT)
        ttk.Entry(row, textvariable=self.var_cve_age, width=6).pack(
            side=LEFT, padx=(4, 12))
        ttk.Label(
            row,
            text="Empty Ports = common TCP ports; empty Output = host_out/. "
                 "A scope file is authoritative when given.",
            style="Dim.TLabel").pack(side=LEFT)

        ttk.Label(
            self,
            text="Read-only external scan: TCP connect and protocol banners. "
                 "No exploit, login, brute force, or target change. "
                 "Scan only hosts you own or manage.",
            style="Dim.TLabel").pack(anchor="w", pady=(0, 5))

        actions = ttk.Frame(self)
        actions.pack(fill=X, pady=(0, 4))
        self.btn_run = ttk.Button(actions, text="Run Host Scan",
                                  style="Accent.TButton",
                                  command=self.start_scan)
        self.btn_run.pack(side=LEFT)
        self.btn_stop = ttk.Button(actions, text="Stop", command=self.stop_scan,
                                   state="disabled")
        self.btn_stop.pack(side=LEFT, padx=(6, 10))
        self.btn_open_dir = ttk.Button(actions, text="Open output folder",
                                       command=self.open_output_folder,
                                       state="disabled")
        self.btn_open_dir.pack(side=LEFT, padx=(0, 6))
        self.btn_open_md = ttk.Button(actions, text="Open Markdown",
                                      command=self.open_markdown,
                                      state="disabled")
        self.btn_open_md.pack(side=LEFT, padx=(0, 6))
        self.btn_open_html = ttk.Button(actions, text="Open HTML",
                                        command=self.open_html,
                                        state="disabled")
        self.btn_open_html.pack(side=LEFT, padx=(0, 6))
        self.btn_open_csv = ttk.Button(actions, text="Open CSV",
                                       command=self.open_csv,
                                       state="disabled")
        self.btn_open_csv.pack(side=LEFT, padx=(0, 6))
        self.btn_open_zip = ttk.Button(actions, text="Open ZIP",
                                       command=self.open_zip,
                                       state="disabled")
        self.btn_open_zip.pack(side=LEFT, padx=(0, 6))
        self.btn_copy = ttk.Button(actions, text="Copy summary",
                                   command=self.copy_summary,
                                   state="disabled")
        self.btn_copy.pack(side=LEFT)

        self.progress = ttk.Progressbar(self, mode="indeterminate")
        self.progress.pack(fill=X, pady=(0, 2))
        ttk.Label(self, textvariable=self.var_status,
                  style="Dim.TLabel").pack(anchor="w", pady=(0, 5))

        self.result_nb = ttk.Notebook(self)
        self.result_nb.pack(fill=BOTH, expand=True)
        self._build_ports_pane()
        self._build_entry_pane()
        self._build_accepted_pane()
        self._build_log_pane()

    def _build_ports_pane(self):
        pane = ttk.Frame(self.result_nb)
        self.ports_pane = pane
        self.result_nb.add(pane, text="  Open Ports  ")

        detail_wrap = ttk.Frame(pane)
        detail_wrap.pack(side="bottom", fill=X, pady=(4, 0))
        self.port_detail = tk.Text(
            detail_wrap, bg=BG_TEXT, fg="#c8d4e0", insertbackground=FG,
            font=("Consolas", 9), relief="flat", wrap="word", height=9,
            padx=8, pady=6)
        sb = ttk.Scrollbar(detail_wrap, orient=VERTICAL,
                           command=self.port_detail.yview)
        self.port_detail.configure(yscrollcommand=sb.set)
        self.port_detail.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self._set_detail(
            self.port_detail,
            "Run a host scan, then select an open port for details.")

        wrap = ttk.Frame(pane)
        wrap.pack(side="top", fill=BOTH, expand=True, padx=2, pady=4)
        cols = ("host", "ip", "port", "service", "confidence", "cves",
                "entry")
        self.port_tree = ttk.Treeview(
            wrap, columns=cols, show="headings", selectmode="browse",
            height=8)
        for col, text, width, stretch in (
                ("host", "Host", 140, False),
                ("ip", "IP", 115, False),
                ("port", "Port", 55, False),
                ("service", "Service", 230, True),
                ("confidence", "Conf", 65, False),
                ("cves", "CVEs", 85, False),
                ("entry", "Jalur Masuk top finding", 300, False)):
            self.port_tree.heading(col, text=text)
            self.port_tree.column(col, width=width, anchor="w",
                                  stretch=stretch)
        for level, color in CONF_COLOR.items():
            self.port_tree.tag_configure(level, foreground=color)
        self.port_tree.tag_configure("kev", foreground=ERR)
        self.port_tree.tag_configure("none", foreground=FG_DIM)
        sb = ttk.Scrollbar(wrap, orient=VERTICAL,
                           command=self.port_tree.yview)
        self.port_tree.configure(yscrollcommand=sb.set)
        self.port_tree.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self.port_tree.bind(_ev("TreeviewSelect"), self._on_port_select)

    def _build_entry_pane(self):
        pane = ttk.Frame(self.result_nb)
        self.entry_pane = pane
        self.result_nb.add(pane, text="  Jalur Masuk  ")

        ttk.Label(pane, textvariable=self.var_entry_summary,
                  style="Dim.TLabel").pack(anchor="w", padx=2, pady=(4, 2))

        detail_wrap = ttk.Frame(pane)
        detail_wrap.pack(side="bottom", fill=X, pady=(4, 0))
        self.entry_detail = tk.Text(
            detail_wrap, bg=BG_TEXT, fg="#c8d4e0", insertbackground=FG,
            font=("Consolas", 9), relief="flat", wrap="word", height=15,
            padx=8, pady=6)
        sb = ttk.Scrollbar(detail_wrap, orient=VERTICAL,
                           command=self.entry_detail.yview)
        self.entry_detail.configure(yscrollcommand=sb.set)
        self.entry_detail.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self._set_detail(
            self.entry_detail,
            "Jalur Masuk cards (CVE and exposure) appear here after a scan.")

        wrap = ttk.Frame(pane)
        wrap.pack(side="top", fill=BOTH, expand=True, padx=2, pady=2)
        cols = ("rank", "host", "ip", "port", "service", "confidence",
                "findings", "top")
        self.entry_tree = ttk.Treeview(
            wrap, columns=cols, show="headings", selectmode="browse",
            height=6)
        for col, text, width, stretch in (
                ("rank", "#", 40, False),
                ("host", "Host", 130, False),
                ("ip", "IP", 110, False),
                ("port", "Port", 55, False),
                ("service", "Service", 180, True),
                ("confidence", "Conf", 65, False),
                ("findings", "Findings", 65, False),
                ("top", "Top finding", 270, False)):
            self.entry_tree.heading(col, text=text)
            self.entry_tree.column(col, width=width, anchor="w",
                                   stretch=stretch)
        for level, color in CONF_COLOR.items():
            self.entry_tree.tag_configure(level, foreground=color)
        self.entry_tree.tag_configure("kev", foreground=ERR)
        sb = ttk.Scrollbar(wrap, orient=VERTICAL,
                           command=self.entry_tree.yview)
        self.entry_tree.configure(yscrollcommand=sb.set)
        self.entry_tree.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self.entry_tree.bind(_ev("TreeviewSelect"), self._on_entry_select)

    def _build_accepted_pane(self):
        pane = ttk.Frame(self.result_nb)
        self.accepted_pane = pane
        self.result_nb.add(pane, text="  Accepted  ")
        ttk.Label(
            pane,
            text="Accepted findings from baseline/exceptions are excluded "
                 "from Jalur Masuk and fail-on.",
            style="Dim.TLabel").pack(anchor="w", padx=2, pady=(4, 2))
        detail_wrap = ttk.Frame(pane)
        detail_wrap.pack(side="bottom", fill=X, pady=(4, 0))
        self.accepted_detail = tk.Text(
            detail_wrap, bg=BG_TEXT, fg="#c8d4e0", insertbackground=FG,
            font=("Consolas", 9), relief="flat", wrap="word", height=8,
            padx=8, pady=6)
        sb = ttk.Scrollbar(detail_wrap, orient=VERTICAL,
                           command=self.accepted_detail.yview)
        self.accepted_detail.configure(yscrollcommand=sb.set)
        self.accepted_detail.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self._set_detail(
            self.accepted_detail,
            "Accepted findings appear here after a scan with a baseline "
            "report or exceptions file.")
        wrap = ttk.Frame(pane)
        wrap.pack(side="top", fill=BOTH, expand=True, padx=2, pady=2)
        cols = ("host", "ip", "port", "service", "finding", "confidence",
                "source", "reason")
        self.accepted_tree = ttk.Treeview(
            wrap, columns=cols, show="headings", selectmode="browse",
            height=6)
        for col, text, width, stretch in (
                ("host", "Host", 120, False),
                ("ip", "IP", 100, False),
                ("port", "Port", 55, False),
                ("service", "Service", 150, True),
                ("finding", "Accepted finding", 200, True),
                ("confidence", "Conf", 60, False),
                ("source", "Source", 90, False),
                ("reason", "Reason", 240, True)):
            self.accepted_tree.heading(col, text=text)
            self.accepted_tree.column(col, width=width, anchor="w",
                                      stretch=stretch)
        self.accepted_tree.tag_configure("accepted", foreground=FG_DIM)
        sb = ttk.Scrollbar(wrap, orient=VERTICAL,
                           command=self.accepted_tree.yview)
        self.accepted_tree.configure(yscrollcommand=sb.set)
        self.accepted_tree.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self.accepted_tree.bind(_ev("TreeviewSelect"),
                                self._on_accepted_select)

    def _build_log_pane(self):
        pane = ttk.Frame(self.result_nb)
        self.log_pane = pane
        self.result_nb.add(pane, text="  Log  ")
        wrap = ttk.Frame(pane)
        wrap.pack(fill=BOTH, expand=True, padx=2, pady=4)
        self.log_text = tk.Text(
            wrap, bg=BG_TEXT, fg="#c8d4e0", insertbackground=FG,
            font=("Consolas", 9), relief="flat", wrap="word", height=10,
            padx=8, pady=6)
        sb = ttk.Scrollbar(wrap, orient=VERTICAL, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        self.log_text.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)
        self.log_text.configure(state="disabled")

    # ------------------------------------------------------------------ #
    # Small helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _set_detail(widget, text: str):
        widget.configure(state="normal")
        widget.delete("1.0", END)
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _append_log(self, text: str):
        self.log_text.configure(state="normal")
        self.log_text.insert(END, str(text).rstrip() + "\n")
        self.log_text.see(END)
        self.log_text.configure(state="disabled")

    def _clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", END)
        self.log_text.configure(state="disabled")

    def _clear_results(self):
        for tree, store in ((self.port_tree, self._port_rows),
                            (self.entry_tree, self._entry_rows),
                            (self.accepted_tree, self._accepted_rows)):
            for iid in tree.get_children():
                tree.delete(iid)
            store.clear()
        self._set_detail(
            self.port_detail,
            "Select an open port row to see service, CVE and Jalur Masuk "
            "details.")
        self._set_detail(
            self.entry_detail,
            "Jalur Masuk cards (CVE and exposure) appear here after a scan.")
        self._set_detail(
            self.accepted_detail,
            "Accepted findings appear here after a scan with a baseline "
            "report or exceptions file.")
        self.var_entry_summary.set(
            "Jalur Masuk cards appear after a host scan.")

    def _pick_scope(self):
        path = filedialog.askopenfilename(
            title="Choose host scope file",
            filetypes=[("Scope text", "*.txt"), ("All files", "*.*")])
        if path:
            self.var_scope.set(path)

    def _pick_out(self):
        folder = filedialog.askdirectory(
            title="Choose host scan output folder")
        if folder:
            self.var_out.set(folder)

    def _pick_json(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan JSON report path",
            defaultextension=".json",
            filetypes=[("JSON report", "*.json"), ("All files", "*.*")])
        if path:
            self.var_json.set(path)

    def _pick_md(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan Markdown report path",
            defaultextension=".md",
            filetypes=[("Markdown report", "*.md"), ("All files", "*.*")])
        if path:
            self.var_md.set(path)

    def _pick_sarif(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan SARIF report path",
            defaultextension=".sarif",
            filetypes=[("SARIF report", "*.sarif"), ("All files", "*.*")])
        if path:
            self.var_sarif.set(path)

    def _pick_html(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan HTML report path",
            defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("All files", "*.*")])
        if path:
            self.var_html.set(path)

    def _pick_csv(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan CSV inventory path",
            defaultextension=".csv",
            filetypes=[("CSV inventory", "*.csv"), ("All files", "*.*")])
        if path:
            self.var_csv.set(path)

    def _pick_zip(self):
        path = filedialog.asksaveasfilename(
            title="Choose host scan ZIP bundle path",
            defaultextension=".zip",
            filetypes=[("ZIP bundle", "*.zip"), ("All files", "*.*")])
        if path:
            self.var_zip.set(path)

    def _pick_baseline(self):
        path = filedialog.askopenfilename(
            title="Choose old host scan report as baseline",
            filetypes=[("Host scan report", "*.json"),
                       ("All files", "*.*")])
        if path:
            self.var_baseline.set(path)

    def _pick_exceptions(self):
        path = filedialog.askopenfilename(
            title="Choose finding exception file",
            filetypes=[("Exception file", "*.json *.txt"),
                       ("All files", "*.*")])
        if path:
            self.var_exceptions.set(path)

    # ------------------------------------------------------------------ #
    # Run / stop / drain
    # ------------------------------------------------------------------ #
    def start_scan(self):
        if self._running:
            return
        try:
            request = parse_scan_request(
                target=self.var_target.get(),
                scope_file=self.var_scope.get(),
                ports_spec=self.var_ports.get(),
                rate=self.var_rate.get(),
                jitter=self.var_jitter.get(),
                timeout=self.var_timeout.get(),
                workers=self.var_workers.get(),
                max_hosts=self.var_max_hosts.get(),
                out_dir=self.var_out.get(),
                json_path=self.var_json.get(),
                md_path=self.var_md.get(),
                sarif_path=self.var_sarif.get(),
                html_path=self.var_html.get(),
                csv_path=self.var_csv.get(),
                zip_path=self.var_zip.get(),
                fail_on=self.var_fail_on.get(),
                baseline_report=self.var_baseline.get(),
                exceptions_file=self.var_exceptions.get(),
                cve_enabled=bool(self.var_cve.get()),
                cve_offline=bool(self.var_cve_offline.get()),
                cve_cache=self.var_cve_cache.get(),
                cve_max_age=self.var_cve_age.get(),
                base_dir=self._base_dir(),
            )
        except HostScanInputError as exc:
            messagebox.showerror("Host scan", str(exc))
            return

        self._running = True
        self._result = None
        self._out_dir = None
        self._cancel_event = threading.Event()
        self.btn_run.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.btn_open_dir.config(state="disabled")
        self.btn_open_md.config(state="disabled")
        self.btn_open_html.config(state="disabled")
        self.btn_open_csv.config(state="disabled")
        self.btn_open_zip.config(state="disabled")
        self.btn_copy.config(state="disabled")
        self.var_status.set("Scanning...")
        self.progress.start(12)
        self.result_nb.select(self.log_pane)
        self._clear_log()
        self._clear_results()
        self._append_log("Starting host scan for " + request.target)
        cancel_event = self._cancel_event

        def worker():
            try:
                result = run_host_scan(
                    request,
                    on_log=lambda message: self.queue.put(("log", message)),
                    cancel_event=cancel_event)
                self.queue.put(("done", result))
            except HostScanInputError as exc:
                self.queue.put(("input_error", str(exc)))
            except Exception:
                self.queue.put(("error", traceback.format_exc()))

        self._worker = threading.Thread(
            target=worker, name="hostscan-gui", daemon=True)
        self._worker.start()

    def stop_scan(self):
        if self._cancel_event is not None:
            self._cancel_event.set()
            self.var_status.set("Stopping...")
            self.btn_stop.config(state="disabled")
            self.queue.put((
                "log",
                "Stop requested; waiting for active probes to finish..."))

    def _drain(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "log":
                    self._append_log(str(payload))
                elif kind == "done":
                    self._on_done(payload)
                elif kind == "input_error":
                    self._on_input_error(str(payload))
                elif kind == "error":
                    self._on_error(str(payload))
        except queue.Empty:
            pass
        finally:
            try:
                self.after(80, self._drain)
            except tk.TclError:
                pass

    def _on_done(self, result):
        self._running = False
        self._cancel_event = None
        self._result = result
        self._out_dir = result.out_dir
        self.btn_run.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.btn_open_dir.config(state="normal")
        self.btn_open_md.config(state="normal")
        self.btn_open_html.config(state="normal")
        self.btn_open_csv.config(state="normal")
        self.btn_open_zip.config(state="normal")
        self.btn_copy.config(state="normal")
        self.progress.stop()
        self._populate_results(result)
        status = scan_summary_text(result.payload, cancelled=result.cancelled)
        if result.fail_on:
            if result.threshold_exceeded:
                status = (f"FAIL (fail-on={result.fail_on}, "
                          f"{result.threshold_hits} hit(s)) · " + status)
            else:
                status = f"PASS (fail-on={result.fail_on}) · " + status
        self.var_status.set(status)
        baseline = result.payload.get("baseline")
        accepted = (baseline.get("accepted") or []
                    if isinstance(baseline, dict) else [])
        if result.entry_paths:
            self.result_nb.select(self.entry_pane)
        elif accepted:
            self.result_nb.select(self.accepted_pane)
        elif result.payload.get("totals", {}).get("open_ports"):
            self.result_nb.select(self.ports_pane)
        else:
            self.result_nb.select(self.log_pane)

    def _on_input_error(self, message: str):
        self._running = False
        self._cancel_event = None
        self.btn_run.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.progress.stop()
        self.var_status.set("Host scan failed")
        self._append_log("Host scan error: " + message)
        messagebox.showerror("Host scan", message[:600])

    def _on_error(self, tb: str):
        self._running = False
        self._cancel_event = None
        self.btn_run.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.progress.stop()
        self.var_status.set("Host scan failed")
        self._append_log(tb)
        self.result_nb.select(self.log_pane)
        lines = [line for line in str(tb).strip().splitlines()
                 if line.strip()]
        message = lines[-1] if lines else "Host scan failed."
        messagebox.showerror("Host scan", message[:600])

    def _populate_results(self, result):
        self._clear_results()
        payload = result.payload
        baseline = payload.get("baseline")
        accepted_count = (int(baseline.get("accepted_count") or 0)
                          if isinstance(baseline, dict) else 0)
        self.var_entry_summary.set(entry_summary_text(
            result.entry_summary, len(result.entry_paths), accepted_count))
        for row in build_port_rows(payload):
            tags = []
            if row["confidence"] in CONF_COLOR:
                tags.append(row["confidence"])
            elif row["service"] == "(not probed)":
                tags.append("none")
            if row["kev"]:
                tags.append("kev")
            iid = self.port_tree.insert(
                "", END, tags=tuple(tags),
                values=(row["host"], row["ip"], row["port"], row["service"],
                        row["confidence"], row["cves"], row["entry"]))
            self._port_rows[iid] = row
        for row in build_entry_rows(payload):
            tags = []
            if row["confidence"] in CONF_COLOR:
                tags.append(row["confidence"])
            if row["kev"]:
                tags.append("kev")
            iid = self.entry_tree.insert(
                "", END, tags=tuple(tags),
                values=(row["rank"], row["host"], row["ip"], row["port"],
                        row["service"], row["confidence"], row["findings"],
                        row["top"]))
            self._entry_rows[iid] = row
        for row in build_accepted_rows(payload):
            iid = self.accepted_tree.insert(
                "", END, tags=("accepted",),
                values=(row["host"], row["ip"], row["port"],
                        row["service"], row["finding"], row["confidence"],
                        row["source"], row["reason"]))
            self._accepted_rows[iid] = row
        accepted_children = self.accepted_tree.get_children()
        if accepted_children:
            self.accepted_tree.selection_set(accepted_children[0])
            self._show_accepted(accepted_children[0])
        children = self.entry_tree.get_children()
        if children:
            self.entry_tree.selection_set(children[0])
            self._show_entry(children[0])
        elif not result.entry_paths:
            note = (result.entry_summary or {}).get("note") or (
                "No services with CVE matches or exposure findings were "
                "available for entry path cards.")
            self._set_detail(self.entry_detail, note)

    # ------------------------------------------------------------------ #
    # Result selection and actions
    # ------------------------------------------------------------------ #
    def _on_port_select(self, _event=None):
        selection = self.port_tree.selection()
        if not selection:
            return
        row = self._port_rows.get(selection[0])
        if not row:
            return
        self._set_detail(
            self.port_detail,
            format_port_detail(row["host_entry"], row["port_entry"],
                               row["path"]))

    def _on_entry_select(self, _event=None):
        selection = self.entry_tree.selection()
        if selection:
            self._show_entry(selection[0])

    def _on_accepted_select(self, _event=None):
        selection = self.accepted_tree.selection()
        if selection:
            self._show_accepted(selection[0])

    def _show_accepted(self, iid):
        row = self._accepted_rows.get(iid)
        if not row:
            return
        self._set_detail(self.accepted_detail,
                         format_accepted_detail(row["item"]))

    def _show_entry(self, iid):
        row = self._entry_rows.get(iid)
        if not row:
            return
        self._set_detail(self.entry_detail, format_entry_card(row["path"]))

    def open_output_folder(self):
        if self._out_dir and Path(self._out_dir).exists():
            _open_path(str(self._out_dir))
        else:
            messagebox.showinfo(
                "Host scan", "No output folder yet. Run a host scan first.")

    def open_markdown(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "md_path", None):
            candidates.append(Path(self._result.md_path))
        if self._out_dir:
            candidates.append(Path(self._out_dir) / "host-report.md")
        for path in candidates:
            if path.exists():
                webbrowser.open(path.resolve().as_uri())
                return
        messagebox.showinfo(
            "Host scan", "Markdown report not found. Run a host scan first.")

    def open_html(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "html_path", None):
            candidates.append(Path(self._result.html_path))
        if self._out_dir:
            candidates.append(Path(self._out_dir) / "host-report.html")
        for path in candidates:
            if path.exists():
                webbrowser.open(path.resolve().as_uri())
                return
        messagebox.showinfo(
            "Host scan", "HTML report not found. Run a host scan first.")

    def open_csv(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "csv_path", None):
            candidates.append(Path(self._result.csv_path))
        if self._out_dir:
            candidates.append(Path(self._out_dir) / "host-inventory.csv")
        for path in candidates:
            if path.exists():
                _open_path(str(path))
                return
        messagebox.showinfo(
            "Host scan", "CSV inventory not found. Run a host scan first.")

    def open_zip(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "zip_path", None):
            candidates.append(Path(self._result.zip_path))
        if self._out_dir:
            candidates.append(Path(self._out_dir) / "host-report.zip")
        for path in candidates:
            if path.exists():
                _open_path(str(path))
                return
        messagebox.showinfo(
            "Host scan", "ZIP bundle not found. Run a host scan first.")

    def copy_summary(self):
        if self._result is None:
            messagebox.showinfo("Host scan", "Run a host scan first.")
            return
        text = format_scan_text(
            self._result.payload, out_dir=self._result.out_dir,
            cancelled=self._result.cancelled)
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
        except Exception:
            messagebox.showerror(
                "Host scan", "Could not copy the summary to the clipboard.")
            return
        self.var_status.set("Summary copied to clipboard")


class HostDiffTab(ttk.Frame):
    """Compare two existing host scan JSON reports without network access."""

    def __init__(self, master, app=None):
        super().__init__(master, padding=10)
        self.app = app
        self._result = None
        self._build()

    def _base_dir(self) -> Path:
        base = getattr(self.app, "base", None)
        return Path(base) if base else Path.cwd()

    def _build(self):
        self.var_old = tk.StringVar()
        self.var_new = tk.StringVar()
        self.var_out = tk.StringVar()
        self.var_json = tk.StringVar()
        self.var_md = tk.StringVar()
        self.var_html = tk.StringVar()
        self.var_zip = tk.StringVar()
        self.var_status = tk.StringVar(value="Ready")
        self.var_summary = tk.StringVar(
            value="Choose an old and a new host-report.json file.")

        for label, var, picker in (
                ("Old report", self.var_old, self._pick_old),
                ("New report", self.var_new, self._pick_new)):
            row = ttk.Frame(self)
            row.pack(fill=X, pady=(0, 6))
            ttk.Label(row, text=label).pack(side=LEFT)
            ttk.Entry(row, textvariable=var).pack(
                side=LEFT, fill=X, expand=True, padx=(6, 6))
            ttk.Button(row, text="Browse...", command=picker).pack(side=LEFT)

        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 6))
        ttk.Label(row, text="Output folder").pack(side=LEFT)
        self.entry_out = ttk.Entry(row, textvariable=self.var_out)
        self.entry_out.pack(side=LEFT, fill=X, expand=True, padx=(6, 6))
        ttk.Button(row, text="Browse...", command=self._pick_out).pack(
            side=LEFT)

        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 6))
        ttk.Label(row, text="JSON report (optional)").pack(side=LEFT)
        self.entry_json = ttk.Entry(row, textvariable=self.var_json, width=30)
        self.entry_json.pack(side=LEFT, fill=X, expand=True, padx=(6, 6))
        ttk.Button(row, text="Browse...", command=self._pick_json).pack(
            side=LEFT, padx=(0, 10))
        ttk.Label(row, text="MD report (optional)").pack(side=LEFT)
        self.entry_md = ttk.Entry(row, textvariable=self.var_md, width=30)
        self.entry_md.pack(side=LEFT, fill=X, expand=True, padx=(6, 6))
        ttk.Button(row, text="Browse...", command=self._pick_md).pack(side=LEFT)

        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 6))
        ttk.Label(row, text="HTML report (optional)").pack(side=LEFT)
        self.entry_html = ttk.Entry(row, textvariable=self.var_html, width=30)
        self.entry_html.pack(side=LEFT, fill=X, expand=True, padx=(6, 6))
        ttk.Button(row, text="Browse...", command=self._pick_html).pack(
            side=LEFT)

        row = ttk.Frame(self)
        row.pack(fill=X, pady=(0, 6))
        ttk.Label(row, text="ZIP bundle (optional)").pack(side=LEFT)
        self.entry_zip = ttk.Entry(row, textvariable=self.var_zip, width=30)
        self.entry_zip.pack(side=LEFT, fill=X, expand=True, padx=(6, 6))
        ttk.Button(row, text="Browse...", command=self._pick_zip).pack(
            side=LEFT)

        ttk.Label(
            self,
            text="Optional output folder: host-diff.json, host-diff.md, "
                 "host-diff.html and host-diff.zip are written there. Optional "
                 "JSON/MD/HTML/ZIP paths write copies to those files. Comparing "
                 "reads existing files only; no network scan is performed.",
            style="Dim.TLabel").pack(anchor="w", pady=(0, 6))

        actions = ttk.Frame(self)
        actions.pack(fill=X, pady=(0, 6))
        self.btn_compare = ttk.Button(actions, text="Compare Reports",
                                      style="Accent.TButton",
                                      command=self.compare)
        self.btn_compare.pack(side=LEFT)
        self.btn_open_dir = ttk.Button(actions, text="Open output folder",
                                       command=self.open_output_folder,
                                       state="disabled")
        self.btn_open_dir.pack(side=LEFT, padx=(6, 6))
        self.btn_open_html = ttk.Button(actions, text="Open HTML",
                                        command=self.open_html,
                                        state="disabled")
        self.btn_open_html.pack(side=LEFT, padx=(0, 6))
        self.btn_open_zip = ttk.Button(actions, text="Open ZIP",
                                       command=self.open_zip,
                                       state="disabled")
        self.btn_open_zip.pack(side=LEFT, padx=(0, 6))
        self.btn_copy = ttk.Button(actions, text="Copy result",
                                   command=self.copy_result, state="disabled")
        self.btn_copy.pack(side=LEFT)

        ttk.Label(self, textvariable=self.var_status,
                  style="Dim.TLabel").pack(anchor="w", pady=(0, 4))
        ttk.Label(self, textvariable=self.var_summary, style="Dim.TLabel",
                  wraplength=1100, justify=LEFT).pack(anchor="w", pady=(0, 4))

        wrap = ttk.Frame(self)
        wrap.pack(fill=BOTH, expand=True)
        cols = ("area", "status", "detail")
        self.tree = ttk.Treeview(
            wrap, columns=cols, show="headings", selectmode="browse")
        for col, text, width, stretch in (
                ("area", "Area", 85, False),
                ("status", "Change", 80, False),
                ("detail", "Detail", 960, True)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w", stretch=stretch)
        self.tree.tag_configure("added", foreground="#2f9e6b")
        self.tree.tag_configure("removed", foreground=ERR)
        self.tree.tag_configure("changed", foreground="#d9a404")
        sb = ttk.Scrollbar(wrap, orient=VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side=LEFT, fill=BOTH, expand=True)
        sb.pack(side=RIGHT, fill=Y)

    def _pick_file(self, title: str) -> str:
        return filedialog.askopenfilename(
            title=title,
            filetypes=[("Host scan report", "*.json"), ("All files", "*.*")])

    def _pick_old(self):
        path = self._pick_file("Choose the OLD host-report.json")
        if path:
            self.var_old.set(path)

    def _pick_new(self):
        path = self._pick_file("Choose the NEW host-report.json")
        if path:
            self.var_new.set(path)

    def _pick_out(self):
        folder = filedialog.askdirectory(
            title="Choose folder for host-diff.json, host-diff.md and "
                  "host-diff.html")
        if folder:
            self.var_out.set(folder)

    def _pick_json(self):
        path = filedialog.asksaveasfilename(
            title="Choose host diff JSON report path",
            defaultextension=".json",
            filetypes=[("JSON report", "*.json"), ("All files", "*.*")])
        if path:
            self.var_json.set(path)

    def _pick_md(self):
        path = filedialog.asksaveasfilename(
            title="Choose host diff Markdown report path",
            defaultextension=".md",
            filetypes=[("Markdown report", "*.md"), ("All files", "*.*")])
        if path:
            self.var_md.set(path)

    def _pick_html(self):
        path = filedialog.asksaveasfilename(
            title="Choose host diff HTML report path",
            defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("All files", "*.*")])
        if path:
            self.var_html.set(path)

    def _pick_zip(self):
        path = filedialog.asksaveasfilename(
            title="Choose host diff ZIP bundle path",
            defaultextension=".zip",
            filetypes=[("ZIP bundle", "*.zip"), ("All files", "*.*")])
        if path:
            self.var_zip.set(path)

    def compare(self):
        self.var_status.set("Comparing reports...")
        try:
            result = run_host_diff(
                self.var_old.get(), self.var_new.get(),
                out_dir=self.var_out.get(),
                json_path=self.var_json.get(),
                md_path=self.var_md.get(),
                html_path=self.var_html.get(),
                zip_path=self.var_zip.get(),
                base_dir=self._base_dir())
        except (HostScanInputError, DiffError) as exc:
            self.var_status.set("Compare failed")
            messagebox.showerror("Host diff", str(exc))
            return
        except Exception:
            self.var_status.set("Compare failed")
            lines = [line for line in traceback.format_exc().strip()
                     .splitlines() if line.strip()]
            messagebox.showerror(
                "Host diff", (lines[-1] if lines else "Compare failed.")[:600])
            return
        self._result = result
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        rows = diff_rows(result.data)
        for row in rows:
            self.tree.insert("", END, tags=(row["status"],),
                             values=(row["area"], row["status"],
                                     row["detail"]))
        self.var_summary.set(diff_summary_text(result.data))
        suffix = f"  ·  saved to {result.out_dir}" if result.out_dir else ""
        if result.json_path:
            suffix += f"  ·  JSON: {result.json_path}"
        if result.md_path:
            suffix += f"  ·  MD: {result.md_path}"
        if result.html_path:
            suffix += f"  ·  HTML: {result.html_path}"
        if result.zip_path:
            suffix += f"  ·  ZIP: {result.zip_path}"
        if rows:
            self.var_status.set(f"Compared: {len(rows)} change(s){suffix}")
        else:
            self.var_status.set(
                "No differences between the two reports." + suffix)
        self.btn_open_dir.config(
            state="normal" if result.out_dir else "disabled")
        self.btn_open_html.config(
            state="normal" if (result.html_path or result.out_dir) else "disabled")
        self.btn_open_zip.config(
            state="normal" if (result.zip_path or result.out_dir) else "disabled")
        self.btn_copy.config(state="normal")

    def open_output_folder(self):
        if self._result and self._result.out_dir and Path(
                self._result.out_dir).exists():
            _open_path(str(self._result.out_dir))
        else:
            messagebox.showinfo(
                "Host diff",
                "No output folder was set. Choose an output folder and "
                "compare again to save the diff files.")

    def open_html(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "html_path", None):
            candidates.append(Path(self._result.html_path))
        if self._result is not None and self._result.out_dir:
            candidates.append(Path(self._result.out_dir) / "host-diff.html")
        for path in candidates:
            if path.exists():
                webbrowser.open(path.resolve().as_uri())
                return
        messagebox.showinfo(
            "Host diff",
            "HTML diff report not found. Choose an output folder or HTML "
            "path and compare again.")

    def open_zip(self):
        candidates = []
        if self._result is not None and getattr(
                self._result, "zip_path", None):
            candidates.append(Path(self._result.zip_path))
        if self._result is not None and self._result.out_dir:
            candidates.append(Path(self._result.out_dir) / "host-diff.zip")
        for path in candidates:
            if path.exists():
                _open_path(str(path))
                return
        messagebox.showinfo(
            "Host diff",
            "ZIP bundle not found. Choose an output folder or ZIP path and "
            "compare again.")

    def copy_result(self):
        if self._result is None:
            messagebox.showinfo("Host diff", "Compare two reports first.")
            return
        text = format_diff_text(self._result.data)
        if self._result.out_dir:
            text += (f"\nArtifacts: {self._result.out_dir}  "
                     "(host-diff.json, host-diff.md, host-diff.html, "
                     "host-diff.zip)\n")
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
        except Exception:
            messagebox.showerror(
                "Host diff", "Could not copy the diff result to the clipboard.")
            return
        self.var_status.set("Diff result copied to clipboard")
