"""PoC tab: URL, options, results, artifacts. Self-contained."""

from __future__ import annotations

import queue
import threading
import traceback
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
import tkinter as tk

from core.poc_api import Status
from core.plugin_api import Severity
from poc.engine import PocEngine, PocOptions
from poc.registry import PocRegistry
from poc import report as report_writer

BG, FG, FG_DIM = "#151a21", "#e3e9f0", "#93a1b0"
SEV_COLOR = {"critical": "#ff5c7a", "high": "#ff8a4c", "medium": "#e0b341",
             "low": "#5aa9e6", "info": "#8a97a5"}


class PocTab(ttk.Frame):
    def __init__(self, master, app=None):
        super().__init__(master, padding=10)
        self.app = app
        self.queue: "queue.Queue[tuple]" = queue.Queue()
        self.engine = None
        self.registry = PocRegistry()
        self.plugins = self.registry.discover()
        self.report = None
        self.artifacts_dir = None
        self._build()
        self.after(80, self._drain)

    def _build(self):
        row = ttk.Frame(self); row.pack(fill="x")
        ttk.Label(row, text="Target URL").pack(side="left")
        self.var_url = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_url, width=70).pack(side="left", padx=6, fill="x", expand=True)
        self.btn_run = ttk.Button(row, text="Run PoC", command=self.start)
        self.btn_run.pack(side="left")
        self.btn_stop = ttk.Button(row, text="Stop", command=self.stop, state="disabled")
        self.btn_stop.pack(side="left", padx=4)

        opts = ttk.Frame(self); opts.pack(fill="x", pady=6)
        self.var_rate = tk.StringVar(value="4")
        self.var_max = tk.StringVar(value="400")
        self.var_cookie = tk.StringVar()
        self.var_jwt = tk.StringVar()
        self.var_collab = tk.StringVar()
        self.var_state = tk.BooleanVar(value=False)
        self.var_insecure = tk.BooleanVar(value=False)
        for label, var, width in (("Rate/s", self.var_rate, 5), ("Max req", self.var_max, 6)):
            ttk.Label(opts, text=label).pack(side="left")
            ttk.Entry(opts, textvariable=var, width=width).pack(side="left", padx=(2, 10))
        ttk.Label(opts, text="Cookie").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_cookie, width=26).pack(side="left", padx=(2, 10))
        ttk.Label(opts, text="Collab").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_collab, width=26).pack(side="left", padx=(2, 10))
        ttk.Checkbutton(opts, text="State-changing", variable=self.var_state).pack(side="left")
        ttk.Checkbutton(opts, text="No TLS verify", variable=self.var_insecure).pack(side="left", padx=6)

        cols = ("status", "severity", "title", "location")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=12)
        for col, width in (("status", 90), ("severity", 80), ("title", 380), ("location", 340)):
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=width, anchor="w")
        for sev, color in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.pack(fill="both", expand=True, pady=6)
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)

        self.detail = tk.Text(self, height=10, bg=BG, fg=FG, insertbackground=FG,
                              wrap="word", font=("Consolas", 9))
        self.detail.pack(fill="both", expand=False)

        bottom = ttk.Frame(self); bottom.pack(fill="x", pady=4)
        ttk.Button(bottom, text="Open artifacts", command=self.open_artifacts).pack(side="left")
        ttk.Button(bottom, text="Export JSON", command=self.export_json).pack(side="left", padx=6)
        self.var_status = tk.StringVar(value="idle")
        ttk.Label(bottom, textvariable=self.var_status, foreground=FG_DIM).pack(side="left", padx=10)
        self._items = {}

    def start(self):
        url = self.var_url.get().strip()
        if not url.startswith(("http://", "https://")):
            messagebox.showerror("PoC", "Enter an absolute http(s) URL.")
            return
        self.tree.delete(*self.tree.get_children())
        self._items.clear()
        self.detail.delete("1.0", "end")
        self.artifacts_dir = Path("poc_out") / url.split("//")[-1].split("/")[0].replace(":", "_")
        options = PocOptions(
            url=url, rate=float(self.var_rate.get() or 4),
            max_requests=int(self.var_max.get() or 400),
            verify_tls=not self.var_insecure.get(),
            allow_state_changing=self.var_state.get(),
            cookie=self.var_cookie.get(), collab=self.var_collab.get(),
            jwt=self.var_jwt.get(), artifacts_dir=self.artifacts_dir)
        self.engine = PocEngine(self.registry)
        self.btn_run.config(state="disabled"); self.btn_stop.config(state="normal")
        self.var_status.set("running")
        threading.Thread(target=self._work, args=(options,), daemon=True).start()

    def _work(self, options):
        try:
            report = self.engine.run(
                options, on_log=lambda m: self.queue.put(("log", m)),
                on_finding=lambda f: self.queue.put(("finding", f)))
            self.queue.put(("done", report))
        except Exception:
            self.queue.put(("error", traceback.format_exc()))

    def stop(self):
        if self.engine:
            self.engine.cancel()
            self.var_status.set("stopping")

    def _drain(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "finding":
                    self._add(payload)
                elif kind == "log":
                    self.var_status.set(payload[:120])
                elif kind == "done":
                    self.report = payload
                    self.btn_run.config(state="normal"); self.btn_stop.config(state="disabled")
                    self.var_status.set(f"{len(payload.findings)} finding(s), "
                                        f"{payload.requests} request(s)")
                    if self.artifacts_dir:
                        report_writer.write_markdown(payload, self.artifacts_dir / "poc-report.md")
                elif kind == "error":
                    self.btn_run.config(state="normal"); self.btn_stop.config(state="disabled")
                    self.detail.insert("end", payload)
        except queue.Empty:
            pass
        self.after(80, self._drain)

    def _add(self, finding):
        iid = self.tree.insert("", "end", values=(
            finding.status.value, finding.severity.value, finding.title,
            finding.location()), tags=(finding.severity.value,))
        self._items[iid] = finding

    def _show_detail(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        finding = self._items.get(selection[0])
        if not finding:
            return
        self.detail.delete("1.0", "end")
        self.detail.insert("end", f"{finding.title}\n{finding.location()}\n\n")
        for label, value in (("Description", finding.description),
                             ("Impact", finding.impact),
                             ("Remediation", finding.remediation),
                             ("Evidence", finding.evidence)):
            if value:
                self.detail.insert("end", f"{label}\n{value}\n\n")

    def open_artifacts(self):
        if self.artifacts_dir and self.artifacts_dir.exists():
            webbrowser.open(self.artifacts_dir.resolve().as_uri())
        else:
            messagebox.showinfo("PoC", "No artifacts yet.")

    def export_json(self):
        if not self.report:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json",
                                            filetypes=[("JSON", "*.json")])
        if path:
            report_writer.write_json(self.report, Path(path))