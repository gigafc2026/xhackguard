# ui/poc_tab.py
# PoC tab: target, target map, login, profile, scope, resume, results, artifacts.

from __future__ import annotations

import queue
import threading
import traceback
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import tkinter as tk

from core.scope import Scope, ScopeError
from poc import profiles
from poc.engine import PocEngine, PocOptions
from poc.registry import PocRegistry
from poc.state import RunState, StateError
from poc import report as report_writer

BG = "#151a21"
FG = "#e3e9f0"
FG_DIM = "#93a1b0"

SEV_COLOR = {
    "critical": "#ff5c7a",
    "high": "#ff8a4c",
    "medium": "#e0b341",
    "low": "#5aa9e6",
    "info": "#8a97a5",
}


class PocTab(ttk.Frame):
    def __init__(self, master, app=None):
        super().__init__(master, padding=10)
        self.app = app
        self.queue = queue.Queue()
        self.engine = None
        self.registry = PocRegistry()
        self.plugins = self.registry.discover()
        self.report = None
        self.artifacts_dir = None
        self._items = {}
        self._build()
        self.after(80, self._drain)

    # -- layout helpers ---------------------------------------------- #
    @staticmethod
    def _row(parent, pady=(0, 2)):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", pady=pady)
        return frame

    def _browse(self, parent, command, pad=(0, 8)):
        button = ttk.Button(parent, text="Browse", width=7)
        button.config(command=command)
        button.pack(side="left", padx=pad)
        return button

    # -- layout ------------------------------------------------------ #
    def _build(self):
        row = self._row(self, (0, 0))
        ttk.Label(row, text="Target URL").pack(side="left")
        self.var_url = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_url, width=60).pack(
            side="left", padx=6, fill="x", expand=True)

        self.btn_run = ttk.Button(row, text="Run PoC")
        self.btn_run.config(command=self.start)
        self.btn_run.pack(side="left")

        self.btn_stop = ttk.Button(row, text="Stop")
        self.btn_stop.config(command=self.stop, state="disabled")
        self.btn_stop.pack(side="left", padx=4)

        opts = self._row(self, (6, 2))
        ttk.Label(opts, text="Profile").pack(side="left")
        self.var_profile = tk.StringVar(value=profiles.DEFAULT_PROFILE)
        ttk.Combobox(
            opts,
            textvariable=self.var_profile,
            state="readonly",
            width=12,
            values=sorted(profiles.PROFILES),
        ).pack(side="left", padx=(2, 10))

        self.var_rate = tk.StringVar()
        self.var_max = tk.StringVar()
        ttk.Label(opts, text="Rate/s").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_rate, width=5).pack(
            side="left", padx=(2, 10))
        ttk.Label(opts, text="Max req").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_max, width=6).pack(
            side="left", padx=(2, 10))

        self.var_cookie = tk.StringVar()
        ttk.Label(opts, text="Cookie").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_cookie, width=20).pack(
            side="left", padx=(2, 10))

        self.var_collab = tk.StringVar()
        ttk.Label(opts, text="Collab").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_collab, width=20).pack(
            side="left", padx=(2, 10))

        authrow = self._row(self)
        ttk.Label(authrow, text="Login URL").pack(side="left")
        self.var_login = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_login, width=32).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="Fields").pack(side="left")
        self.var_fields = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_fields, width=26).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="A user:pass").pack(side="left")
        self.var_as_a = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_as_a, width=16).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="B user:pass").pack(side="left")
        self.var_as_b = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_as_b, width=16).pack(
            side="left", padx=(2, 0))

        mapped = self._row(self)
        ttk.Label(mapped, text="From scan").pack(side="left")
        self.var_scan = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_scan, width=28).pack(
            side="left", padx=(2, 4))
        self._browse(mapped, self.pick_scan, (0, 8))

        ttk.Label(mapped, text="Map limit").pack(side="left")
        self.var_map_limit = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_map_limit, width=6).pack(
            side="left", padx=(2, 10))

        ttk.Label(mapped, text="Map root").pack(side="left")
        self.var_map_root = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_map_root, width=22).pack(
            side="left", padx=(2, 4))
        self._browse(mapped, self.pick_map_root, (0, 0))

        guard = self._row(self, (0, 6))
        ttk.Label(guard, text="Scope file").pack(side="left")
        self.var_scope = tk.StringVar()
        ttk.Entry(guard, textvariable=self.var_scope, width=26).pack(
            side="left", padx=(2, 4))
        self._browse(guard, self.pick_scope, (0, 10))

        ttk.Label(guard, text="Resume state").pack(side="left")
        self.var_state = tk.StringVar()
        ttk.Entry(guard, textvariable=self.var_state, width=26).pack(
            side="left", padx=(2, 4))
        self._browse(guard, self.pick_state, (0, 6))

        self.var_state_on = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            guard,
            text="Resume",
            variable=self.var_state_on,
        ).pack(side="left", padx=(0, 8))

        self.var_state_changing = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            guard,
            text="State-changing",
            variable=self.var_state_changing,
        ).pack(side="left", padx=(0, 8))

        self.var_insecure = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            guard,
            text="No TLS verify",
            variable=self.var_insecure,
        ).pack(side="left")

        cols = ("status", "severity", "title", "location")
        self.tree = ttk.Treeview(
            self, columns=cols, show="headings", height=11)
        widths = {"status": 90, "severity": 80, "title": 360, "location": 320}
        for col in cols:
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=widths[col], anchor="w")
        for sev, color in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.pack(fill="both", expand=True, pady=6)
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)

        self.detail = tk.Text(
            self,
            height=10,
            bg=BG,
            fg=FG,
            insertbackground=FG,
            wrap="word",
            font=("Consolas", 9),
        )
        self.detail.pack(fill="both", expand=False)

        bottom = self._row(self, (4, 0))
        ttk.Button(bottom, text="Open artifacts").pack(side="left")
        ttk.Button(bottom, text="Export JSON").pack(side="left", padx=6)
        self.var_status = tk.StringVar(value="idle")
        ttk.Label(bottom, textvariable=self.var_status, foreground=FG_DIM).pack(
            side="left", padx=10)

        for child in bottom.winfo_children():
            text = child.cget("text")
            if text == "Open artifacts":
                child.config(command=self.open_artifacts)
            elif text == "Export JSON":
                child.config(command=self.export_json)

    # -- pickers ----------------------------------------------------- #
    def pick_scan(self):
        path = filedialog.askopenfilename(
            title="Scan report JSON",
            filetypes=[("JSON", "*.json")],
        )
        if path:
            self.var_scan.set(path)

    def pick_map_root(self):
        path = filedialog.askdirectory(title="Source root for the scan report")
        if path:
            self.var_map_root.set(path)

    def pick_scope(self):
        path = filedialog.askopenfilename(
            title="Scope file",
            filetypes=[("Scope", "*.txt"), ("All", "*.*")],
        )
        if path:
            self.var_scope.set(path)

    def pick_state(self):
        path = filedialog.asksaveasfilename(
            title="State file",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
        )
        if path:
            self.var_state.set(path)
            self.var_state_on.set(True)

    # -- module reload ----------------------------------------------- #
    def reload_modules(self):
        self.plugins = self.registry.discover()
        return self.registry.errors

    # -- run --------------------------------------------------------- #
    def _int_or_none(self, raw):
        text = raw.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            raise ValueError(text + " is not a whole number") from None

    def start(self):
        url = self.var_url.get().strip()
        if not url.startswith(("http://", "https://")):
            messagebox.showerror("PoC", "Enter an absolute http(s) URL.")
            return

        scope = None
        scope_path = self.var_scope.get().strip()
        if scope_path:
            try:
                scope = Scope.from_file(scope_path, url)
            except ScopeError as exc:
                messagebox.showerror("PoC", str(exc))
                return

        state = None
        state_path = self.var_state.get().strip()
        if self.var_state_on.get() and state_path:
            try:
                state = RunState.load(state_path, url)
            except StateError as exc:
                messagebox.showerror("PoC", str(exc))
                return

        scan = self.var_scan.get().strip()
        if scan and not Path(scan).is_file():
            messagebox.showerror("PoC", "Scan report not found: " + scan)
            return

        login_url = self.var_login.get().strip()
        fields = [p.strip() for p in self.var_fields.get().split(",") if p.strip()]
        if fields and not login_url:
            messagebox.showerror("PoC", "Login fields need a login URL.")
            return
        as_a = self.var_as_a.get().strip()
        as_b = self.var_as_b.get().strip()
        if (as_a or as_b) and not login_url:
            messagebox.showerror("PoC", "Accounts need a login URL.")
            return
        for raw in (as_a, as_b):
            if raw and ":" not in raw:
                messagebox.showerror("PoC", raw + " must be user:password")
                return

        try:
            rate = self._int_or_none(self.var_rate.get())
            max_requests = self._int_or_none(self.var_max.get())
            map_limit = self._int_or_none(self.var_map_limit.get())
        except ValueError as exc:
            messagebox.showerror("PoC", str(exc))
            return

        self.tree.delete(*self.tree.get_children())
        self._items.clear()
        self.detail.delete("1.0", "end")

        host = url.split("//")[-1].split("/")[0].replace(":", "_")
        self.artifacts_dir = Path("poc_out") / host

        options = PocOptions(
            url=url,
            profile=self.var_profile.get(),
            scope=scope,
            state=state,
            cache_ttl=300.0,
            from_scan=scan or None,
            map_root=self.var_map_root.get().strip() or None,
            map_limit=map_limit or 200,
            rate=float(rate) if rate is not None else None,
            max_requests=max_requests,
            verify_tls=not self.var_insecure.get(),
            allow_state_changing=True if self.var_state_changing.get() else None,
            cookie=self.var_cookie.get(),
            collab=self.var_collab.get(),
            login_url=login_url or None,
            login_fields=fields,
            account_a=as_a,
            account_b=as_b,
            artifacts_dir=self.artifacts_dir,
        )

        self.engine = PocEngine(self.registry)
        self.btn_run.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.var_status.set("running")
        threading.Thread(
            target=self._work, args=(options,), daemon=True).start()

    def _work(self, options):
        try:
            report = self.engine.run(
                options,
                on_log=lambda m: self.queue.put(("log", m)),
                on_finding=lambda f: self.queue.put(("finding", f)),
            )
            self.queue.put(("done", report))
        except Exception:
            self.queue.put(("error", traceback.format_exc()))

    def stop(self):
        if self.engine:
            self.engine.cancel()
            self.var_status.set("stopping")

    # -- queue pump -------------------------------------------------- #
    def _drain(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "finding":
                    self._add(payload)
                elif kind == "log":
                    self.var_status.set(payload[:120])
                elif kind == "done":
                    self._on_done(payload)
                elif kind == "error":
                    self.btn_run.config(state="normal")
                    self.btn_stop.config(state="disabled")
                    self.var_status.set("failed")
                    self.detail.insert("end", payload)
        except queue.Empty:
            pass
        self.after(80, self._drain)

    def _on_done(self, report):
        self.report = report
        self.btn_run.config(state="normal")
        self.btn_stop.config(state="disabled")
        bits = [str(len(report.findings)) + " finding(s)"]
        bits.append(str(report.requests) + " request(s)")
        if report.mapped:
            bits.append(str(report.mapped) + " mapped")
        if report.cached:
            bits.append(str(report.cached) + " cached")
        if report.blocked:
            bits.append(str(report.blocked) + " blocked")
        if report.skipped:
            bits.append(str(len(report.skipped)) + " skipped")
        if report.login:
            bits.append("login A: " + report.login)
        if report.login_b:
            bits.append("login B: " + report.login_b)
        self.var_status.set(", ".join(bits))
        if self.artifacts_dir:
            try:
                report_writer.write_markdown(
                    report, self.artifacts_dir / "poc-report.md")
            except OSError:
                pass

    # -- results ----------------------------------------------------- #
    def _add(self, finding):
        iid = self.tree.insert(
            "",
            "end",
            tags=(finding.severity.value,),
            values=(
                finding.status.value,
                finding.severity.value,
                finding.title,
                finding.location(),
            ),
        )
        self._items[iid] = finding

    def _show_detail(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        finding = self._items.get(selection[0])
        if not finding:
            return
        self.detail.delete("1.0", "end")
        self.detail.insert("end", finding.title + "\n")
        self.detail.insert("end", finding.location() + "\n\n")
        pairs = (
            ("Description", finding.description),
            ("Impact", finding.impact),
            ("Remediation", finding.remediation),
            ("Evidence", finding.evidence),
        )
        for label, value in pairs:
            if value:
                self.detail.insert("end", label + "\n" + value + "\n\n")

    def open_artifacts(self):
        if self.artifacts_dir and self.artifacts_dir.exists():
            webbrowser.open(self.artifacts_dir.resolve().as_uri())
        else:
            messagebox.showinfo("PoC", "No artifacts yet.")

    def export_json(self):
        if not self.report:
            messagebox.showinfo("PoC", "Run a PoC first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
        )
        if path:
            report_writer.write_json(self.report, Path(path))
