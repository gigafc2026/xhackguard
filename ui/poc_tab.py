"""PoC tab: target, target sources, login, profile, scope, resume, results.

Two result panes: findings and raw exchanges. Selecting a finding shows its
write-up; selecting an exchange shows the request and response. Replay refetches
the selected finding's URL so a payload can be tuned without rerunning a module.
Replay is an active send, so it passes the same safety guard (ownership,
scope, request limit and plan summary) before its single request leaves.

The action row is packed from the bottom first, so it stays visible when the
window is short and the trees shrink instead.

Routes can come from an OpenAPI/Swagger document or from a static scan report;
a spec wins when both are given, and the scope still filters both.

Login can be pointed at a URL or discovered by the engine. The Auto checkbox
drops the URL requirement, but never the account: a discovered form is useless
without something to submit into it. When only an account is filled in, the
session bootstrap runs first: it clears the WAF in a browser, carries the
resulting cookie and logs in, so a URL plus user:pass is enough.

Tk event names are built by the _ev helper instead of being written as
literals, so the source stays readable in editors and pasted documents that
mangle angle brackets.

Stored exchanges are trimmed to 8 KB of body and the request list keeps only
the newest 1500 rows, so a long crawl cannot grow the tab without bound. The
size column still reports the real body length.
"""

from __future__ import annotations

import queue
import threading
import traceback
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import tkinter as tk

from core.display_trim import trim_result
from core.http_client import HttpClient
from core.scope import Scope, ScopeError
from poc import profiles
from poc.safety import (DEFAULT_MAX_REQUESTS, HARD_MAX_REQUESTS, GuardError,
                        RequestBudget, load_guard, plan_active, plan_replay)
from .poc_ext import PocExt
from poc.engine import PocEngine, PocOptions
from poc.registry import PocRegistry
from poc.state import RunState, StateError
from poc import report as report_writer

BG = "#151a21"
FG = "#e3e9f0"
FG_DIM = "#93a1b0"

MAX_EXCHANGES = 1500

PRESET_FAST = "Cepat"
PRESET_ALL = "Lengkap"
PRESET_SQLMAP = "SQLMap saja"
PRESET_CUSTOM = "Kustom"
PRESET_NAMES = (PRESET_FAST, PRESET_ALL, PRESET_SQLMAP, PRESET_CUSTOM)
FAST_MODULE_IDS = (
    "poc.cms", "poc.exposure", "poc.headers", "poc.cors", "poc.cookies",
    "poc.methods", "poc.redirect", "poc.jwtclaims", "poc.jwt", "poc.csrf",
    "poc.hostheader", "poc.wp_exposure", "poc.wp_users", "poc.wp_register",
    "poc.wp_xmlrpc", "poc.wp_cve",
)


def modules_for_preset(preset: str, available):
    """Module ids a preset selects, or None for every module."""
    if preset == PRESET_ALL:
        return None
    if preset == PRESET_SQLMAP:
        return ["poc.sqlmap"]
    if preset == PRESET_FAST:
        known = set(available)
        return [item for item in FAST_MODULE_IDS if item in known]
    return []


LT = chr(60)
GT = chr(62)


def _ev(name: str) -> str:
    """Virtual event name, built without literal angle brackets."""
    return LT * 2 + name + GT * 2


SEV_COLOR = {
    "critical": "#ff5c7a",
    "high": "#ff8a4c",
    "medium": "#e0b341",
    "low": "#5aa9e6",
    "info": "#8a97a5",
}


class PocTab(PocExt, ttk.Frame):
    def __init__(self, master, app=None):
        super().__init__(master, padding=10)
        self.app = app
        self.queue = queue.Queue()
        self.engine = None
        self.registry = PocRegistry()
        self.plugins = self.registry.discover()
        self.report = None
        self.artifacts_dir = None
        self._selected_modules = None
        self._preset_name = PRESET_ALL
        self._items = {}
        self._exchanges = {}
        self._build()
        self.after(80, self._drain)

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

        self.var_dry_run = tk.BooleanVar(value=False)
        self.btn_dry_run = ttk.Checkbutton(
            row, text="Dry run", variable=self.var_dry_run)
        self.btn_dry_run.pack(side="left", padx=(4, 0))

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
        self.var_module_budget = tk.StringVar()
        ttk.Label(opts, text="Rate/s").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_rate, width=5).pack(
            side="left", padx=(2, 10))
        ttk.Label(opts, text="Max req").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_max, width=6).pack(
            side="left", padx=(2, 10))
        ttk.Label(opts, text="Module budget").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_module_budget, width=6).pack(
            side="left", padx=(2, 10))

        self.var_cookie = tk.StringVar()
        ttk.Label(opts, text="Cookie").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_cookie, width=18).pack(
            side="left", padx=(2, 10))

        self.var_collab = tk.StringVar()
        ttk.Label(opts, text="Collab").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_collab, width=18).pack(
            side="left", padx=(2, 10))

        self.var_oob = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="OOB listener", variable=self.var_oob).pack(
            side="left", padx=(0, 8))
        self.var_oob_host = tk.StringVar(value="127.0.0.1")
        ttk.Label(opts, text="OOB host").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_oob_host, width=14).pack(
            side="left", padx=(2, 0))

        presetrow = self._row(self)
        ttk.Label(presetrow, text="Preset").pack(side="left")
        self.var_preset = tk.StringVar(value=PRESET_ALL)
        self.cmb_preset = ttk.Combobox(
            presetrow, textvariable=self.var_preset, state="readonly",
            width=14, values=PRESET_NAMES)
        self.cmb_preset.pack(side="left", padx=(2, 10))
        self.cmb_preset.bind(_ev("ComboboxSelected"), self._on_preset)
        ttk.Button(presetrow, text="Modul...",
                   command=self.pick_modules).pack(side="left")
        self.var_modules = tk.StringVar(value="")
        ttk.Label(presetrow, textvariable=self.var_modules,
                  foreground=FG_DIM).pack(side="left", padx=(8, 0))
        self._update_module_label()

        authrow = self._row(self)
        self.var_auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(authrow, text="Auto",
                        variable=self.var_auto).pack(side="left", padx=(0, 8))
        ttk.Label(authrow, text="Login URL").pack(side="left")
        self.var_login = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_login, width=28).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="Fields").pack(side="left")
        self.var_fields = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_fields, width=20).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="A user:pass").pack(side="left")
        self.var_as_a = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_as_a, width=14).pack(
            side="left", padx=(2, 8))
        ttk.Label(authrow, text="B user:pass").pack(side="left")
        self.var_as_b = tk.StringVar()
        ttk.Entry(authrow, textvariable=self.var_as_b, width=14).pack(
            side="left", padx=(2, 0))

        specrow = self._row(self)
        ttk.Label(specrow, text="From spec").pack(side="left")
        self.var_spec = tk.StringVar()
        ttk.Entry(specrow, textvariable=self.var_spec, width=26).pack(
            side="left", padx=(2, 4))
        self._browse(specrow, self.pick_spec, (0, 8))

        ttk.Label(specrow, text="Spec limit").pack(side="left")
        self.var_spec_limit = tk.StringVar()
        ttk.Entry(specrow, textvariable=self.var_spec_limit, width=6).pack(
            side="left", padx=(2, 0))

        mapped = self._row(self)
        ttk.Label(mapped, text="From scan").pack(side="left")
        self.var_scan = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_scan, width=26).pack(
            side="left", padx=(2, 4))
        self._browse(mapped, self.pick_scan, (0, 8))

        ttk.Label(mapped, text="Map limit").pack(side="left")
        self.var_map_limit = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_map_limit, width=6).pack(
            side="left", padx=(2, 10))

        ttk.Label(mapped, text="Map root").pack(side="left")
        self.var_map_root = tk.StringVar()
        ttk.Entry(mapped, textvariable=self.var_map_root, width=20).pack(
            side="left", padx=(2, 4))
        self._browse(mapped, self.pick_map_root, (0, 0))

        guard = self._row(self, (0, 6))
        ttk.Label(guard, text="Scope file").pack(side="left")
        self.var_scope = tk.StringVar()
        ttk.Entry(guard, textvariable=self.var_scope, width=24).pack(
            side="left", padx=(2, 4))
        self._browse(guard, self.pick_scope, (0, 10))

        ttk.Label(guard, text="Resume state").pack(side="left")
        self.var_state = tk.StringVar()
        ttk.Entry(guard, textvariable=self.var_state, width=24).pack(
            side="left", padx=(2, 4))
        self._browse(guard, self.pick_state, (0, 6))

        self.var_state_on = tk.BooleanVar(value=False)
        ttk.Checkbutton(guard, text="Resume", variable=self.var_state_on).pack(
            side="left", padx=(0, 8))

        self.var_state_changing = tk.BooleanVar(value=False)
        ttk.Checkbutton(guard, text="State-changing",
                        variable=self.var_state_changing).pack(side="left", padx=(0, 8))

        self.var_insecure = tk.BooleanVar(value=False)
        ttk.Checkbutton(guard, text="No TLS verify",
                        variable=self.var_insecure).pack(side="left")

        safety = self._row(self, (0, 6))
        self.var_confirm = tk.BooleanVar(value=False)
        self.chk_confirm = ttk.Checkbutton(
            safety, text="I confirm I own or may test this target",
            variable=self.var_confirm)
        self.chk_confirm.pack(side="left")
        ttk.Label(
            safety,
            text=(f"Active run: scope file required, request limit default "
                  f"{DEFAULT_MAX_REQUESTS} (max {HARD_MAX_REQUESTS})"),
            foreground=FG_DIM).pack(side="left", padx=(10, 0))

        bottom = ttk.Frame(self)
        bottom.pack(side="bottom", fill="x", pady=(4, 0))
        ttk.Button(bottom, text="Replay", command=self.replay).pack(side="left")
        ttk.Button(bottom, text="Open artifacts",
                   command=self.open_artifacts).pack(side="left", padx=6)
        ttk.Button(bottom, text="Export JSON",
                   command=self.export_json).pack(side="left")
        self.var_status = tk.StringVar(value="idle")
        ttk.Label(bottom, textvariable=self.var_status, foreground=FG_DIM).pack(
            side="left", padx=10)

        self.detail = tk.Text(self, height=8, bg=BG, fg=FG, insertbackground=FG,
                              wrap="word", font=("Consolas", 9))
        self.detail.pack(side="bottom", fill="x", pady=(4, 0))

        panes = ttk.Notebook(self)
        panes.pack(fill="both", expand=True, pady=6)
        self.panes = panes

        findings = ttk.Frame(panes)
        panes.add(findings, text="Findings")
        cols = ("status", "severity", "title", "location")
        self.tree = ttk.Treeview(findings, columns=cols, show="headings", height=6)
        widths = {"status": 90, "severity": 80, "title": 340, "location": 300}
        for col in cols:
            self.tree.heading(col, text=col.title())
            self.tree.column(col, width=widths[col], anchor="w")
        for sev, color in SEV_COLOR.items():
            self.tree.tag_configure(sev, foreground=color)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind(_ev("TreeviewSelect"), self._show_finding)

        requests = ttk.Frame(panes)
        panes.add(requests, text="Requests")
        rcols = ("status", "method", "url", "size", "ms")
        self.req_tree = ttk.Treeview(requests, columns=rcols, show="headings", height=6)
        rwidths = {"status": 70, "method": 70, "url": 470, "size": 70, "ms": 60}
        for col in rcols:
            self.req_tree.heading(col, text=col.title())
            self.req_tree.column(col, width=rwidths[col], anchor="w")
        self.req_tree.tag_configure("bad", foreground=SEV_COLOR["critical"])
        self.req_tree.tag_configure("blocked", foreground=SEV_COLOR["info"])
        self.req_tree.tag_configure("dryrun", foreground=SEV_COLOR["info"])
        self.req_tree.pack(fill="both", expand=True)
        self.req_tree.bind(_ev("TreeviewSelect"), self._show_exchange)

    def pick_spec(self):
        path = filedialog.askopenfilename(
            title="OpenAPI/Swagger JSON", filetypes=[("JSON", "*.json")])
        if path:
            self.var_spec.set(path)

    def pick_scan(self):
        path = filedialog.askopenfilename(
            title="Scan report JSON", filetypes=[("JSON", "*.json")])
        if path:
            self.var_scan.set(path)

    def pick_map_root(self):
        path = filedialog.askdirectory(title="Source root for the scan report")
        if path:
            self.var_map_root.set(path)

    def pick_scope(self):
        path = filedialog.askopenfilename(
            title="Scope file", filetypes=[("Scope", "*.txt"), ("All", "*.*")])
        if path:
            self.var_scope.set(path)

    def pick_state(self):
        path = filedialog.asksaveasfilename(
            title="State file", defaultextension=".json",
            filetypes=[("JSON", "*.json")])
        if path:
            self.var_state.set(path)
            self.var_state_on.set(True)

    def reload_modules(self):
        self.plugins = self.registry.discover()
        preset = (self.var_preset.get() if hasattr(self, "var_preset")
                  else PRESET_ALL)
        if preset in (PRESET_FAST, PRESET_ALL, PRESET_SQLMAP):
            self._apply_preset(preset)
        elif hasattr(self, "var_modules"):
            self._update_module_label()
        return self.registry.errors

    # -- preset & pemilih modul ------------------------------------------ #

    def _on_preset(self, _event=None):
        name = self.var_preset.get()
        if name == PRESET_CUSTOM:
            previous = self._preset_name
            if not self.pick_modules():
                self.var_preset.set(previous)
                self._update_module_label()
            return
        self._apply_preset(name)

    def _apply_preset(self, name):
        if name == PRESET_ALL:
            self._selected_modules = None
        elif name == PRESET_SQLMAP:
            self._selected_modules = set(modules_for_preset(PRESET_SQLMAP, ()))
        elif name == PRESET_FAST:
            ids = modules_for_preset(PRESET_FAST,
                                     [p.id for p in self.plugins])
            self._selected_modules = set(ids)
        self._preset_name = name
        if hasattr(self, "var_preset"):
            self.var_preset.set(name)
        self._update_module_label()

    def _update_module_label(self):
        if not hasattr(self, "var_modules"):
            return
        if self._selected_modules is None:
            text = f"Semua modul ({len(self.plugins)})"
        else:
            text = f"{len(self._selected_modules)} modul dipilih"
        self.var_modules.set(text)

    def _module_ids_for_run(self):
        if self._selected_modules is None:
            return None
        return sorted(self._selected_modules)

    def pick_modules(self) -> bool:
        """Open the module dialog. Returns True only when OK was pressed."""
        outcome = {"accepted": False}
        top = tk.Toplevel(self)
        top.title("Pilih modul PoC")
        top.transient(self.winfo_toplevel())
        top.geometry("560x430")
        ttk.Label(top, text="Pilih modul yang akan dijalankan:").pack(
            anchor="w", padx=10, pady=(8, 4))
        frame = ttk.Frame(top)
        frame.pack(fill="both", expand=True, padx=10)
        listbox = tk.Listbox(frame, selectmode="extended", exportselection=False)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=listbox.yview)
        listbox.config(yscrollcommand=scroll.set)
        listbox.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        ordered = sorted(self.plugins, key=lambda p: (p.order, p.id))
        for plugin in ordered:
            listbox.insert("end", f"{plugin.id}  -  {plugin.name}")
        current = self._selected_modules
        if current is None:
            current = {plugin.id for plugin in ordered}
        for index, plugin in enumerate(ordered):
            if plugin.id in current:
                listbox.selection_set(index)

        buttons = ttk.Frame(top)
        buttons.pack(fill="x", padx=10, pady=8)

        def select_all():
            listbox.selection_set(0, "end")

        def select_none():
            listbox.selection_clear(0, "end")

        def cancel():
            top.destroy()

        def accept():
            chosen = {ordered[index].id for index in listbox.curselection()}
            if ordered and len(chosen) == len(ordered):
                self._selected_modules = None
                self._preset_name = PRESET_ALL
                self.var_preset.set(PRESET_ALL)
            else:
                self._selected_modules = chosen
                self._preset_name = PRESET_CUSTOM
                self.var_preset.set(PRESET_CUSTOM)
            self._update_module_label()
            outcome["accepted"] = True
            top.destroy()

        ttk.Button(buttons, text="Semua", command=select_all).pack(side="left")
        ttk.Button(buttons, text="Kosongkan", command=select_none).pack(
            side="left", padx=(6, 0))
        ttk.Button(buttons, text="Batal", command=cancel).pack(side="right")
        ttk.Button(buttons, text="OK", command=accept).pack(
            side="right", padx=(0, 6))
        top.protocol("WM_DELETE_WINDOW", cancel)
        top.grab_set()
        self.wait_window(top)
        return outcome["accepted"]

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

        module_ids = self._module_ids_for_run()
        if module_ids is not None and not module_ids:
            messagebox.showerror("PoC", "Pilih minimal satu modul.")
            return

        dry_run = bool(self.var_dry_run.get())
        try:
            rate = self._int_or_none(self.var_rate.get())
            max_requests = self._int_or_none(self.var_max.get())
            module_budget = self._int_or_none(self.var_module_budget.get())
            map_limit = self._int_or_none(self.var_map_limit.get())
            spec_limit = self._int_or_none(self.var_spec_limit.get())
        except ValueError as exc:
            messagebox.showerror("PoC", str(exc))
            return

        scope = None
        scope_path = self.var_scope.get().strip()
        guard = None
        if not dry_run:
            try:
                guard = load_guard(
                    confirmed=bool(self.var_confirm.get()),
                    scope_path=scope_path,
                    max_requests=max_requests,
                    target=url)
            except GuardError as exc:
                messagebox.showerror("PoC safety", str(exc))
                return
            scope = guard.scope
            max_requests = guard.max_requests
        elif scope_path:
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

        spec = self.var_spec.get().strip()
        if spec and not Path(spec).is_file():
            messagebox.showerror("PoC", "Spec not found: " + spec)
            return

        scan = self.var_scan.get().strip()
        if scan and not Path(scan).is_file():
            messagebox.showerror("PoC", "Scan report not found: " + scan)
            return

        login_url = self.var_login.get().strip()
        auto = self.var_auto.get()
        fields = [p.strip() for p in self.var_fields.get().split(",") if p.strip()]
        if fields and not (login_url or auto):
            messagebox.showerror("PoC", "Login fields need a login URL or auto-login.")
            return
        as_a = self.var_as_a.get().strip()
        as_b = self.var_as_b.get().strip()
        if as_a and not login_url:
            auto = True          # akun saja cukup: bootstrap yang mengurus login
        if auto and not as_a:
            messagebox.showerror("PoC", "Auto-login needs account A.")
            return
        for raw in (as_a, as_b):
            if raw and ":" not in raw:
                messagebox.showerror("PoC", raw + " must be user:password")
                return

        host = url.split("//")[-1].split("/")[0].replace(":", "_")
        artifacts_dir = (None if dry_run
                         else Path("poc_out") / host)

        options = PocOptions(
            url=url,
            profile=self.var_profile.get(),
            scope=scope,
            state=state,
            cache_ttl=300.0,
            from_spec=spec or None,
            spec_limit=spec_limit or 200,
            from_scan=scan or None,
            map_root=self.var_map_root.get().strip() or None,
            map_limit=map_limit or 200,
            rate=float(rate) if rate is not None else None,
            max_requests=max_requests,
            module_budget=module_budget,
            verify_tls=not self.var_insecure.get(),
            allow_state_changing=True if self.var_state_changing.get() else None,
            cookie=self.var_cookie.get(),
            collab=self.var_collab.get(),
            oob_enabled=self.var_oob.get(),
            oob_host=self.var_oob_host.get().strip() or "127.0.0.1",
            oob_advertise=self.var_oob_host.get().strip(),
            login_url=login_url or None,
            login_fields=fields,
            auto_login=auto,
            browser_bootstrap=True,
            account_a=as_a,
            account_b=as_b,
            artifacts_dir=artifacts_dir,
            plugin_ids=module_ids,
            dry_run=dry_run,
        )

        if guard is not None:
            try:
                _plan_report, summary = plan_active(
                    self.registry, options, guard, module_ids,
                    len(self.plugins))
            except Exception as exc:
                messagebox.showerror("PoC safety", "Plan failed: " + str(exc))
                self.var_status.set("plan failed")
                return
            if not messagebox.askokcancel(
                    "Confirm active PoC",
                    summary + "\n\nStart active run?"):
                self.var_status.set("cancelled before active run")
                return

        self.tree.delete(*self.tree.get_children())
        self.req_tree.delete(*self.req_tree.get_children())
        self._items.clear()
        self._exchanges.clear()
        self.detail.delete("1.0", "end")
        self.artifacts_dir = artifacts_dir

        self.engine = PocEngine(self.registry)
        self.btn_run.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.var_status.set("dry-run planning..." if dry_run else "running")
        threading.Thread(
            target=self._work, args=(options,), daemon=True).start()

    def _bootstrap(self, options):
        """Sesi otomatis: lewati WAF, login, isi cookie. Tidak pernah fatal."""
        if getattr(options, "dry_run", False):
            self.queue.put(("log", "dry-run: bootstrap sesi dilewati"))
            return
        try:
            from poc import bootstrap
        except Exception as exc:
            self.queue.put(("log", "bootstrap tidak tersedia: " + str(exc)))
            return
        self.queue.put(("log", "menyiapkan sesi..."))
        budget = None
        if getattr(options, "max_requests", None) is not None:
            budget = RequestBudget(options.max_requests)
        try:
            session = bootstrap.prepare(
                options.url, options.account_a,
                scope=getattr(options, "scope", None), budget=budget)
        except Exception as exc:
            self.queue.put(("log", "bootstrap gagal: " + str(exc)))
            return
        used = max(int(getattr(budget, "used", 0) or 0),
                   int(getattr(session, "requests", 0) or 0))
        if budget is not None:
            options.max_requests = max(0, budget.limit - used)
            self.queue.put(("log", f"bootstrap requests: {used}, remaining "
                                   f"{options.max_requests}"))
        else:
            self.queue.put(("log", f"bootstrap requests: {used}"))
        if getattr(session, "blocked", 0):
            self.queue.put(("log", "bootstrap blocked by scope: "
                                   + str(session.blocked)))
        if getattr(session, "limit_reached", False):
            self.queue.put(("log", "bootstrap request limit reached"))
        if session.user_agent:
            options.headers = {"User-Agent": session.user_agent}
        if session.cookie:
            options.cookie = session.cookie
            self.queue.put(("log", "cookie siap: " + str(session.count)))
        if session.logged_in:
            options.auto_login = False
            options.require_login = False
            self.queue.put(("log", "login otomatis berhasil: " + session.note))
        else:
            options.require_login = False
            self.queue.put(("log", "login otomatis gagal: " + session.note))

    def _work(self, options):
        try:
            self._bootstrap(options)
            report = self.engine.run(
                options,
                on_log=lambda m: self.queue.put(("log", m)),
                on_finding=lambda f: self.queue.put(("finding", f)),
                on_exchange=lambda r: self.queue.put(("exchange", r)),
            )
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
                    self._add_finding(payload)
                elif kind == "exchange":
                    self._add_exchange(payload)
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
        if getattr(report, "dry_run", False):
            bits = [f"dry-run: {len(report.planned_requests)} request(s) "
                    "planned, 0 sent"]
            if report.blocked:
                bits.append(str(report.blocked) + " blocked")
            self.var_status.set(", ".join(bits))
            return
        bits = [str(len(report.findings)) + " finding(s)"]
        bits.append(str(report.requests) + " request(s)")
        if report.blocked:
            bits.append(str(report.blocked) + " blocked")
        if report.cached:
            bits.append(str(report.cached) + " cached")
        if report.login_source:
            bits.append("login via " + report.login_source)
        if report.login:
            bits.append("login A: " + report.login)
        self.var_status.set(", ".join(bits))
        if self.artifacts_dir:
            try:
                report_writer.write_markdown(
                    report, self.artifacts_dir / "poc-report.md")
            except OSError:
                pass

    def _add_finding(self, finding):
        title = finding.title
        if getattr(finding, "retest", ""):
            title = f"[{finding.retest}] {title}"
        iid = self.tree.insert(
            "", "end", tags=(finding.severity.value,),
            values=(finding.status.value, finding.severity.value,
                    title, finding.location()))
        self._items[iid] = finding

    def _show_finding(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        finding = self._items.get(selection[0])
        if not finding:
            return
        self.detail.delete("1.0", "end")
        self.detail.insert("end", finding.title + "\n")
        self.detail.insert("end", finding.location() + "\n\n")
        if getattr(finding, "retest", ""):
            self.detail.insert("end", "Retest: " + finding.retest + "\n\n")
        pairs = (
            ("Description", finding.description),
            ("Impact", finding.impact),
            ("Remediation", finding.remediation),
            ("Curl", getattr(finding, "curl", "")),
            ("Request", finding.request),
            ("Response", finding.response),
            ("Evidence", finding.evidence),
        )
        for label, value in pairs:
            if value:
                self.detail.insert("end", label + "\n" + value + "\n\n")

    def _add_exchange(self, result):
        planned = bool(getattr(result, "dry_run", False))
        size = len(result.request_body) if planned else len(result.body)
        result = trim_result(result)
        tag = ""
        if planned:
            tag = "dryrun"
        elif result.blocked:
            tag = "blocked"
        elif result.error or result.status >= 400:
            tag = "bad"
        label = "dry-run" if planned else (
            "blocked" if result.blocked else (
                str(result.status) if result.status
                else (result.error[:24] or "-")))
        iid = self.req_tree.insert(
            "", "end", tags=(tag,) if tag else (),
            values=(label, result.method, result.url,
                    str(size), f"{result.elapsed * 1000:.0f}"))
        self._exchanges[iid] = result
        while len(self._exchanges) > MAX_EXCHANGES:
            oldest = self.req_tree.get_children()[0]
            if oldest == iid:
                break
            self._exchanges.pop(oldest, None)
            self.req_tree.delete(oldest)
        self.req_tree.see(iid)

    def _show_exchange(self, _event=None):
        selection = self.req_tree.selection()
        if not selection:
            return
        result = self._exchanges.get(selection[0])
        if not result:
            return
        self.detail.delete("1.0", "end")
        self.detail.insert("end", f"{result.method} {result.url}\n")
        if getattr(result, "dry_run", False):
            self.detail.insert("end",
                               "DRY-RUN: request not sent\n")
            for key, value in list(result.request_headers.items())[:20]:
                self.detail.insert("end", f"{key}: {value}\n")
            if result.request_body:
                self.detail.insert(
                    "end", f"\nrequest body omitted "
                    f"({len(result.request_body)} bytes)\n")
            return
        self.detail.insert("end", f"HTTP {result.status} {result.reason}\n")
        if result.error:
            self.detail.insert("end", "error: " + result.error + "\n")
        for key, value in list(result.headers.items())[:20]:
            self.detail.insert("end", f"{key}: {value}\n")
        self.detail.insert("end", "\n")
        self.detail.insert("end", " ".join(result.text.split())[:3000])

    def replay(self):
        if getattr(self.report, "dry_run", False):
            messagebox.showinfo(
                "PoC",
                "Replay is disabled after a dry run. Uncheck Dry run and "
                "run again.")
            return
        selection = self.tree.selection()
        finding = self._items.get(selection[0]) if selection else None
        if not finding:
            selection = self.req_tree.selection()
            if selection:
                result = self._exchanges.get(selection[0])
                if result:
                    self._replay_url(result.method, result.url)
                    return
            messagebox.showinfo("PoC", "Select a finding or a request first.")
            return
        self._replay_url(finding.method or "GET", finding.url)

    def _replay_url(self, method, url):
        try:
            max_requests = self._int_or_none(self.var_max.get())
        except ValueError as exc:
            messagebox.showerror("PoC", str(exc))
            return
        try:
            guard = load_guard(
                confirmed=bool(self.var_confirm.get()),
                scope_path=self.var_scope.get().strip(),
                max_requests=max_requests,
                target=url)
            summary = plan_replay(guard, method, url)
        except GuardError as exc:
            messagebox.showerror("PoC safety", str(exc))
            self.var_status.set("replay refused")
            return
        if not messagebox.askokcancel(
                "Confirm replay", summary + "\n\nSend this request?"):
            self.var_status.set("cancelled before replay")
            return
        verb = str(method or "GET").strip().upper() or "GET"
        client = HttpClient(
            timeout=10.0, verify_tls=not self.var_insecure.get(), rate=0.0,
            max_requests=1, cookie=self.var_cookie.get())
        self.var_status.set("replaying " + url[:80])
        try:
            result = client.request(verb, url)
        finally:
            client.close()
        self._add_exchange(result)
        self.panes.select(1)
        last = self.req_tree.get_children()[-1]
        self.req_tree.selection_set(last)
        self._show_exchange()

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
            defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            report_writer.write_json(self.report, Path(path))
