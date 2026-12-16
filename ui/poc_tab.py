"""PoC tab: target, target map, profile, scope, resume, results, artifacts.

The tab owns its worker thread and queue; nothing here touches Tk from the
worker. Every run is built as a :class:`PocOptions` from the form, so the tab
exercises the same code path as the CLI.
"""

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
        self._items = {}
        self._build()
        self.after(80, self._drain)

    # ------------------------------------------------------------------ #
    # layout
    # ------------------------------------------------------------------ #
    def _build(self):
        row = ttk.Frame(self)
        row.pack(fill="x")
        ttk.Label(row, text="Target URL").pack(side="left")
        self.var_url = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_url, width=64).pack(
            side="left", padx=6, fill="x", expand=True)
        self.btn_run = ttk.Button(row, text="Run PoC", command=self.start)
        self.btn_run.pack(side="left")
        self.btn_stop = ttk.Button(row, text="Stop", command=self.stop, state="disabled")
        self.btn_stop.pack(side="left", padx=4)

        # --- run shape ------------------------------------------------ #
        opts = ttk.Frame(self)
        opts.pack(fill="x", pady=(6, 2))
        self.var_profile = tk.StringVar(value=profiles.DEFAULT_PROFILE)
        ttk.Label(opts, text="Profile").pack(side="left")
        ttk.Combobox(opts, textvariable=self.var_profile, state="readonly", width=12,
                     values=sorted(profiles.PROFILES)).pack(side="left", padx=(2, 10))
        self.var_rate = tk.StringVar()
        self.var_max = tk.StringVar()
        for label, var, width in (("Rate/s", self.var_rate, 5),
                                  ("Max req", self.var_max, 6)):
            ttk.Label(opts, text=label).pack(side="left")
            ttk.Entry(opts, textvariable=var, width=width).pack(side="left", padx=(2, 10))
        self.var_cookie = tk.StringVar()
        ttk.Label(opts, text="Cookie").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_cookie, width=22).pack(
            side="left", padx=(2, 10))
        self.var_collab = tk.StringVar()
        ttk.Label(opts, text="Collab").pack(side="left")
        ttk.Entry(opts, textvariable=self.var_collab, width=22).pack(
            side="left", padx=(2, 10))

        # --- target map ------------------------------------------------ #
        opts2 = ttk.Frame(self)
        opts2.pack(fill="x", pady=(0, 2))
        self.var_scan = tk.StringVar()
        ttk.Label(opts2, text="From scan").pack(side="left")
        ttk.Entry(opts2, textvariable=self.var_scan, width=30).pack(
            side="left", padx=(2, 4))
        ttk.Button(opts2, text="...", width=3,
                   command=self.pick_scan).pack(side="left", padx=(0, 6))
        self.var_map_limit = tk.StringVar()
        ttk.Label(opts2, text="Map limit").pack(side="left")
        ttk.Entry(opts2, textvariable=self.var_map_limit, width=6).pack(
            side="left", padx=(2, 10))
        self.var_map_root = tk.StringVar()
        ttk.Label(opts2, text="Map root").pack(side="left")
        ttk.Entry(opts2, textvariable=self.var_map_root, width=24).pack(
            side="left", padx=(2, 4))
        ttk.Button(opts2, text="...", width=3,
                   command=self.pick_map_root).pack(side="left", padx=(0, 10))

        # --- guardrails ------------------------------------------------ #
        opts3 = ttk.Frame(self)
        opts3.pack(fill="x", pady=(0, 6))
        self.var_scope = tk.StringVar()
        ttk.Label(opts3, text="Scope file").pack(side="left")
        ttk.Entry(opts3, textvariable=self.var_scope, width=30).pack(
            side="left", padx=(2, 4))
        ttk.Button(opts3, text="...", width=3,
                   command=self.pick_scope).pack(side="left", padx=(0, 10))
        self.var_state = tk.StringVar()
        ttk.Label(opts3, text="Resume state").pack(side="left")
        ttk.Entry(opts3, textvariable=self.var_state, width=30).pack(
            side="left", padx=(2, 4))
        ttk.Button(opts3, text="...", width=3,
                   command=self.pick_state).pack(side="left", padx=(0, 6))
        self.var_state_on = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts3, text="Resume",
                        variable=self.var_state_on).pack(side="left", padx=(0, 8))
        self.var_state_changing = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts3, text="State-changing",
                        variable=self.var_state_changing).pack(side="left", padx=(0, 8))
        self.var_insecure = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts3, text="No TLS verify",
                        variable=self.var_insecure).pack(side="left")

        # --- results --------------------------------------------------- #
        cols = ("status", "severity", "title", "location")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=11)
        for col, width in (("status", 90), ("severity", 80),
                           ("title", 360), ("
