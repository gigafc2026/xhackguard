"""Ekstensi tab PoC: PIN, captcha, daftar cakupan, dan catatan debug.

PocTab mendefinisikan sendiri _build, _drain, _work, _bootstrap, dan _on_done,
dan PocTab berada lebih dulu di MRO, jadi menimpa nama yang sama tidak cukup.
Karena itu setiap metode di sini diberi akhiran _ext, lalu diikat sebagai
atribut instance saat _build_ext selesai. Atribut instance didahului kelas,
sehingga pengikatan itu yang menang. Metode asli dipanggil lewat _original yang
menelusuri MRO melewati PocExt.

Catatan debug ditulis ke debug_poc.log, bukan ke stdout, karena aplikasi bisa
dijalankan tanpa jendela konsol.

Setiap tombol tindak lanjut sqlmap memeriksa pagar pengaman aktif lebih dulu:
konfirmasi kepemilikan, scope URL tujuan, batas request, dan ringkasan rencana
yang dikonfirmasi pengguna. Batas request diteruskan ke pekerja sebagai
RequestBudget, sehingga rantai otomatis berhenti saat batas tercapai.
"""

from __future__ import annotations

import queue
import os
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from poc import auth, crawler, session_store
from poc.plugins.sqlmap import (FOLLOW_ACTIONS, add_follow_finding,
                                append_history, history_for, is_followable,
                                make_follow_finding)
from poc.safety import (GuardError, RequestBudget, follow_plan_summary,
                        load_guard)

LT = chr(60)
GT = chr(62)

FOLLOW_KEYS = {label: key for key, label in FOLLOW_ACTIONS.items()}
AUTO_FOLLOW_LABEL = "Otomatis (dbs -> tabel -> kolom -> dump)"


def _ev(name: str) -> str:
    return LT * 2 + name + GT * 2


def _followable(finding) -> bool:
    """True when a finding came from sqlmap and has a URL to continue on."""
    try:
        return is_followable(finding)
    except Exception:
        return False


class PocExt:
    _shell_env = None

    def __init__(self, *args, **kwargs):
        self._pending_captcha = None
        self._captcha_open = False
        self._captcha_answer = ""
        self._captcha_event = threading.Event()
        self._follow_finding = None
        self._follow_busy = False
        self._follow_cancel = None
        self._follow_pick_action = ""
        self._follow_pick_base = ""
        self._follow_db = ""
        self._last_options = None
        super().__init__(*args, **kwargs)
        self.after_idle(self._build_ext)

    # -- catatan --------------------------------------------------------- #

    def _dbg(self, text) -> None:
        try:
            with open("debug_poc.log", "a", encoding="utf-8") as fh:
                fh.write(str(text) + "\n")
        except OSError:
            pass

    # -- pencarian metode asli ------------------------------------------- #

    def _original(self, name: str):
        """Metode asli dengan nama itu, PocExt dilewati."""
        for cls in type(self).__mro__:
            if cls is PocExt:
                continue
            found = cls.__dict__.get(name)
            if found is not None:
                return found
        return None

    def _call_original(self, name: str, *args):
        found = self._original(name)
        if found is None:
            self._dbg("MISSING " + name)
            return None
        return found(self, *args)

    # -- kolom ----------------------------------------------------------- #

    def _build_ext(self) -> None:
        self._dbg("BUILD start")
        if not hasattr(self, "detail"):
            self._call_original("_build")

        self._drain = self._drain_ext
        self._on_done = self._on_done_ext
        self._work = self._work_ext
        self._bootstrap = self._bootstrap_ext
        self.stop = self._stop_ext
        try:
            self.btn_run.config(command=self._start_ext)
        except Exception as exc:
            self._dbg("START bind " + repr(exc))
        try:
            self.tree.bind(_ev("TreeviewSelect"), self._show_finding_ext)
        except Exception as exc:
            self._dbg("FINDING bind " + repr(exc))
        self._dbg("BUILD bound")

        pinrow = self._row(self)
        ttk.Label(pinrow, text="PIN A").pack(side="left")
        self.var_pin = tk.StringVar()
        ttk.Entry(pinrow, textvariable=self.var_pin, width=10).pack(
            side="left", padx=(2, 10))
        ttk.Label(pinrow, text="PIN B").pack(side="left")
        self.var_pin_b = tk.StringVar()
        ttk.Entry(pinrow, textvariable=self.var_pin_b, width=10).pack(
            side="left", padx=(2, 14))

        self.var_headed = tk.BooleanVar(value=True)
        ttk.Checkbutton(pinrow, text="Tampilkan browser",
                        variable=self.var_headed).pack(side="left", padx=(0, 14))
        self.var_coverage = tk.BooleanVar(value=True)
        ttk.Checkbutton(pinrow, text="Daftar cakupan",
                        variable=self.var_coverage).pack(side="left")
        self.var_redact = tk.BooleanVar(value=False)
        ttk.Checkbutton(pinrow, text="Samarkan data sensitif",
                        variable=self.var_redact).pack(side="left", padx=(14, 0))

        shellrow = self._row(self)
        ttk.Label(shellrow, text="Dir shell").pack(side="left")
        self.var_shell_dir = tk.StringVar()
        ttk.Entry(shellrow, textvariable=self.var_shell_dir, width=30).pack(
            side="left", padx=(2, 8))
        ttk.Label(shellrow, text="URL shell").pack(side="left")
        self.var_shell_url = tk.StringVar()
        ttk.Entry(shellrow, textvariable=self.var_shell_url, width=26).pack(
            side="left", padx=(2, 0))

        sqlmaprow = self._row(self)
        ttk.Label(sqlmaprow, text="Path sqlmap").pack(side="left")
        self.var_sqlmap = tk.StringVar()
        ttk.Entry(sqlmaprow, textvariable=self.var_sqlmap, width=50).pack(
            side="left", padx=(2, 4))
        ttk.Button(sqlmaprow, text="Browse", width=8,
                   command=self.pick_sqlmap).pack(side="left")
        ttk.Button(sqlmaprow, text="Folder", width=8,
                   command=self.pick_sqlmap_dir).pack(side="left", padx=(4, 0))
        ttk.Label(sqlmaprow, text="Timeout (s)").pack(side="left", padx=(10, 2))
        self.var_sqlmap_timeout = tk.StringVar(value="600")
        ttk.Entry(sqlmaprow, textvariable=self.var_sqlmap_timeout, width=6).pack(
            side="left")

        tunerow = self._row(self)
        ttk.Label(tunerow, text="Teknik sqlmap").pack(side="left")
        self.var_sqlmap_technique = tk.StringVar(value="BEU")
        ttk.Entry(tunerow, textvariable=self.var_sqlmap_technique,
                  width=8).pack(side="left", padx=(2, 10))
        ttk.Label(tunerow, text="Level").pack(side="left")
        self.var_sqlmap_level = tk.StringVar(value="2")
        ttk.Entry(tunerow, textvariable=self.var_sqlmap_level, width=3).pack(
            side="left", padx=(2, 10))
        ttk.Label(tunerow, text="Risk").pack(side="left")
        self.var_sqlmap_risk = tk.StringVar(value="2")
        ttk.Entry(tunerow, textvariable=self.var_sqlmap_risk, width=3).pack(
            side="left", padx=(2, 10))
        ttk.Label(tunerow, text="B E U S T Q / level 1-5 / risk 1-3").pack(
            side="left")

        waferow = self._row(self)
        ttk.Label(waferow, text="Tamper sqlmap").pack(side="left")
        self.var_sqlmap_tamper = tk.StringVar()
        ttk.Entry(waferow, textvariable=self.var_sqlmap_tamper,
                  width=34).pack(side="left", padx=(2, 10))
        ttk.Label(waferow, text="DBMS").pack(side="left")
        self.var_sqlmap_dbms = tk.StringVar()
        ttk.Entry(waferow, textvariable=self.var_sqlmap_dbms,
                  width=12).pack(side="left", padx=(2, 10))
        self.var_sqlmap_random_agent = tk.BooleanVar(value=False)
        ttk.Checkbutton(waferow, text="Random agent",
                        variable=self.var_sqlmap_random_agent).pack(
            side="left")

        pickrow = self._row(self)
        ttk.Label(pickrow, text="Endpoint sqlmap").pack(side="left")
        self.var_sqlmap_endpoints = tk.StringVar()
        ttk.Entry(pickrow, textvariable=self.var_sqlmap_endpoints,
                  width=44).pack(side="left", padx=(2, 10))
        ttk.Label(pickrow, text="Param (-p)").pack(side="left")
        self.var_sqlmap_params = tk.StringVar()
        ttk.Entry(pickrow, textvariable=self.var_sqlmap_params,
                  width=18).pack(side="left", padx=(2, 10))
        ttk.Label(pickrow, text="kosong = otomatis").pack(side="left")

        # Semua baris ekstensi harus berada sebelum panel yang melebar,
        # kalau tidak baris terakhir akan terpotong di bawah panel.
        followrow = self._row(self)
        ttk.Label(followrow, text="Tindak lanjut sqlmap").pack(side="left")
        self.var_follow = tk.StringVar(value=FOLLOW_ACTIONS["dump"])
        self.cmb_follow = ttk.Combobox(
            followrow, textvariable=self.var_follow, state="readonly",
            width=16, values=list(FOLLOW_ACTIONS.values()))
        self.cmb_follow.pack(side="left", padx=(2, 8))
        ttk.Label(followrow, text="DB / tabel / SQL").pack(side="left")
        self.var_follow_value = tk.StringVar()
        ttk.Entry(followrow, textvariable=self.var_follow_value,
                  width=28).pack(side="left", padx=(2, 6))
        self.btn_follow = ttk.Button(followrow, text="Jalankan", width=10,
                                     command=self.run_follow, state="disabled")
        self.btn_follow.pack(side="left")
        self.btn_follow_stop = ttk.Button(followrow, text="Stop", width=6,
                                          command=self.stop_follow,
                                          state="disabled")
        self.btn_follow_stop.pack(side="left", padx=(4, 0))

        followoptrow = self._row(self)
        ttk.Label(followoptrow, text="Where").pack(side="left")
        self.var_follow_where = tk.StringVar()
        ttk.Entry(followoptrow, textvariable=self.var_follow_where,
                  width=24).pack(side="left", padx=(2, 8))
        ttk.Label(followoptrow, text="Mulai").pack(side="left")
        self.var_follow_start = tk.StringVar()
        ttk.Entry(followoptrow, textvariable=self.var_follow_start,
                  width=5).pack(side="left", padx=(2, 8))
        ttk.Label(followoptrow, text="Baris").pack(side="left")
        self.var_follow_rows = tk.StringVar()
        ttk.Entry(followoptrow, textvariable=self.var_follow_rows,
                  width=5).pack(side="left", padx=(2, 10))
        ttk.Label(followoptrow, text="Pilih dari hasil").pack(side="left")
        self.var_follow_pick = tk.StringVar()
        self.cmb_follow_pick = ttk.Combobox(
            followoptrow, textvariable=self.var_follow_pick,
            state="readonly", width=20, values=[])
        self.cmb_follow_pick.pack(side="left", padx=(2, 0))
        self.cmb_follow_pick.bind(_ev("ComboboxSelected"), self._follow_pick)
        self.var_follow_auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(followoptrow, text="Otomatis",
                        variable=self.var_follow_auto).pack(
            side="left", padx=(10, 0))
        self.btn_follow_dump = ttk.Button(
            followoptrow, text="Dump", width=6, command=self.dump_pick,
            state="disabled")
        self.btn_follow_dump.pack(side="left", padx=(6, 0))

        self._place_pin_row(pinrow)
        anchor = self._expanding_anchor()
        rows = (shellrow, sqlmaprow, tunerow, waferow, pickrow, followrow,
                followoptrow)
        if anchor is not None:
            for row in rows:
                self._place_row(row, anchor)
        else:
            for row in rows:
                row.pack(fill="x", pady=(0, 2))
        self._dbg("BUILD done")

    def _expanding_anchor(self):
        """Child pertama yang melebar; baris baru harus di atasnya."""
        try:
            for child in self.winfo_children():
                try:
                    info = child.pack_info()
                except Exception:
                    continue
                if info.get("expand") in (1, "1", True):
                    return child
        except Exception as exc:
            self._dbg("ANCHOR " + repr(exc))
        return None

    def pick_sqlmap(self):
        path = filedialog.askopenfilename(
            title="Choose sqlmap.py",
            filetypes=[("Python", "*.py"), ("sqlmap", "sqlmap*"),
                       ("All files", "*.*")])
        if path:
            self.var_sqlmap.set(path)

    def pick_sqlmap_dir(self):
        path = filedialog.askdirectory(title="Pilih folder sqlmap")
        if path:
            self.var_sqlmap.set(path)

    def _place_pin_row(self, pinrow) -> None:
        """Sisipkan sebelum panel yang melebar, bukan sesudahnya."""
        try:
            others = [item for item in self.winfo_children() if item is not pinrow]
            anchor = None
            for child in others:
                try:
                    info = child.pack_info()
                except Exception:
                    continue
                if info.get("expand") in (1, "1", True):
                    anchor = child
                    break
            if anchor is None and others:
                anchor = others[0]
            if anchor is None:
                pinrow.pack(fill="x", pady=(0, 2))
            else:
                pinrow.pack(fill="x", pady=(0, 2), before=anchor)
        except Exception as exc:
            self._dbg("PLACE " + str(exc))
            pinrow.pack(fill="x", pady=(0, 2))

    def _place_row(self, row, before) -> None:
        try:
            row.pack(fill="x", pady=(0, 2), before=before)
        except Exception as exc:
            self._dbg("PLACE row " + str(exc))
            row.pack(fill="x", pady=(0, 2))

    # -- captcha --------------------------------------------------------- #

    def _ask_captcha(self, image_url: str, blob: bytes) -> str:
        """Dipanggil dari thread pekerja; dialognya tampil di thread utama."""
        self._dbg("CAPTCHA asked")
        self._captcha_answer = ""
        self._captcha_event = threading.Event()
        self._pending_captcha = (image_url, blob)
        if not self._captcha_event.wait(180):
            self._dbg("CAPTCHA timeout")
            return ""
        self._dbg("CAPTCHA answered")
        return self._captcha_answer

    def _captcha_dialog(self, payload) -> None:
        image_url, blob = payload
        folder = getattr(self, "artifacts_dir", None) or Path("poc_out")
        path = None
        try:
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / "captcha.png"
            path.write_bytes(blob)
        except OSError:
            path = None

        top = tk.Toplevel(self)
        top.title("Captcha")
        top.transient(self.winfo_toplevel())
        top.resizable(False, False)

        photo = None
        if path is not None:
            try:
                photo = tk.PhotoImage(file=str(path))
            except Exception:
                photo = None
        if photo is not None:
            label = ttk.Label(top, image=photo)
            label.image = photo
            label.pack(padx=10, pady=8)
        else:
            ttk.Label(top, text=image_url, wraplength=320).pack(padx=10, pady=8)

        entry = ttk.Entry(top, width=18)
        entry.pack(padx=10, pady=(0, 8))
        entry.focus_set()

        def send(_event=None):
            self._captcha_answer = entry.get().strip()
            self._captcha_open = False
            self._captcha_event.set()
            top.destroy()

        def skip():
            self._captcha_answer = ""
            self._captcha_open = False
            self._captcha_event.set()
            top.destroy()

        buttons = ttk.Frame(top)
        buttons.pack(padx=10, pady=(0, 10))
        ttk.Button(buttons, text="Kirim", command=send).pack(side="left", padx=4)
        ttk.Button(buttons, text="Lewati", command=skip).pack(side="left")
        entry.bind(_ev("Return"), send)
        top.protocol("WM_DELETE_WINDOW", skip)

    def _drain_ext(self):
        try:
            pending = self._pending_captcha
            if pending is not None and not self._captcha_open:
                self._pending_captcha = None
                self._captcha_open = True
                self._captcha_dialog(pending)

            held = []
            try:
                while True:
                    kind, payload = self.queue.get_nowait()
                    if kind == "log":
                        self._append_log(payload)
                    elif kind == "follow_log":
                        self._append_log(payload)
                    elif kind == "follow_done":
                        self._follow_done(payload)
                    else:
                        held.append((kind, payload))
            except queue.Empty:
                pass
            for item in held:
                self.queue.put(item)
        except Exception as exc:
            self._dbg("DRAIN error " + repr(exc))
            try:
                self.detail.insert("end", "drain: " + str(exc) + "\n")
            except Exception:
                pass

        self._call_original("_drain")

    def _append_log(self, message) -> None:
        text = str(message)
        self._dbg("LOG " + text)
        try:
            self.detail.insert("end", text + "\n")
            self.detail.see("end")
        except Exception as exc:
            self._dbg("LOG view " + repr(exc))
        try:
            self.var_status.set(text[:70])
        except Exception as exc:
            self._dbg("LOG status " + repr(exc))

    # -- jalankan -------------------------------------------------------- #

    def _sqlmap_tuning(self):
        """Validasi teknik, level dan risk sqlmap lalu pasang ke environment."""
        try:
            tech = self.var_sqlmap_technique.get().strip().upper() or "BEU"
        except Exception:
            tech = "BEU"
        tech = "".join(ch for ch in tech if ch in "BEUSTQ") or "BEU"
        try:
            level_raw = self.var_sqlmap_level.get().strip()
        except Exception:
            level_raw = "2"
        try:
            risk_raw = self.var_sqlmap_risk.get().strip()
        except Exception:
            risk_raw = "2"
        level = (int(level_raw) if level_raw.isdigit()
                 and 1 <= int(level_raw) <= 5 else 2)
        risk = (int(risk_raw) if risk_raw.isdigit()
                and 1 <= int(risk_raw) <= 3 else 2)
        os.environ["XHG_SQLMAP_TECHNIQUE"] = tech
        os.environ["XHG_SQLMAP_LEVEL"] = str(level)
        os.environ["XHG_SQLMAP_RISK"] = str(risk)
        try:
            tamper = self.var_sqlmap_tamper.get().strip()
        except Exception:
            tamper = ""
        try:
            dbms = self.var_sqlmap_dbms.get().strip()
        except Exception:
            dbms = ""
        try:
            random_agent = bool(self.var_sqlmap_random_agent.get())
        except Exception:
            random_agent = False
        os.environ["XHG_SQLMAP_TAMPER"] = tamper
        os.environ["XHG_SQLMAP_DBMS"] = dbms
        os.environ["XHG_SQLMAP_RANDOM_AGENT"] = "1" if random_agent else ""
        return tech, level, risk

    def _sqlmap_target_env(self):
        """Baca pilihan endpoint dan parameter sqlmap ke environment."""
        try:
            endpoints = self.var_sqlmap_endpoints.get().strip()
        except Exception:
            endpoints = ""
        try:
            params = self.var_sqlmap_params.get().strip()
        except Exception:
            params = ""
        os.environ["XHG_SQLMAP_ENDPOINTS"] = endpoints
        os.environ["XHG_SQLMAP_PARAMS"] = params
        return endpoints, params

    def _report_env(self):
        """Baca centang samarkan data sensitif ke environment laporan."""
        try:
            enabled = bool(self.var_redact.get())
        except Exception:
            enabled = False
        os.environ["XHG_REPORT_REDACT"] = "1" if enabled else ""
        return enabled

    def _save_session(self, options) -> None:
        try:
            folder = (getattr(options, "artifacts_dir", None)
                      or getattr(self, "artifacts_dir", None))
            if not folder:
                return
            headers = dict(getattr(options, "headers", {}) or {})
            agent = ""
            for key, value in headers.items():
                if str(key).lower() == "user-agent":
                    agent = str(value)
            session_store.save(folder, getattr(options, "cookie", "") or "",
                               agent)
        except Exception as exc:
            self._dbg("SESSION save " + repr(exc))

    def _start_ext(self):
        """Baca kolom shell dan sqlmap di thread utama, lalu jalankan start asli."""
        try:
            self._shell_env = (
                self.var_shell_dir.get().strip(),
                self.var_shell_url.get().strip(),
                self.var_sqlmap.get().strip(),
                self.var_sqlmap_timeout.get().strip(),
            )
            os.environ["XHG_SHELL_DIR"] = self._shell_env[0]
            os.environ["XHG_SHELL_URL"] = self._shell_env[1]
            os.environ["XHG_SQLMAP"] = self._shell_env[2]
            os.environ["XHG_SQLMAP_TIMEOUT"] = self._shell_env[3]
            self._sqlmap_tuning()
            self._sqlmap_target_env()
            self._report_env()
        except Exception as exc:
            self._dbg("START env " + repr(exc))
        self._call_original("start")

    def _work_ext(self, options):
        self._dbg("WORK start")
        self._last_options = options
        try:
            shell_env = self._shell_env
            if shell_env is None:
                shell_env = (self.var_shell_dir.get().strip(),
                             self.var_shell_url.get().strip(),
                             self.var_sqlmap.get().strip(),
                             self.var_sqlmap_timeout.get().strip())
            os.environ["XHG_SHELL_DIR"] = shell_env[0]
            os.environ["XHG_SHELL_URL"] = shell_env[1]
            os.environ["XHG_SQLMAP"] = shell_env[2]
            os.environ["XHG_SQLMAP_TIMEOUT"] = shell_env[3]
            self._sqlmap_tuning()
            self._sqlmap_target_env()
            self._report_env()

            pin = self.var_pin.get().strip()
            if pin and not pin.isdigit():
                self.queue.put(("log", "PIN A bukan angka, dikosongkan"))
                pin = ""
            pin_b = self.var_pin_b.get().strip()
            if pin_b and not pin_b.isdigit():
                self.queue.put(("log", "PIN B bukan angka, dikosongkan"))
                pin_b = ""

            auth.configure(pin=pin, pin_b=pin_b, ask=self._ask_captcha,
                           headed=self.var_headed.get())
            crawler.LEDGER.clear()
        except Exception as exc:
            self._dbg("WORK prepare " + repr(exc))
        self._call_original("_work", options)
        if not getattr(options, "dry_run", False):
            self._save_session(options)
        self._dbg("WORK end")

    def _bootstrap_ext(self, options):
        """Sesi otomatis: lewati WAF, login, isi cookie. Tidak pernah fatal."""
        self._dbg("BOOT start")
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
                pin=self.var_pin.get().strip(),
                ask=self._ask_captcha,
                headless=not self.var_headed.get(),
                scope=getattr(options, "scope", None), budget=budget)
        except Exception as exc:
            self._dbg("BOOT fail " + repr(exc))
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
        self._dbg("BOOT requests used=%s remaining=%s blocked=%s" % (
            used, options.max_requests if budget is not None else "-",
            getattr(session, "blocked", 0)))
        if session.user_agent:
            options.headers = {"User-Agent": session.user_agent}
        if session.cookie:
            options.cookie = session.cookie
            self.queue.put(("log", "cookie siap: " + str(session.count)))
        self._save_session(options)
        if session.logged_in:
            options.auto_login = False
            options.require_login = False
            self.queue.put(("log", "login otomatis berhasil: " + session.note))
        else:
            options.require_login = False
            self.queue.put(("log", "login otomatis gagal: " + session.note))
        self._dbg("BOOT end")

    # -- hasil ----------------------------------------------------------- #

    def _on_done_ext(self, report):
        self._dbg("DONE")
        self._report_env()
        dry_run = bool(getattr(report, "dry_run", False))
        if not dry_run:
            self._apply_retest(report)
        self._sync_tree_findings(report)
        self._call_original("_on_done", report)
        if not dry_run:
            self._save_retest_snapshot(report)
        folder = None if dry_run else getattr(self, "artifacts_dir", None)
        if folder:
            try:
                from poc import report as report_writer
                report_writer.sync_reports(report, Path(folder), exports=True)
            except Exception as exc:
                self._dbg("REPORT sync " + repr(exc))
        coverage = getattr(self, "var_coverage", None)
        if coverage is not None and coverage.get():
            self._show_coverage()

    def _sync_tree_findings(self, report):
        """Rebuild finding rows from the final report after SQLi merges."""
        tree = getattr(self, "tree", None)
        if tree is None:
            return
        try:
            tree.delete(*tree.get_children())
        except Exception as exc:
            self._dbg("SYNC tree " + repr(exc))
            return
        items = getattr(self, "_items", None)
        if isinstance(items, dict):
            items.clear()
        for finding in getattr(report, "findings", []) or []:
            try:
                self._add_finding(finding)
            except Exception as exc:
                self._dbg("SYNC finding " + repr(exc))

    def _apply_retest(self, report, show_missing=True) -> None:
        from core import baseline
        from poc import retest
        known = set()
        details = {}
        folder = getattr(self, "artifacts_dir", None)
        if folder:
            path = Path(folder) / "poc-retest.json"
            try:
                known = baseline.load(path)
                details = baseline.load_items(path)
            except Exception as exc:
                self._dbg("RETEST load " + repr(exc))
        retest.apply(report, known, details)
        resolved = getattr(report, "resolved", [])
        if resolved and show_missing:
            try:
                self.detail.insert("end", "=== hilang sejak run sebelumnya ===\n")
                for item in resolved:
                    self.detail.insert(
                        "end", f"- {item.title} {item.location()}\n")
                self.detail.insert("end", "\n")
            except Exception as exc:
                self._dbg("RETEST view " + repr(exc))

    def _save_retest_snapshot(self, report) -> None:
        from core import baseline
        folder = getattr(self, "artifacts_dir", None)
        if not folder:
            return
        try:
            from core.poc_api import finding_fingerprints
            folder.mkdir(parents=True, exist_ok=True)
            details = {}
            for finding in report.findings:
                item = baseline.item_from_finding(finding)
                for fp in finding_fingerprints(finding):
                    details[fp] = dict(item, fingerprint=fp)
            baseline.save(Path(folder) / "poc-retest.json", set(details),
                          report.target, details=details)
        except Exception as exc:
            self._dbg("RETEST save " + repr(exc))

    def _show_coverage(self) -> None:
        rows = list(crawler.LEDGER)
        if not rows:
            return
        used = sum(1 for row in rows if row.get("status") == "pakai")
        hosts = [row for row in rows if row.get("status") == "host"]
        self.detail.insert("end", "=== cakupan ===\n")
        self.detail.insert(
            "end", str(used) + " dipakai, "
            + str(len(rows) - used - len(hosts)) + " dilewati\n")
        for row in hosts:
            self.detail.insert("end", "+ host " + row.get("url", "") + "\n")
        for row in rows:
            if row.get("status") == "host":
                continue
            mark = "+" if row.get("status") == "pakai" else "-"
            reason = row.get("reason") or ""
            line = mark + " " + row.get("url", "")
            if reason:
                line += "  [" + reason + "]"
            self.detail.insert("end", line + "\n")
        self.detail.insert("end", "\n")

    # -- tindak lanjut sqlmap -------------------------------------------- #

    def _follow_folder(self, finding):
        extra = getattr(finding, "extra", None) or {}
        base = getattr(self, "artifacts_dir", None) or Path("poc_out")
        return Path(extra.get("sqlmap_out") or (Path(base) / "sqlmap"))

    def _show_finding_ext(self, _event=None):
        self._call_original("_show_finding", _event)
        try:
            selection = self.tree.selection()
            finding = self._items.get(selection[0]) if selection else None
        except Exception as exc:
            self._dbg("FINDING select " + repr(exc))
            finding = None
        previous = getattr(self, "_follow_finding", None)
        self._follow_finding = finding if _followable(finding) else None
        if self._follow_finding is not previous:
            self._follow_pick_action = ""
            self._follow_pick_base = ""
            try:
                self.cmb_follow_pick.config(values=[])
                self.var_follow_pick.set("")
            except Exception as exc:
                self._dbg("FINDING pick " + repr(exc))
        self._set_follow_state()
        if self._follow_finding is None or self._follow_busy:
            return
        try:
            self.detail.insert(
                "end",
                "Tindak lanjut: pilih aksi, isi DB/tabel/SQL bila perlu, "
                "lalu klik Jalankan. Tidak perlu scan ulang.\n")
            self._show_history(self._follow_finding)
        except Exception as exc:
            self._dbg("FINDING hint " + repr(exc))

    def _show_history(self, finding) -> None:
        try:
            entries = history_for(self._follow_folder(finding),
                                  finding.fingerprint())
        except Exception as exc:
            self._dbg("FOLLOW history " + repr(exc))
            return
        if not entries:
            return
        self.detail.insert("end", "\nRiwayat tindak lanjut:\n")
        for entry in entries[-10:]:
            state = "ok" if entry.get("ok") else "gagal"
            if entry.get("error"):
                state += ": " + str(entry["error"])
            line = (f"- {entry.get('time', '')} {entry.get('label', '')}"
                    f" [{state}]")
            if entry.get("value"):
                line += " nilai=" + str(entry["value"])
            if entry.get("rows"):
                line += " baris=" + str(entry["rows"])
            if entry.get("file"):
                line += " file=" + str(entry["file"])
            self.detail.insert("end", line + "\n")

    def _set_follow_state(self) -> None:
        button = getattr(self, "btn_follow", None)
        if button is None:
            return
        try:
            ready = self._follow_finding is not None and not self._follow_busy
            button.config(state="normal" if ready else "disabled")
            stop_button = getattr(self, "btn_follow_stop", None)
            if stop_button is not None:
                stop_button.config(
                    state="normal" if self._follow_busy else "disabled")
            dump_button = getattr(self, "btn_follow_dump", None)
            if dump_button is not None:
                dump_ready = (ready and getattr(self, "_follow_pick_action", "")
                              == "columns")
                dump_button.config(
                    state="normal" if dump_ready else "disabled")
            main_stop = getattr(self, "btn_stop", None)
            if main_stop is not None:
                if self._follow_busy:
                    main_stop.config(state="normal")
                elif str(self.btn_run.cget("state")) == "normal":
                    main_stop.config(state="disabled")
        except Exception as exc:
            self._dbg("FOLLOW state " + repr(exc))

    def _stop_ext(self):
        if self._follow_busy:
            self.stop_follow()
            return
        self._call_original("stop")

    def stop_follow(self):
        if not self._follow_busy:
            return
        cancel = getattr(self, "_follow_cancel", None)
        if cancel is not None:
            cancel.set()
        try:
            self.var_status.set("menghentikan tindak lanjut sqlmap...")
        except Exception:
            pass

    def _follow_int(self, raw) -> int:
        text = str(raw or "").strip()
        return int(text) if text.isdigit() else 0

    def run_follow(self):
        finding = self._follow_finding
        if finding is None or self._follow_busy:
            return
        try:
            auto = bool(self.var_follow_auto.get())
        except Exception:
            auto = False
        if auto:
            action = "auto"
            value = ""
        else:
            action = FOLLOW_KEYS.get(self.var_follow.get().strip(), "dump")
            value = self.var_follow_value.get().strip()
            if action == "query" and not value:
                messagebox.showinfo("sqlmap", "Isi SQL query dulu.")
                return
        self._start_follow(finding, action, value, auto)

    def _start_follow(self, finding, action, value, auto=False):
        if finding is None or self._follow_busy:
            return False
        extra = getattr(finding, "extra", None) or {}
        url = str(extra.get("sqlmap_url") or finding.url)
        try:
            guard = load_guard(
                confirmed=bool(self.var_confirm.get()),
                scope_path=self.var_scope.get().strip(),
                max_requests=(self.var_max.get().strip() or None),
                target=url)
        except GuardError as exc:
            messagebox.showerror("PoC safety", str(exc))
            try:
                self.var_status.set("follow-up refused")
            except Exception as status_exc:
                self._dbg("FOLLOW status " + repr(status_exc))
            return False
        if auto:
            step = {"action": "auto", "value": "", "url": url}
            action_label = "auto chain (dbs -> tables -> columns -> dump)"
        else:
            step = {"action": action, "value": value, "url": url}
            action_label = (f"{action} "
                            f"({FOLLOW_ACTIONS.get(action, action)})")
        summary = follow_plan_summary(guard, [step], action_label)
        if not messagebox.askokcancel(
                "Confirm sqlmap follow-up",
                summary + "\n\nStart sqlmap follow-up?"):
            try:
                self.var_status.set("cancelled before follow-up")
            except Exception as status_exc:
                self._dbg("FOLLOW status " + repr(status_exc))
            return False
        budget = RequestBudget(guard.max_requests)
        where = self.var_follow_where.get().strip()
        rows = self._follow_int(self.var_follow_rows.get())
        start = self._follow_int(self.var_follow_start.get())
        try:
            os.environ["XHG_SQLMAP"] = self.var_sqlmap.get().strip()
            os.environ["XHG_SQLMAP_TIMEOUT"] = self.var_sqlmap_timeout.get().strip()
            self._sqlmap_tuning()
            self._report_env()
        except Exception as exc:
            self._dbg("FOLLOW env " + repr(exc))
        base = getattr(self, "artifacts_dir", None) or Path("poc_out")
        outdir = str(extra.get("sqlmap_out") or (Path(base) / "sqlmap"))
        options = self._last_options
        session = {}
        try:
            session = session_store.load(getattr(self, "artifacts_dir", None)
                                         or Path("poc_out"))
        except Exception as exc:
            self._dbg("FOLLOW session " + repr(exc))
        cookie = (getattr(options, "cookie", "") or session.get("cookie", "")
                  or self.var_cookie.get().strip())
        headers = {}
        session_ua = session.get("user_agent", "")
        if session_ua:
            headers["User-Agent"] = session_ua
        headers.update(dict(getattr(options, "headers", {}) or {}))
        self._follow_busy = True
        self._follow_cancel = threading.Event()
        self._set_follow_state()
        label = AUTO_FOLLOW_LABEL if auto else FOLLOW_ACTIONS[action]
        try:
            self.var_status.set("sqlmap tindak lanjut: " + label)
            self.detail.insert(
                "end", "\n=== tindak lanjut sqlmap: " + label + " ===\n"
                + url + "\n")
            self.detail.see("end")
        except Exception as exc:
            self._dbg("FOLLOW view " + repr(exc))
        threading.Thread(
            target=self._follow_work,
            args=(finding, action, value, url, outdir, cookie, headers,
                  where, rows, start, auto, budget),
            name="sqlmap-follow", daemon=True).start()
        return True

    def _follow_work(self, finding, action, value, url, outdir, cookie,
                     headers, where="", rows=0, start=0, auto=False,
                     budget=None):
        try:
            from poc.plugins import sqlmap as sqlmap_plugin
            if auto:
                result = sqlmap_plugin.auto_follow(
                    url, cookie=cookie, headers=headers, outdir=outdir,
                    where=where, rows=rows, start=start,
                    cancel=getattr(self, "_follow_cancel", None),
                    log=lambda m: self.queue.put(("follow_log", m)),
                    budget=budget)
            else:
                result = sqlmap_plugin.follow_up(
                    url, action, value, cookie=cookie, headers=headers,
                    outdir=outdir, where=where, rows=rows, start=start,
                    cancel=getattr(self, "_follow_cancel", None),
                    log=lambda m: self.queue.put(("follow_log", m)),
                    budget=budget)
        except Exception as exc:
            self._dbg("FOLLOW error " + repr(exc))
            result = {"ok": False, "timed_out": False, "cancelled": False,
                      "error": repr(exc), "command": [], "output": "",
                      "rows": [], "lists": [], "file": "", "label": "",
                      "value": value, "steps": []}
        self.queue.put(("follow_done", (finding, action, result)))

    def _follow_auto_done(self, finding, result):
        steps = result.get("steps") or []
        lines = ["", "=== tindak lanjut otomatis: dbs -> tabel -> kolom -> "
                 "dump ==="]
        if result.get("cancelled"):
            lines.append("status: dibatalkan, proses dihentikan")
        elif result.get("timed_out"):
            lines.append("status: timeout, proses dihentikan")
        elif not result.get("ok"):
            lines.append("status: gagal: "
                         + str(result.get("error") or "tidak diketahui"))
        else:
            lines.append("status: selesai, " + str(len(steps)) + " langkah")
        for step in steps:
            step_action = step.get("action", "")
            label = FOLLOW_ACTIONS.get(step_action, step_action)
            lines.extend(self._finish_follow_step(
                finding, step_action, label, step.get("result") or {}))
        try:
            self.detail.insert("end", "\n".join(lines) + "\n\n")
            self.detail.see("end")
        except Exception as exc:
            self._dbg("FOLLOW view " + repr(exc))
        try:
            state = "dibatalkan" if result.get("cancelled") else (
                "timeout" if result.get("timed_out") else (
                    "gagal" if not result.get("ok") else "selesai"))
            self.var_status.set("tindak lanjut otomatis: " + state)
        except Exception as exc:
            self._dbg("FOLLOW status " + repr(exc))

    def _follow_done(self, payload):
        finding, action, result = payload
        self._follow_busy = False
        self._follow_cancel = None
        self._set_follow_state()
        if action == "auto":
            self._follow_auto_done(finding, result)
            return
        label = FOLLOW_ACTIONS.get(action, action)
        lines = self._finish_follow_step(finding, action, label, result)
        try:
            self.detail.insert("end", "\n".join(lines) + "\n\n")
            self.detail.see("end")
        except Exception as exc:
            self._dbg("FOLLOW view " + repr(exc))
        try:
            state = "dibatalkan" if result.get("cancelled") else (
                "timeout" if result.get("timed_out") else (
                    "gagal" if not result.get("ok") else "selesai"))
            self.var_status.set("tindak lanjut " + label + ": " + state)
        except Exception as exc:
            self._dbg("FOLLOW status " + repr(exc))

    def _finish_follow_step(self, finding, action, label, result):
        value = result.get("value", "")
        rows = result.get("rows") or []
        lists = result.get("lists") or []
        output = result.get("output") or ""
        lines = ["", "=== hasil tindak lanjut: " + label + " ==="]
        if result.get("cancelled"):
            lines.append("status: dibatalkan, proses dihentikan")
        elif result.get("timed_out"):
            lines.append("status: timeout, proses dihentikan")
        elif not result.get("ok"):
            lines.append("status: gagal: "
                         + str(result.get("error") or "tidak diketahui"))
        elif rows:
            lines.append("status: selesai, " + str(len(rows)) + " baris tabel")
        elif lists:
            lines.append("status: selesai, " + str(len(lists)) + " nama")
        else:
            lines.append("status: selesai")
        if result.get("file"):
            lines.append("file: " + str(result["file"]))
        if rows:
            lines.append("")
            lines.append("=== rows ===")
            lines.extend(rows[:120])
        elif lists:
            lines.append("")
            lines.append("=== daftar ===")
            lines.extend(lists[:120])
        elif output.strip():
            lines.append("")
            lines.extend(output.strip().splitlines()[-40:])
        entry = None
        try:
            entry = append_history(self._follow_folder(finding),
                                   finding.fingerprint(), action, value,
                                   result)
        except Exception as exc:
            self._dbg("FOLLOW history " + repr(exc))
        if entry is not None:
            lines.append("")
            lines.append("riwayat: " + entry["time"] + " " + entry["label"]
                         + (" [ok]" if entry["ok"] else " [gagal]"))
        if result.get("ok") and action in ("dbs", "tables", "columns"):
            self._set_pick(action, value, lists)
        if result.get("ok"):
            self._record_follow_finding(finding, action, label, result)
        return lines

    def _set_pick(self, action, value, names) -> None:
        self._follow_pick_action = action
        self._follow_pick_base = value
        if action == "tables":
            db = ""
            if "." in value:
                db = value.split(".")[0].strip()
            elif value and ":" not in value:
                db = value.strip()
            if db:
                self._follow_db = db
        elif action == "columns" and not getattr(self, "_follow_db", ""):
            if "." in value:
                db = value.split(".")[0].strip()
                if db:
                    self._follow_db = db
        try:
            self.cmb_follow_pick.config(values=list(names or []))
            self.var_follow_pick.set("")
        except Exception as exc:
            self._dbg("FOLLOW pick " + repr(exc))
        try:
            self._set_follow_state()
        except Exception as exc:
            self._dbg("FOLLOW state " + repr(exc))

    def _follow_pick(self, _event=None):
        try:
            name = self.var_follow_pick.get().strip()
        except Exception:
            return
        if not name:
            return
        action = getattr(self, "_follow_pick_action", "")
        current = self.var_follow_value.get().strip()
        base = getattr(self, "_follow_pick_base", "")
        next_action, next_value = "", ""
        try:
            if action == "dbs":
                self._follow_db = name
                self.var_follow_value.set(name)
                next_action, next_value = "tables", name
            elif action == "tables":
                db = getattr(self, "_follow_db", "")
                if not db and "." in current:
                    db = current.split(".")[0].strip()
                target = (db + "." if db else "") + name
                self.var_follow_value.set(target)
                next_action, next_value = "columns", target
            elif action == "columns":
                target = current or base
                if not target:
                    return
                if ":" in target:
                    head, _, cols = target.partition(":")
                    existing = [c.strip() for c in cols.split(",") if c.strip()]
                    if name not in existing:
                        existing.append(name)
                    self.var_follow_value.set(head + ":" + ",".join(existing))
                else:
                    self.var_follow_value.set(target + ":" + name)
            else:
                return
            self.var_status.set("nilai diisi: " + self.var_follow_value.get())
        except Exception as exc:
            self._dbg("FOLLOW pick " + repr(exc))
            return
        finding = getattr(self, "_follow_finding", None)
        if (next_action and finding is not None
                and not getattr(self, "_follow_busy", False)):
            try:
                self.var_follow.set(FOLLOW_ACTIONS[next_action])
            except Exception:
                pass
            self._start_follow(finding, next_action, next_value)

    def dump_pick(self):
        """Jalankan dump untuk tabel dari hasil daftar kolom."""
        finding = self._follow_finding
        if finding is None or self._follow_busy:
            return
        value = (self.var_follow_value.get().strip()
                 or getattr(self, "_follow_pick_base", ""))
        if not value:
            messagebox.showinfo("sqlmap", "Pilih tabel dulu.")
            return
        try:
            self.var_follow.set(FOLLOW_ACTIONS["dump"])
        except Exception:
            pass
        self._start_follow(finding, "dump", value)

    def _record_follow_finding(self, finding, action, label, result):
        self._report_env()
        try:
            from poc import report as report_writer
        except Exception as exc:
            self._dbg("FOLLOW import " + repr(exc))
            return
        new_finding = make_follow_finding(finding, action, result)
        if new_finding is None:
            return
        report = getattr(self, "report", None)
        if report is not None:
            add_follow_finding(report, new_finding)
            try:
                self._apply_retest(report, show_missing=False)
            except Exception as exc:
                self._dbg("FOLLOW retest " + repr(exc))
        self._replace_tree_finding(new_finding)
        if report is None:
            return
        try:
            self._save_retest_snapshot(report)
        except Exception as exc:
            self._dbg("FOLLOW snapshot " + repr(exc))
        folder = getattr(self, "artifacts_dir", None)
        if folder:
            try:
                report_writer.sync_reports(report, Path(folder))
            except Exception as exc:
                self._dbg("FOLLOW report " + repr(exc))

    def _replace_tree_finding(self, new_finding):
        """Drop an old row with the same fingerprint, then add the finding."""
        try:
            key = new_finding.fingerprint()
        except Exception:
            key = ""
        if key:
            try:
                items = getattr(self, "_items", {})
                for iid, item in list(items.items()):
                    if item is new_finding:
                        continue
                    try:
                        same = item.fingerprint() == key
                    except Exception:
                        same = False
                    if not same:
                        continue
                    try:
                        self.tree.delete(iid)
                    except Exception as exc:
                        self._dbg("FOLLOW tree " + repr(exc))
                    items.pop(iid, None)
            except Exception as exc:
                self._dbg("FOLLOW tree " + repr(exc))
        self._add_finding(new_finding)
