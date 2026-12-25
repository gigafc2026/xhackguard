"""Ekstensi tab PoC: PIN, captcha, daftar cakupan, dan catatan debug.

PocTab mendefinisikan sendiri _build, _drain, _work, _bootstrap, dan _on_done,
dan PocTab berada lebih dulu di MRO, jadi menimpa nama yang sama tidak cukup.
Karena itu setiap metode di sini diberi akhiran _ext, lalu diikat sebagai
atribut instance saat _build_ext selesai. Atribut instance didahului kelas,
sehingga pengikatan itu yang menang. Metode asli dipanggil lewat _original yang
menelusuri MRO melewati PocExt.

Catatan debug ditulis ke debug_poc.log, bukan ke stdout, karena aplikasi bisa
dijalankan tanpa jendela konsol.
"""

from __future__ import annotations

import queue
import os
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from poc import auth, crawler

LT = chr(60)
GT = chr(62)


def _ev(name: str) -> str:
    return LT * 2 + name + GT * 2


class PocExt:
    _shell_env = None

    def __init__(self, *args, **kwargs):
        self._pending_captcha = None
        self._captcha_open = False
        self._captcha_answer = ""
        self._captcha_event = threading.Event()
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
        try:
            self.btn_run.config(command=self._start_ext)
        except Exception as exc:
            self._dbg("START bind " + repr(exc))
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

        # Semua baris ekstensi harus berada sebelum panel yang melebar,
        # kalau tidak baris terakhir akan terpotong di bawah panel.
        self._place_pin_row(pinrow)
        self._place_row(shellrow, pinrow)
        self._place_row(sqlmaprow, shellrow)
        self._dbg("BUILD done")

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
        except Exception as exc:
            self._dbg("START env " + repr(exc))
        self._call_original("start")

    def _work_ext(self, options):
        self._dbg("WORK start")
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
        self._dbg("WORK end")

    def _bootstrap_ext(self, options):
        """Sesi otomatis: lewati WAF, login, isi cookie. Tidak pernah fatal."""
        self._dbg("BOOT start")
        try:
            from poc import bootstrap
        except Exception as exc:
            self.queue.put(("log", "bootstrap tidak tersedia: " + str(exc)))
            return
        self.queue.put(("log", "menyiapkan sesi..."))
        try:
            session = bootstrap.prepare(
                options.url, options.account_a,
                pin=self.var_pin.get().strip(),
                ask=self._ask_captcha,
                headless=not self.var_headed.get())
        except Exception as exc:
            self._dbg("BOOT fail " + repr(exc))
            self.queue.put(("log", "bootstrap gagal: " + str(exc)))
            return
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
        self._dbg("BOOT end")

    # -- hasil ----------------------------------------------------------- #

    def _on_done_ext(self, report):
        self._dbg("DONE")
        self._apply_retest(report)
        self._call_original("_on_done", report)
        self._save_retest_snapshot(report)
        folder = getattr(self, "artifacts_dir", None)
        if folder:
            try:
                from poc import report as report_writer
                report_writer.write_json(report, folder / "poc-report.json")
            except Exception as exc:
                self._dbg("REPORT json " + repr(exc))
        coverage = getattr(self, "var_coverage", None)
        if coverage is not None and coverage.get():
            self._show_coverage()

    def _apply_retest(self, report) -> None:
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
        if resolved:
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
            folder.mkdir(parents=True, exist_ok=True)
            details = {finding.fingerprint(): baseline.item_from_finding(finding)
                       for finding in report.findings}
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
