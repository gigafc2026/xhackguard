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
from tkinter import filedialog, messagebox, ttk

from poc import auth, crawler
from poc.plugins.sqlmap import FOLLOW_ACTIONS

LT = chr(60)
GT = chr(62)

FOLLOW_KEYS = {label: key for key, label in FOLLOW_ACTIONS.items()}
_SQLMAP_SKIP = ("not found", "no injection", "timed out", "could not be started")


def _ev(name: str) -> str:
    return LT * 2 + name + GT * 2


def _followable(finding) -> bool:
    """True when a finding came from sqlmap and has a URL to continue on."""
    if finding is None:
        return False
    if getattr(finding, "plugin_id", "") != "poc.sqlmap":
        return False
    url = str(getattr(finding, "url", "") or "")
    if not url.startswith(("http://", "https://")):
        return False
    title = str(getattr(finding, "title", "") or "").lower()
    if any(part in title for part in _SQLMAP_SKIP):
        return False
    return "sqlmap" in title and any(
        part in title for part in ("confirmed", "extracted", "follow", "dump"))


class PocExt:
    _shell_env = None

    def __init__(self, *args, **kwargs):
        self._pending_captcha = None
        self._captcha_open = False
        self._captcha_answer = ""
        self._captcha_event = threading.Event()
        self._follow_finding = None
        self._follow_busy = False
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
        anchor = self._expanding_anchor()
        if anchor is not None:
            self._place_row(followrow, anchor)
        else:
            followrow.pack(fill="x", pady=(0, 2))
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

    # -- tindak lanjut sqlmap -------------------------------------------- #

    def _show_finding_ext(self, _event=None):
        self._call_original("_show_finding", _event)
        try:
            selection = self.tree.selection()
            finding = self._items.get(selection[0]) if selection else None
        except Exception as exc:
            self._dbg("FINDING select " + repr(exc))
            finding = None
        self._follow_finding = finding if _followable(finding) else None
        self._set_follow_state()
        if self._follow_finding is not None and not self._follow_busy:
            try:
                self.detail.insert(
                    "end",
                    "Tindak lanjut: pilih aksi, isi DB/tabel/SQL bila perlu, "
                    "lalu klik Jalankan. Tidak perlu scan ulang.\n")
            except Exception as exc:
                self._dbg("FINDING hint " + repr(exc))

    def _set_follow_state(self) -> None:
        button = getattr(self, "btn_follow", None)
        if button is None:
            return
        try:
            ready = self._follow_finding is not None and not self._follow_busy
            button.config(state="normal" if ready else "disabled")
        except Exception as exc:
            self._dbg("FOLLOW state " + repr(exc))

    def run_follow(self):
        finding = self._follow_finding
        if finding is None or self._follow_busy:
            return
        action = FOLLOW_KEYS.get(self.var_follow.get().strip(), "dump")
        value = self.var_follow_value.get().strip()
        if action == "query" and not value:
            messagebox.showinfo("sqlmap", "Isi SQL query dulu.")
            return
        try:
            os.environ["XHG_SQLMAP"] = self.var_sqlmap.get().strip()
            os.environ["XHG_SQLMAP_TIMEOUT"] = self.var_sqlmap_timeout.get().strip()
        except Exception as exc:
            self._dbg("FOLLOW env " + repr(exc))
        extra = getattr(finding, "extra", None) or {}
        url = str(extra.get("sqlmap_url") or finding.url)
        outdir = str(extra.get("sqlmap_out") or
                     ((self.artifacts_dir or Path("poc_out")) / "sqlmap"))
        options = self._last_options
        cookie = getattr(options, "cookie", "") or self.var_cookie.get().strip()
        headers = dict(getattr(options, "headers", {}) or {})
        self._follow_busy = True
        self._set_follow_state()
        label = FOLLOW_ACTIONS[action]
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
            args=(finding, action, value, url, outdir, cookie, headers),
            name="sqlmap-follow", daemon=True).start()

    def _follow_work(self, finding, action, value, url, outdir, cookie,
                     headers):
        try:
            from poc.plugins import sqlmap as sqlmap_plugin
            result = sqlmap_plugin.follow_up(
                url, action, value, cookie=cookie, headers=headers,
                outdir=outdir,
                log=lambda m: self.queue.put(("follow_log", m)))
        except Exception as exc:
            self._dbg("FOLLOW error " + repr(exc))
            result = {"ok": False, "timed_out": False, "error": repr(exc),
                      "command": [], "output": "", "rows": [], "file": ""}
        self.queue.put(("follow_done", (finding, action, result)))

    def _follow_done(self, payload):
        finding, action, result = payload
        self._follow_busy = False
        self._set_follow_state()
        label = FOLLOW_ACTIONS.get(action, action)
        rows = result.get("rows") or []
        output = result.get("output") or ""
        lines = ["", "=== hasil tindak lanjut: " + label + " ==="]
        if result.get("timed_out"):
            lines.append("status: timeout, proses dihentikan")
        elif not result.get("ok"):
            lines.append("status: gagal: "
                         + str(result.get("error") or "tidak diketahui"))
        else:
            lines.append("status: selesai, " + str(len(rows)) + " baris tabel")
        if result.get("file"):
            lines.append("file: " + str(result["file"]))
        if rows:
            lines.append("")
            lines.append("=== rows ===")
            lines.extend(rows[:120])
        elif output.strip():
            lines.append("")
            lines.extend(output.strip().splitlines()[-40:])
        try:
            self.detail.insert("end", "\n".join(lines) + "\n\n")
            self.detail.see("end")
        except Exception as exc:
            self._dbg("FOLLOW view " + repr(exc))
        try:
            state = "timeout" if result.get("timed_out") else (
                "gagal" if not result.get("ok") else "selesai")
            self.var_status.set("tindak lanjut " + label + ": " + state)
        except Exception as exc:
            self._dbg("FOLLOW status " + repr(exc))
        if result.get("ok"):
            self._record_follow_finding(finding, action, label, result)

    def _record_follow_finding(self, finding, action, label, result):
        try:
            from core.poc_api import PocFinding, PocResult, Status
            from core.plugin_api import Severity
            from poc import report as report_writer
        except Exception as exc:
            self._dbg("FOLLOW import " + repr(exc))
            return
        rows = result.get("rows") or []
        output = result.get("output") or ""
        artifacts = []
        path = result.get("file") or ""
        if path:
            try:
                base = self.artifacts_dir.parent
                artifacts = [Path(path).resolve().relative_to(
                    base.resolve()).as_posix()]
            except Exception:
                artifacts = [str(path).replace("\\", "/")]
        extra = dict(getattr(finding, "extra", None) or {})
        url = str(extra.get("sqlmap_url") or finding.url)
        common = dict(
            status=Status.CONFIRMED, confidence="high", category="poc.sqli",
            url=url, param=finding.param, method=finding.method or "GET",
            description="Follow-up from the selected sqlmap finding; sqlmap "
                        "reused its saved session instead of a new scan.",
            remediation="Prepared statements for every parameter.",
            cwe="CWE-89", owasp="A03:2021", plugin_id="poc.sqlmap",
            artifacts=artifacts, extra=extra)
        if rows:
            new_finding = PocFinding(
                title="sqlmap follow-up: dumped rows (" + label.lower() + ")",
                severity=Severity.CRITICAL,
                evidence="\n".join(rows[:120])[:4000],
                impact="Data behind the endpoint is readable.",
                tags=["sqli", "sqlmap", "dump", "follow-up"], **common)
        else:
            tail = output.strip()[-2000:]
            if not tail:
                return
            new_finding = PocFinding(
                title="sqlmap follow-up: " + label.lower(),
                severity=Severity.HIGH, evidence=tail,
                impact="The parameter reaches the query.",
                tags=["sqli", "sqlmap", "follow-up"], **common)
        self._add_finding(new_finding)
        report = getattr(self, "report", None)
        if report is None:
            return
        target = None
        for item in report.results:
            if item.plugin_id == "poc.sqlmap":
                target = item
                break
        if target is None:
            target = PocResult(plugin_id="poc.sqlmap",
                               plugin_name="sqlmap (delegated)")
            report.results.append(target)
        target.findings.append(new_finding)
        folder = getattr(self, "artifacts_dir", None)
        if folder:
            try:
                report_writer.write_json(report, Path(folder) / "poc-report.json")
            except Exception as exc:
                self._dbg("FOLLOW report " + repr(exc))
