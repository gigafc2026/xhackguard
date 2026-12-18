"""
XHackGuard - Scan engine
========================

Runs a list of plugins against a target (file or directory) and produces a
:class:`ScanReport`.

Design points
-------------
* Plugins run sequentially but each in its own worker thread with a hard
  timeout, so a pathological regex cannot freeze the UI.
* Cancellation is cooperative: ``ctx.check_cancel()`` raises PluginCancelled,
  and the engine stops the queue on the first cancel request.
* A plugin exception is converted into ``PluginResult(ok=False, error=...)``
  and never aborts the remaining plugins.
* Findings are de-duplicated across plugins at the end.
* Every finding gets attack/patch text attached before it leaves the engine, so
  a plugin that only fills description and remediation still produces an
  actionable report.
"""

from __future__ import annotations

import queue
import threading
import time
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from . import APP_VERSION
from . import attack
from .plugin_api import (
    Finding,
    Plugin,
    PluginCancelled,
    PluginResult,
    ScanContext,
    ScanReport,
    SourceFile,
    Severity,
    collect_files,
)
from .registry import PluginRegistry

LogFn = Callable[[str], None]
ProgressFn = Callable[[int, int, str], None]


@dataclass
class ScanOptions:
    path: str
    include: Optional[Sequence[str]] = None
    exclude: Optional[Sequence[str]] = None
    max_files: int = 20000
    max_file_bytes: int = 2 * 1024 * 1024
    plugin_timeout: float = 180.0
    plugin_ids: Optional[Sequence[str]] = None   # None = all enabled
    min_severity: str = "info"
    extra_config: Dict[str, str] = None          # type: ignore[assignment]

    def __post_init__(self):
        if self.extra_config is None:
            self.extra_config = {}


class ScanEngine:
    def __init__(self, registry: PluginRegistry):
        self.registry = registry
        self._cancel = threading.Event()
        self._running = False
        self.current_report: Optional[ScanReport] = None

    # ------------------------------------------------------------------ #
    @property
    def running(self) -> bool:
        return self._running

    def cancel(self) -> None:
        self._cancel.set()

    # ------------------------------------------------------------------ #
    def _selected(self, opts: ScanOptions) -> List[Plugin]:
        pool = [r.plugin for r in self.registry.active()]
        if opts.plugin_ids is not None:
            wanted = set(opts.plugin_ids)
            pool = [p for p in pool if p.id in wanted]
        return [p for p in pool if p.enabled_by_default]

    # ------------------------------------------------------------------ #
    def scan(self, opts: ScanOptions,
             on_log: Optional[LogFn] = None,
             on_progress: Optional[ProgressFn] = None,
             on_finding: Optional[Callable[[Finding], None]] = None,
             ) -> ScanReport:
        """Blocking scan. Run this in a background thread from the UI."""
        log = on_log or (lambda m: None)
        prog = on_progress or (lambda done, total, msg: None)
        self._cancel.clear()
        self._running = True

        target = Path(opts.path).expanduser()
        report = ScanReport(target=str(target), app_version=APP_VERSION,
                            scan_id=uuid.uuid4().hex[:12])
        self.current_report = report

        try:
            if not target.exists():
                report.results.append(PluginResult(
                    plugin_id="engine", plugin_name="engine", ok=False,
                    error=f"path not found: {target}"))
                report.finished_at = time.time()
                return report

            # ---- file collection ------------------------------------- #
            log(f"Target: {target}")
            log("Collecting files...")
            if target.is_file():
                files = [SourceFile(target, target.parent, opts.max_file_bytes)]
            else:
                files = collect_files(
                    target,
                    include=opts.include,
                    exclude=opts.exclude,
                    max_files=opts.max_files,
                    max_file_bytes=opts.max_file_bytes,
                    on_progress=lambda n, rel: prog(0, 0, f"{n} files found"),
                )
            report.files_scanned = len(files)
            log(f"{len(files)} file(s) collected")

            if not files:
                log("No files matched - nothing to scan")
                report.finished_at = time.time()
                return report

            plugins = self._selected(opts)
            if not plugins:
                log("No plugins selected")
                report.finished_at = time.time()
                return report

            log(f"Running {len(plugins)} plugin(s)")
            total = len(plugins)

            for idx, plugin in enumerate(plugins, start=1):
                if self._cancel.is_set():
                    log("Scan cancelled")
                    break
                prog(idx - 1, total, f"[{idx}/{total}] {plugin.name}")
                log(f"-> {plugin.name} (v{getattr(plugin, 'version', '?')})")
                result = self._run_one(plugin, target, files, opts, log, on_finding)
                report.results.append(result)
                if result.ok:
                    log(f"   {len(result.findings)} finding(s) in {result.duration:.2f}s")
                elif result.cancelled:
                    log("   cancelled")
                else:
                    log(f"   plugin error: {result.error.splitlines()[0] if result.error else 'unknown'}")
                prog(idx, total, f"[{idx}/{total}] {plugin.name}")

            removed = report.dedupe()
            if removed:
                log(f"De-duplicated {removed} finding(s)")

            # severity filter
            if opts.min_severity and opts.min_severity != "info":
                floor = Severity.parse(opts.min_severity).rank
                for r in report.results:
                    r.findings = [f for f in r.findings if f.severity.rank >= floor]

            report.finished_at = time.time()
            counts = report.counts()
            log("Scan finished in %.2fs - %s" % (
                report.duration,
                ", ".join(f"{k}:{v}" for k, v in counts.items() if v),
            ))
            return report
        finally:
            self._running = False

    # ------------------------------------------------------------------ #
    def _run_one(self, plugin: Plugin, target: Path, files: List[SourceFile],
                 opts: ScanOptions, log: LogFn,
                 on_finding: Optional[Callable[[Finding], None]]) -> PluginResult:
        result = PluginResult(plugin_id=plugin.id, plugin_name=plugin.name)
        ctx = ScanContext(
            target=str(target),
            root=target if target.is_dir() else target.parent,
            files=files,
            config=dict(opts.extra_config or {}),
            on_log=log,
            timeout=opts.plugin_timeout,
            cancel_event=self._cancel,
        )

        box: "queue.Queue[tuple]" = queue.Queue()

        def _worker():
            started = time.perf_counter()
            try:
                plugin.setup(ctx)
                plugin.run(ctx)
                box.put(("ok", time.perf_counter() - started, None))
            except PluginCancelled:
                box.put(("cancelled", time.perf_counter() - started, None))
            except Exception:
                box.put(("error", time.perf_counter() - started,
                         traceback.format_exc(limit=6)))
            finally:
                try:
                    plugin.teardown(ctx)
                except Exception:
                    pass

        t = threading.Thread(target=_worker, name=f"plugin-{plugin.id}", daemon=True)
        started = time.perf_counter()
        t.start()
        try:
            status, elapsed, err = box.get(timeout=opts.plugin_timeout)
        except queue.Empty:
            self._cancel.set()  # signal cooperative plugins to unwind
            status, elapsed, err = "error", time.perf_counter() - started, (
                f"plugin exceeded {opts.plugin_timeout:.0f}s timeout and was abandoned")
        else:
            pass

        # collect whatever the plugin managed to report before dying
        findings = ctx.findings()
        # attach attack + patch text before anything downstream sees them
        attack.enrich_all(findings, root=ctx.root)
        for f in findings:
            f.plugin_id = f.plugin_id or plugin.id
            if on_finding:
                try:
                    on_finding(f)
                except Exception:
                    pass

        result.findings = findings
        result.duration = float(elapsed or 0.0)
        result.ok = status == "ok"
        result.cancelled = status == "cancelled"
        result.error = err or ""
        return result


# --------------------------------------------------------------------------- #
# Convenience: scan a single snippet of text (used later by the "Paste code"
# tab).  We materialise the text as a temp file so every plugin works unchanged.
# --------------------------------------------------------------------------- #
def scan_text_snippet(engine: ScanEngine, text: str, filename: str = "snippet.txt",
                      plugin_timeout: float = 60.0,
                      on_log: Optional[LogFn] = None) -> ScanReport:
    import tempfile

    tmpdir = Path(tempfile.mkdtemp(prefix="xhackguard_"))
    fake = tmpdir / Path(filename).name
    fake.write_text(text, encoding="utf-8", errors="replace")
    try:
        return engine.scan(ScanOptions(path=str(fake), plugin_timeout=plugin_timeout),
                           on_log=on_log)
    finally:
        try:
            fake.unlink()
            tmpdir.rmdir()
        except OSError:
            pass
