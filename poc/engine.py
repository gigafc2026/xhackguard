"""PoC run orchestration: crawl, execute plugins, collect artifacts.

State discipline
----------------
The HTTP client lives for exactly one run. It is created in :meth:`run`,
assigned to ``self._client`` before any module starts, guarded in
:meth:`_run_one` and released in ``finally`` - so a module can never observe a
half-initialised engine.

Artifact attachment does not depend on plugin author discipline either: if a
module writes a file *after* it emitted its finding, the leftover artifact is
attached to that last finding here instead of being silently dropped.
"""

from __future__ import annotations

import queue
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from core.http_client import BudgetExceeded, HttpClient
from core.poc_api import PocContext, PocFinding, PocPlugin, PocReport, PocResult
from core.poc_util import Endpoint

from . import report as report_writer
from .crawler import crawl
from .registry import PocRegistry

# How long one module may run, relative to the per-request timeout.
MODULE_TIMEOUT_FACTOR = 6
MODULE_TIMEOUT_FLOOR = 30.0


@dataclass
class PocOptions:
    url: str
    timeout: float = 10.0
    rate: float = 4.0
    max_requests: int = 400
    max_pages: int = 40
    verify_tls: bool = True
    follow_redirects: bool = False
    allow_state_changing: bool = False
    allow_external: bool = False
    crawl: bool = True
    headers: Dict[str, str] = field(default_factory=dict)
    cookie: str = ""
    collab: str = ""
    jwt: str = ""
    artifacts_dir: Optional[Path] = None
    plugin_ids: Optional[Sequence[str]] = None


class PocEngine:
    def __init__(self, registry: PocRegistry):
        self.registry = registry
        self._cancel = threading.Event()
        self._running = False
        self._client: Optional[HttpClient] = None

    # -- state ------------------------------------------------------------- #
    @property
    def running(self) -> bool:
        return self._running

    @property
    def client(self) -> HttpClient:
        if self._client is None:
            raise RuntimeError("HTTP client is not initialised - run() was not called")
        return self._client

    def cancel(self) -> None:
        self._cancel.set()

    def _selected(self, options: PocOptions) -> List[PocPlugin]:
        pool = [p for p in self.registry.plugins.values() if p.enabled_by_default]
        if options.plugin_ids:
            wanted = {i.strip() for i in options.plugin_ids if i.strip()}
            pool = [p for p in pool
                    if p.id in wanted or p.id.split(".")[-1] in wanted]
        return pool

    # -- run --------------------------------------------------------------- #
    def run(self, options: PocOptions,
            on_log: Optional[Callable[[str], None]] = None,
            on_finding: Optional[Callable[[PocFinding], None]] = None) -> PocReport:
        if self._running:
            raise RuntimeError("a PoC run is already in progress")

        log = on_log or (lambda _m: None)
        report = PocReport(target=options.url)
        parts = urlsplit(options.url)

        if parts.scheme not in ("http", "https") or not parts.netloc:
            report.results.append(PocResult(
                plugin_id="engine", plugin_name="engine", ok=False,
                error="target must be an absolute http(s) URL"))
            report.finished_at = time.time()
            return report

        self._cancel.clear()
        self._running = True

        artifacts = options.artifacts_dir
        if artifacts:
            artifacts.mkdir(parents=True, exist_ok=True)
            report.artifacts_dir = str(artifacts)

        http = HttpClient(
            timeout=options.timeout,
            verify_tls=options.verify_tls,
            follow_redirects=options.follow_redirects,
            rate=options.rate,
            max_requests=options.max_requests,
            headers=options.headers,
            cookie=options.cookie,
        )
        self._client = http

        config: Dict[str, object] = {
            "_endpoints": [],
            "base": options.url,
            "collab": options.collab,
            "jwt": options.jwt,
            "allow_state_changing": str(options.allow_state_changing),
        }

        try:
            log(f"Target: {options.url}")
            if options.crawl:
                log("Crawling same-origin endpoints...")
                endpoints: List[Endpoint] = crawl(
                    http, options.url,
                    max_pages=options.max_pages,
                    allow_external=options.allow_external)
                config["_endpoints"] = endpoints
                report.endpoints = len(endpoints)
                log(f"{len(endpoints)} endpoint(s) collected")
            else:
                config["_endpoints"] = [Endpoint(url=options.url)]

            if options.collab:
                log(f"Collaborator: {options.collab}")
            if not options.verify_tls:
                log("TLS verification disabled")

            plugins = self._selected(options)
            if not plugins:
                log("No PoC module selected")
            log(f"Running {len(plugins)} PoC module(s)")

            for plugin in plugins:
                if self._cancel.is_set():
                    log("cancelled")
                    break
                log(f"-> {plugin.name}")
                result = self._run_one(plugin, options, config, log, on_finding)
                report.results.append(result)
                if result.ok:
                    log(f"   {len(result.findings)} finding(s), "
                        f"{result.requests} request(s)")
                else:
                    first = (result.error or "unknown").splitlines()[0]
                    log(f"   error: {first}")
        finally:
            report.requests = http.count
            report.finished_at = time.time()
            self._running = False
            try:
                http.close()
            finally:
                self._client = None

        if artifacts and report.artifacts_dir:
            report_writer.write_index(report, Path(report.artifacts_dir))
        return report

    # -- one module -------------------------------------------------------- #
    def _run_one(self, plugin: PocPlugin, options: PocOptions,
                 config: Dict[str, object], log: Callable[[str], None],
                 on_finding: Optional[Callable[[PocFinding], None]]) -> PocResult:
        client = self.client  # raises if the engine was torn down

        result = PocResult(plugin_id=plugin.id, plugin_name=plugin.name)
        ctx = PocContext(
            options.url, client, config,
            artifacts_dir=options.artifacts_dir,
            on_log=log,
            plugin_id=plugin.id,
        )
        before = client.count
        box: "queue.Queue[tuple]" = queue.Queue()

        def worker() -> None:
            started = time.perf_counter()
            try:
                plugin.setup(ctx)
                plugin.run(ctx)
                box.put(("ok", time.perf_counter() - started, ""))
            except BudgetExceeded as exc:
                # Not a failure: the run simply ran out of requests.
                box.put(("ok", time.perf_counter() - started, f"budget: {exc}"))
            except Exception:
                box.put(("error", time.perf_counter() - started,
                         traceback.format_exc(limit=5)))
            finally:
                try:
                    plugin.teardown(ctx)
                except Exception:
                    pass

        thread = threading.Thread(target=worker, name=f"poc-{plugin.id}", daemon=True)
        thread.start()
        limit = options.timeout * MODULE_TIMEOUT_FACTOR + MODULE_TIMEOUT_FLOOR
        try:
            status, elapsed, note = box.get(timeout=limit)
        except queue.Empty:
            status, elapsed, note = "error", 0.0, f"module exceeded {limit:.0f}s"

        findings = ctx.findings()
        self._attach_leftover_artifacts(ctx, findings)

        result.findings = findings
        result.requests = client.count - before
        result.duration = float(elapsed or 0.0)
        result.ok = status == "ok"
        result.error = "" if result.ok else note
        if note and result.ok:
            log(f"   note: {note}")

        if on_finding:
            for finding in findings:
                try:
                    on_finding(finding)
                except Exception:
                    pass
        return result

    @staticmethod
    def _attach_leftover_artifacts(ctx: PocContext, findings: List[PocFinding]) -> None:
        """Attach files written after the final emit() to that finding.

        Plugins are supposed to build the artifact first and pass it to
        ``emit(artifacts=[...])``. This keeps a module that gets the order
        wrong from losing its PoC file.
        """
        leftover = list(ctx._artifacts)
        if not leftover:
            return
        if findings:
            last = findings[-1]
            last.artifacts = list(dict.fromkeys(last.artifacts + leftover))
        ctx._artifacts.clear()