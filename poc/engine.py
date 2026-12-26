"""PoC run orchestration: scope, login, OOB, target sources, modules, artifacts.

Callbacks
---------
on_log reports progress, on_finding a new finding, and on_exchange every
finished request/response pair so a UI can show the raw traffic. All three are
optional and never raise into the engine.

State discipline
----------------
The HTTP client lives for exactly one run, is assigned before any module starts,
guarded in _run_one and released in finally.

Target sources
--------------
Routes come from a spec, a HAR capture, a static scan report, or the crawler -
in that order of preference. Every mapped URL is filtered by the scope before it
is used, and an empty map falls back to the crawler when crawling is allowed.

Login discovery
---------------
With ``auto_login`` the engine looks for a login form itself: the target page
first, then at most ``login_form.MAX_PAGES`` pages behind login-ish links, then
at most ``login_form.MAX_GUESSES`` conventional paths. The heuristics stay
narrow (one named password field, in-origin action, a user field that can be
derived from the markup) and a form carrying a captcha is reported as manual
instead of pretending the submit will succeed. An explicit ``login_url`` always
wins over discovery, and the source that was used lands in
``report.login_source`` so a reader can tell a proven session from a guessed one.

Platform-aware modules
----------------------
``config["explicit_plugins"]`` records whether the operator named modules on the
command line. A platform module reads it to tell "no CMS was detected" apart
from "the fingerprint was filtered out because it was not asked for".

Isolation
---------
Each module runs inside a narrowed request budget, so a greedy module cannot
spend the run. A module that exceeds its cap ends with a budget note and the
remaining modules still run. With ``workers`` above one the cap moves to the
thread instead of a shared stack, and module results are appended under a lock.

Soft-404 reference
------------------
One missing path is probed before the modules start; the signature lands in the
config as ``_soft404`` for ``ctx.is_soft()``.
"""

from __future__ import annotations

import dataclasses
import queue
import secrets
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from core import response_sig
from core.http_client import BudgetExceeded, HttpClient, HttpResult
from core.poc_api import PocContext, PocFinding, PocPlugin, PocReport, PocResult
from core.poc_util import (Endpoint, curl_command, raw_request, raw_response,
                           simple_curl)
from core.scope import Scope

from . import auth, har as har_reader, login_form, profiles, report as report_writer, routes
from . import spec as spec_reader
from .crawler import crawl
from .oob import make_oob
from .registry import PocRegistry
from .state import RunState, StateError

MODULE_TIMEOUT_FACTOR = 6
MODULE_TIMEOUT_FLOOR = 30.0
MODULE_BUDGET_FLOOR = 30


@dataclass
class PocOptions:
    url: str
    profile: Optional[str] = None
    scope: Optional[Scope] = None
    state: Optional[RunState] = None
    force: bool = False
    cache_ttl: float = 300.0
    from_scan: Optional[str] = None
    from_spec: Optional[str] = None
    from_har: Optional[str] = None
    har_limit: int = 200
    har_out: Optional[str] = None
    spec_limit: int = 200
    map_root: Optional[str] = None
    map_limit: int = 200
    timeout: Optional[float] = None
    rate: Optional[float] = None
    max_requests: Optional[int] = None
    max_pages: Optional[int] = None
    max_params_per_module: Optional[int] = None
    module_budget: Optional[int] = None
    workers: int = 1
    retries: int = 2
    soft404: bool = True
    verify_tls: bool = True
    follow_redirects: Optional[bool] = None
    allow_state_changing: Optional[bool] = None
    allow_external: bool = False
    crawl: Optional[bool] = None
    headers: Dict[str, str] = field(default_factory=dict)
    cookie: str = ""
    collab: str = ""
    jwt: str = ""
    oob_enabled: bool = False
    oob_host: str = ""
    oob_port: int = 0
    oob_advertise: str = ""
    oob_timeout: float = 15.0
    oob_poll: str = ""
    login_url: Optional[str] = None
    login_fields: List[str] = field(default_factory=list)
    login_ok: str = ""
    login_fail: str = ""
    login_json: bool = False
    auto_login: bool = False
    browser_bootstrap: bool = False
    account_a: str = ""
    account_b: str = ""
    require_login: bool = True
    idor_limit: int = 30
    artifacts_dir: Optional[Path] = None
    plugin_ids: Optional[Sequence[str]] = None
    dry_run: bool = False


class PocEngine:
    def __init__(self, registry: PocRegistry):
        self.registry = registry
        self._cancel = threading.Event()
        self._running = False
        self._client: Optional[HttpClient] = None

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

    def _in_scope(self, endpoints: List[Endpoint], scope: Scope,
                  label: str, log: Callable[[str], None]) -> List[Endpoint]:
        before = len(endpoints)
        kept = [e for e in endpoints if scope.allows(e.url)]
        if len(kept) < before:
            log(f"{before - len(kept)} {label} URL(s) outside scope dropped")
        return kept

    def _build_targets(self, options: PocOptions, scope: Scope,
                       log: Callable[[str], None]) -> List[Endpoint]:
        if options.from_spec:
            try:
                endpoints, stats = spec_reader.map_spec(
                    options.from_spec, options.url, limit=options.spec_limit)
            except Exception as exc:
                log(f"spec map failed: {type(exc).__name__}: {exc}")
                endpoints, stats = [], None
            if stats is not None:
                log(f"mapped {stats.mapped} of {stats.operations} operation(s) "
                    f"from spec (paths {stats.paths}, capped {stats.capped}, "
                    f"refs missing {stats.refs_missing})")
            endpoints = self._in_scope(endpoints, scope, "spec", log)
            if endpoints:
                return endpoints
            if options.crawl:
                log("spec map is empty - falling back to the crawler")

        if options.from_har:
            try:
                endpoints, stats = har_reader.load_urls(
                    options.from_har, limit=options.har_limit)
            except Exception as exc:
                log(f"capture map failed: {type(exc).__name__}: {exc}")
                endpoints, stats = [], None
            if stats is not None:
                log(f"mapped {stats.usable} of {stats.entries} captured "
                    f"request(s) (duplicates {stats.duplicated})")
            endpoints = self._in_scope(endpoints, scope, "captured", log)
            if endpoints:
                return endpoints
            if options.crawl:
                log("capture map is empty - falling back to the crawler")

        if options.from_scan:
            try:
                endpoints, stats = routes.map_report(
                    options.from_scan, options.url,
                    root_override=options.map_root, limit=options.map_limit)
            except Exception as exc:
                log(f"target map failed: {type(exc).__name__}: {exc}")
                endpoints, stats = [], None
            if stats is not None:
                log(f"mapped {stats.mapped} of {stats.findings} finding(s) "
                    f"(no route {stats.skipped_no_route}, "
                    f"no param {stats.skipped_no_param}, "
                    f"file unreadable {stats.outside_root})")
            endpoints = self._in_scope(endpoints, scope, "mapped", log)
            if endpoints:
                return endpoints
            if options.crawl:
                log("map is empty - falling back to the crawler")

        if not options.crawl:
            return [Endpoint(url=options.url)]

        log("Crawling endpoints inside scope...")
        try:
            endpoints = crawl(self.client, options.url,
                              max_pages=int(options.max_pages or 40),
                              allow_external=options.allow_external, scope=scope)
        except BudgetExceeded:
            log("crawl stopped: request budget exhausted")
            endpoints = [Endpoint(url=options.url)]
        log(f"{len(endpoints)} endpoint(s) collected")
        return endpoints

    def _probe_soft404(self, options: PocOptions, http: HttpClient,
                       scope: Scope, log: Callable[[str], None],
                       config: Dict[str, object]) -> None:
        if not options.soft404:
            return
        parts = urlsplit(options.url)
        base = f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"
        url = f"{base}/xhackguard-nope-{secrets.token_hex(4)}"
        if not scope.allows(url):
            log("soft-404 reference skipped: probe path out of scope")
            return
        try:
            result = http.get(url)
        except BudgetExceeded:
            log("soft-404 reference skipped: budget exhausted")
            return
        if getattr(http, "dry_run", False):
            log(f"soft-404 reference planned: GET {url}")
            return
        if result.blocked or result.error:
            log("soft-404 reference unavailable: " + (result.error or "blocked"))
            return
        soft = response_sig.Soft404.from_result(result)
        config["_soft404"] = soft
        log(f"soft-404 reference: {soft.describe()}")

    # -- login ------------------------------------------------------------ #

    def _discover_login(self, options: PocOptions, http: HttpClient,
                        scope: Scope,
                        log: Callable[[str], None]) -> Optional[login_form.LoginForm]:
        """Look for a login form, bounded by the module's own ceilings."""
        def fetch(url: str) -> str:
            if not scope.allows(url):
                raise RuntimeError(f"out of scope: {url}")
            result = http.get(url)
            if result.blocked or result.error:
                raise RuntimeError(result.error or "blocked")
            return result.text

        try:
            form = login_form.discover(fetch, options.url)
        except BudgetExceeded:
            log("login discovery stopped: budget exhausted")
            return None
        except Exception as exc:
            log(f"login discovery failed: {type(exc).__name__}: {exc}")
            return None

        if form is None:
            budget = login_form.MAX_PAGES + login_form.MAX_GUESSES
            log(f"no login form found within {budget} fetch(es)")
            return None

        log(f"login form: {form.describe()}")
        if form.source_url and form.source_url != options.url:
            log(f"login form found on {form.source_url}")
        if form.needs_manual:
            log("form needs manual input - a session from it stays unproven")
        return form

    @staticmethod
    def _spec_from_form(form: login_form.LoginForm,
                        options: PocOptions) -> auth.LoginSpec:
        """Turn a discovered form into a submittable spec."""
        fields = [
            f"{name}={value}"
            for name, value in form.pairs("{user}", "{pass}")
        ]
        return auth.LoginSpec(
            url=form.action,
            fields=fields,
            method=form.method.upper(),
            json_body=False,
            ok_marker=options.login_ok,
            fail_marker=options.login_fail,
        )

    def _resolve_login(self, options: PocOptions, http: HttpClient,
                       scope: Scope, log: Callable[[str], None],
                       report: PocReport) -> Optional[auth.LoginSpec]:
        """Manual --login-url first, discovery second."""
        if options.login_url:
            report.login_source = "manual"
            log(f"Login URL (manual): {options.login_url}")
            return auth.LoginSpec(
                url=options.login_url,
                fields=list(options.login_fields),
                json_body=options.login_json,
                ok_marker=options.login_ok,
                fail_marker=options.login_fail,
            )

        if not options.auto_login:
            return None

        if not options.account_a:
            log("auto-login without --as-a: the form is found but not submitted")
            form = self._discover_login(options, http, scope, log)
            if form is not None:
                report.login_source = "discovered"
            return None

        log("Looking for a login form...")
        form = self._discover_login(options, http, scope, log)
        if form is None:
            return None
        report.login_source = "discovered"
        return self._spec_from_form(form, options)

    def _plan_http_steps(self, http: HttpClient, scope: Scope, steps,
                         log: Callable[[str], None], label: str) -> int:
        """Record planned GET/POST steps, honoring scope and the budget."""
        planned = 0
        for step in steps or []:
            method = str(step.get("method") or "GET").upper()
            url = str(step.get("url") or "")
            if not url:
                continue
            if not scope.allows(url):
                log(f"Dry run: {label} request out of scope skipped: "
                    f"{method} {url}")
                continue
            try:
                if method == "POST":
                    http.post(url, data=b"")
                else:
                    http.get(url)
            except BudgetExceeded:
                log(f"Dry run: request limit reached while planning {label}")
                break
            planned += 1
        return planned

    def _plan_login(self, options: PocOptions, http: HttpClient,
                    scope: Scope, log: Callable[[str], None],
                    report: PocReport) -> None:
        """Record bootstrap, discovery and login traffic as planned only."""
        if getattr(options, "browser_bootstrap", False):
            from . import bootstrap as bootstrap_mod

            steps = bootstrap_mod.plan_requests(options.url,
                                                options.account_a)
            planned = self._plan_http_steps(
                http, scope, steps, log, "bootstrap")
            if planned:
                report.login_source = report.login_source or "bootstrap"
                log(f"Dry run: bootstrap planned {planned} request(s); "
                    "browser warm, token and login candidates")
            else:
                log("Dry run: bootstrap has no in-scope request to plan")
        if not options.login_url:
            if not options.auto_login:
                return
            steps = login_form.plan_discovery(options.url)
            planned = self._plan_http_steps(
                http, scope, steps, log, "auto-login discovery")
            if planned:
                report.login_source = report.login_source or "discovered"
                if options.account_a:
                    report.login = "planned"
                log(f"Dry run: auto-login discovery planned {planned} "
                    "request(s); login submit and gate steps follow the "
                    "live form and share the same limit")
            else:
                log("Dry run: auto-login discovery has no in-scope "
                    "request to plan")
            return
        spec = auth.LoginSpec(
            url=options.login_url, fields=list(options.login_fields),
            json_body=options.login_json)
        report.login_source = "manual"
        if not scope.allows(spec.url):
            log("Dry run: login URL is out of scope; no login request planned")
            return
        try:
            http.get(spec.url)
        except BudgetExceeded:
            log("Dry run: request limit reached while planning login page")
            return
        if not options.account_a:
            log("Dry run: no account A; login submit not planned")
            return
        try:
            user, password = auth.split_credentials(options.account_a)
            body, content_type = spec.body(user, password)
        except auth.AuthError as exc:
            log(f"Dry run: login fields invalid: {exc}")
            return
        try:
            http.request(spec.method or "POST", spec.url, data=body,
                         headers={"Content-Type": content_type})
        except BudgetExceeded:
            log("Dry run: request limit reached while planning login submit")
            return
        report.login = "planned"
        log("Dry run: login submit planned; request body and hidden "
            "fields are not shown")

    def _login(self, spec: auth.LoginSpec, options: PocOptions, http: HttpClient,
               scope: Scope, log: Callable[[str], None],
               config: Dict[str, object]) -> Tuple[bool, Optional[HttpClient], str]:
        user_a, pass_a = auth.split_credentials(options.account_a)
        result_a = auth.login(http, spec, user_a, pass_a)
        log(f"login A: {'ok' if result_a.ok else result_a.reason}")
        if not result_a.ok:
            return False, None, result_a.reason

        if not options.account_b:
            return True, None, ""

        user_b, pass_b = auth.split_credentials(options.account_b)
        total = (options.max_requests if options.max_requests is not None
                 else 400)
        session_b = HttpClient(
            timeout=options.timeout or 10.0,
            verify_tls=options.verify_tls,
            rate=options.rate or 0.0,
            max_requests=min(120, max(0, int(total) // 3)),
            headers=options.headers,
            scope=scope,
            retries=options.retries,
        )
        result_b = auth.login(session_b, spec, user_b, pass_b)
        log(f"login B: {'ok' if result_b.ok else result_b.reason}")
        if not result_b.ok:
            session_b.close()
            return True, None, ""
        config["_clients"] = {"a": http, "b": session_b}
        return True, session_b, ""

    def run(self, options: PocOptions,
            on_log: Optional[Callable[[str], None]] = None,
            on_finding: Optional[Callable[[PocFinding], None]] = None,
            on_exchange: Optional[Callable[[HttpResult], None]] = None) -> PocReport:
        if self._running:
            raise RuntimeError("a PoC run is already in progress")

        options = profiles.resolve_options(options)
        log = on_log or (lambda _m: None)
        report = PocReport(target=options.url)
        report.dry_run = bool(options.dry_run)
        report.profile = options.profile or ""
        report.login_source = ""
        if options.dry_run:
            options = dataclasses.replace(
                options, artifacts_dir=None, har_out=None, state=None)
        parts = urlsplit(options.url)

        if parts.scheme not in ("http", "https") or not parts.netloc:
            report.results.append(PocResult(
                plugin_id="engine", plugin_name="engine", ok=False,
                error="target must be an absolute http(s) URL"))
            report.finished_at = time.time()
            return report

        scope = options.scope or Scope.for_target(options.url)
        if not scope.allows(options.url):
            report.results.append(PocResult(
                plugin_id="engine", plugin_name="engine", ok=False,
                error=f"target itself is out of scope ({scope.source})"))
            report.finished_at = time.time()
            return report

        state = options.state
        if state is not None and state.target and state.target != options.url \
                and not options.force:
            raise StateError(
                f"state belongs to {state.target}, not {options.url} (use --force)")
        if state is not None and not state.target:
            state.target = options.url

        self._cancel.clear()
        self._running = True

        artifacts = options.artifacts_dir
        if artifacts:
            artifacts.mkdir(parents=True, exist_ok=True)
            report.artifacts_dir = str(artifacts)

        http = HttpClient(
            timeout=options.timeout or 10.0,
            verify_tls=options.verify_tls,
            follow_redirects=bool(options.follow_redirects),
            rate=options.rate or 0.0,
            max_requests=(options.max_requests if options.max_requests is not None
                          else 400),
            headers=options.headers,
            cookie=options.cookie,
            scope=scope,
            state=state,
            cache_ttl=options.cache_ttl,
            retries=options.retries,
            dry_run=options.dry_run,
        )
        self._client = http

        config: Dict[str, object] = {
            "_endpoints": [],
            "_findings": [],
            "_soft404": None,
            "url": options.url,
            "cookie": options.cookie,
            "headers": dict(options.headers or {}),
            "artifacts_dir": str(options.artifacts_dir) if options.artifacts_dir else "",
            "base": options.url,
            "collab": options.collab,
            "jwt": options.jwt,
            "allow_state_changing": str(bool(options.allow_state_changing)),
            "explicit_plugins": bool(options.plugin_ids),
            "max_params": int(options.max_params_per_module or 10),
            "idor_limit": int(options.idor_limit or 30),
            "oob_timeout": float(options.oob_timeout or 15),
        }

        session_b: Optional[HttpClient] = None
        oob = None

        try:
            log(f"Target: {options.url}")
            log(f"Profile: {options.profile} "
                f"(rate {http.rate}/s, budget {http.max_requests})")
            log(f"Scope: {scope.describe()}")
            if options.dry_run:
                log("Dry run: no requests will be sent")
                if options.crawl and not (options.from_spec or options.from_har
                                          or options.from_scan):
                    log("Dry run: crawl cannot discover links without "
                        "responses; use From spec/scan/HAR for a fuller plan")
            if not options.verify_tls:
                log("TLS verification disabled")
            if options.from_spec:
                log(f"Spec map: {options.from_spec}")
                report.scan_report = options.from_spec
            if options.from_har:
                log(f"Capture map: {options.from_har}")
                report.scan_report = options.from_har
            if options.from_scan:
                log(f"Target map: {options.from_scan}")
                report.scan_report = options.from_scan

            self._probe_soft404(options, http, scope, log, config)

            if options.oob_enabled or options.oob_poll:
                if options.dry_run:
                    log("Dry run: OOB listener skipped")
                else:
                    try:
                        oob = make_oob(options.oob_poll,
                                       options.oob_host or "0.0.0.0",
                                       options.oob_port or 0,
                                       options.oob_advertise or "",
                                       options.oob_timeout)
                        base = oob.start()
                        config["_oob"] = oob
                        log(f"OOB listener: {base} ({oob.name})")
                        if oob.name == "local" and base.startswith("http://127."):
                            log("OOB is loopback - use --oob-host for a "
                                "remote target")
                    except Exception as exc:
                        log(f"OOB failed: {type(exc).__name__}: {exc}")
                        oob = None

            needs_login = bool(options.login_url or options.auto_login
                               or getattr(options, "browser_bootstrap", False))
            if needs_login:
                if options.dry_run:
                    self._plan_login(options, http, scope, log, report)
                else:
                    spec = None
                    if options.login_url or options.auto_login:
                        spec = self._resolve_login(options, http, scope, log,
                                                   report)
                    if spec is not None:
                        ok_a, session_b, reason = self._login(
                            spec, options, http, scope, log, config)
                        report.login = "ok" if ok_a else "failed"
                        if session_b is not None:
                            report.login_b = "ok"
                        if not ok_a and options.require_login:
                            raise auth.AuthError(
                                "login failed for account A: "
                                + (reason or "unknown"))
                    elif options.login_url:
                        raise auth.AuthError(
                            "login URL was set but no session was made")

            if state is not None:
                restored = state.restore_findings()
                if restored:
                    report.resumed = True
                    report.results.append(PocResult(
                        plugin_id="resume", plugin_name="resume",
                        findings=restored))
                    log(f"resumed {len(restored)} finding(s) from {state.path}")
                done = sorted(state.completed)
                if done:
                    report.skipped = done
                    log(f"skipping {len(done)} completed module(s)")

            endpoints = self._build_targets(options, scope, log)
            config["_endpoints"] = endpoints
            report.endpoints = len(endpoints)
            report.mapped = sum(1 for e in endpoints if e.source_ref)

            plugins = self._selected(options)
            if state is not None:
                plugins = [p for p in plugins if not state.is_done(p.id)]
            log(f"Running {len(plugins)} PoC module(s)")

            workers = (1 if options.dry_run else
                       max(1, min(int(options.workers or 1), len(plugins) or 1)))
            if workers > 1:
                log(f"Workers: {workers}")
                self._run_parallel(plugins, options, config, log, on_finding,
                                   on_exchange, workers, report, state)
            else:
                for plugin in plugins:
                    if self._cancel.is_set():
                        log("cancelled")
                        break
                    log(f"-> {plugin.name}")
                    budget = self._module_budget(options, http, len(plugins),
                                                 plugin)
                    with http.budget_scope(budget):
                        result = self._run_one(plugin, options, config, log,
                                               on_finding, on_exchange)
                    report.results.append(result)
                    if state is not None and result.ok:
                        state.mark_done(plugin.id, result.findings, result.requests)
                        try:
                            state.save()
                        except Exception as exc:
                            log(f"   state save failed: {exc}")
                    if result.ok:
                        unit = ("planned request(s)" if options.dry_run
                                else "request(s)")
                        log(f"   {len(result.findings)} finding(s), "
                            f"{result.requests} {unit}")
                    else:
                        first = (result.error or "unknown").splitlines()[0]
                        log(f"   error: {first}")
        except auth.AuthError as exc:
            log(f"login aborted: {exc}")
            report.results.append(PocResult(
                plugin_id="auth", plugin_name="auth", ok=False, error=str(exc)))
        except BudgetExceeded as exc:
            log(f"request budget exhausted: {exc}")
            report.results.append(PocResult(
                plugin_id="engine", plugin_name="engine", ok=False,
                error=f"request budget exhausted: {exc}"))
        finally:
            report.requests = http.count
            report.blocked = http.blocked
            report.cached = http.cached
            report.retried = http.retried
            report.finished_at = time.time()
            self._running = False
            if options.dry_run:
                planned = [record for record in http.records
                           if getattr(record, "dry_run", False)]
                report.planned_requests = [
                    {"method": record.method, "url": record.url}
                    for record in planned
                ]
                if planned:
                    log(f"Dry run: {len(planned)} request(s) planned; "
                        "nothing was sent")
                    for index, record in enumerate(planned, 1):
                        log(f"plan {index:>3}  {record.method:<7} "
                            f"{record.url}")
                else:
                    log("Dry run: no requests planned; nothing was sent")
                if on_exchange:
                    for record in planned:
                        try:
                            on_exchange(record)
                        except Exception:
                            pass
            elif options.har_out:
                try:
                    har_reader.write(options.har_out, http.records, options.url)
                    log(f"HAR written: {options.har_out}")
                except OSError as exc:
                    log(f"HAR write failed: {exc}")
            try:
                http.close()
            finally:
                self._client = None
            if session_b is not None:
                try:
                    session_b.close()
                except Exception:
                    pass
            if oob is not None:
                try:
                    oob.stop()
                except Exception:
                    pass

        try:
            from .plugins.sqlmap import merge_sqli_findings
            merged = merge_sqli_findings(report)
            if merged:
                log(f"merged {merged} duplicate SQLi finding(s)")
        except Exception as exc:
            log(f"SQLi merge skipped: {type(exc).__name__}: {exc}")

        if artifacts and report.artifacts_dir:
            report_writer.write_index(report, Path(report.artifacts_dir))
        return report

    def _run_parallel(self, plugins: List[PocPlugin], options: PocOptions,
                      config: Dict[str, object], log: Callable[[str], None],
                      on_finding, on_exchange, workers: int,
                      report: PocReport, state: Optional[RunState]) -> None:
        lock = threading.Lock()
        batches = [plugins[index::workers] for index in range(workers)]

        def work(batch: List[PocPlugin]) -> None:
            client = self.client
            for plugin in batch:
                if self._cancel.is_set():
                    return
                log(f"-> {plugin.name}")
                budget = self._module_budget(options, client, len(plugins),
                                             plugin)
                client.set_thread_cap(budget)
                try:
                    result = self._run_one(plugin, options, config, log,
                                           on_finding, on_exchange)
                finally:
                    client.clear_thread_cap()
                with lock:
                    report.results.append(result)
                    if state is not None and result.ok:
                        state.mark_done(plugin.id, result.findings, result.requests)
                        try:
                            state.save()
                        except Exception as exc:
                            log(f"   state save failed: {exc}")
                if result.ok:
                    log(f"   {len(result.findings)} finding(s), "
                        f"{result.requests} request(s)")
                else:
                    first = (result.error or "unknown").splitlines()[0]
                    log(f"   error: {first}")

        threads = [threading.Thread(target=work, args=(batch,),
                                    name=f"poc-worker-{index}", daemon=True)
                   for index, batch in enumerate(batches)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    @staticmethod
    def _module_budget(options: PocOptions, http: HttpClient,
                       module_count: int,
                       plugin: Optional[PocPlugin] = None) -> int:
        if options.module_budget:
            return max(1, int(options.module_budget))
        share = (http.max_requests * 2) // max(1, module_count)
        floor = MODULE_BUDGET_FLOOR
        if plugin is not None:
            floor = max(floor, int(getattr(plugin, "min_budget", 0) or 0))
        return max(floor, share)

    def _run_one(self, plugin: PocPlugin, options: PocOptions,
                 config: Dict[str, object], log: Callable[[str], None],
                 on_finding: Optional[Callable[[PocFinding], None]],
                 on_exchange: Optional[Callable[[HttpResult], None]]) -> PocResult:
        client = self.client

        result = PocResult(plugin_id=plugin.id, plugin_name=plugin.name)
        ctx = PocContext(options.url, client, config,
                         artifacts_dir=options.artifacts_dir,
                         on_log=log, plugin_id=plugin.id)
        before = client.count
        start_index = len(client.records)
        box: "queue.Queue[tuple]" = queue.Queue()

        def worker() -> None:
            started = time.perf_counter()
            try:
                plugin.setup(ctx)
                plugin.run(ctx)
                box.put(("ok", time.perf_counter() - started, ""))
            except BudgetExceeded as exc:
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
        limit = (options.timeout or 10.0) * MODULE_TIMEOUT_FACTOR + MODULE_TIMEOUT_FLOOR
        extra = getattr(plugin, "timeout_seconds", 0) or 0
        try:
            extra = float(extra)
        except (TypeError, ValueError):
            extra = 0.0
        if extra > limit:
            limit = extra
        thread.start()
        try:
            status, elapsed, note = box.get(timeout=limit)
        except queue.Empty:
            status, elapsed, note = "error", 0.0, f"module exceeded {limit:.0f}s"

        findings = ctx.findings()
        if getattr(options, "dry_run", False):
            findings = []
        self._attach_evidence(findings, client.records[start_index:], client,
                              options)
        self._attach_leftover_artifacts(ctx, findings)
        shared = config.get("_findings")
        if isinstance(shared, list):
            shared.extend(findings)

        result.findings = findings
        result.requests = client.count - before
        result.duration = float(elapsed or 0.0)
        result.ok = status == "ok"
        result.error = "" if result.ok else note
        result.note = note if result.ok else ""
        if note and result.ok:
            log(f"   note: {note}")

        if on_finding:
            for finding in findings:
                try:
                    on_finding(finding)
                except Exception:
                    pass
        if on_exchange and not getattr(options, "dry_run", False):
            for exchange in client.records[start_index:]:
                try:
                    on_exchange(exchange)
                except Exception:
                    pass
        return result

    @staticmethod
    def _attach_evidence(findings: List[PocFinding], records, client,
                         options: PocOptions) -> None:
        """Fill curl, raw request and raw response from the recorded traffic."""
        cookie = options.cookie or ""
        if not cookie:
            try:
                cookie = "; ".join(
                    f"{key}={value}"
                    for key, value in client.export_cookies().items())
            except Exception:
                cookie = ""
        for finding in findings:
            method = (finding.method or "GET").upper()
            match = None
            for record in records:
                if (record.url == finding.url
                        and record.method.upper() == method):
                    match = record
            if match is None:
                for record in records:
                    if record.url == finding.url:
                        match = record
            if match is not None:
                if not finding.curl:
                    finding.curl = curl_command(match, cookie)
                if not finding.request:
                    finding.request = raw_request(match, cookie)
                if not finding.response:
                    finding.response = raw_response(match)
                continue
            if not finding.curl:
                if (finding.request or "").startswith("curl "):
                    finding.curl = finding.request
                else:
                    finding.curl = simple_curl(method, finding.url, cookie)
            if not finding.request:
                finding.request = f"{method} {finding.url}"

    @staticmethod
    def _attach_leftover_artifacts(ctx: PocContext, findings: List[PocFinding]) -> None:
        leftover = list(ctx._artifacts)
        if not leftover:
            return
        if findings:
            last = findings[-1]
            last.artifacts = list(dict.fromkeys(last.artifacts + leftover))
        ctx._artifacts.clear()
