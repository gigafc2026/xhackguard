"""Safety guard for active PoC runs.

Active mode sends real requests, so it needs four things before the first
request leaves the machine:

- explicit target ownership confirmation;
- an explicit scope allowlist that contains the target;
- a bounded request limit;
- a dry-run plan summary shown before the active run starts.

The guard lives here so the CLI and the GUI apply exactly the same rules.
It also covers GUI Replay (one checked request with its own plan summary) and
active `--poc-follow` (scope check on every follow-up URL, step budget and plan
summary before sqlmap starts). Dry-run mode never needs the guard because it
sends nothing.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Iterable, List, Optional

from core.scope import Scope, ScopeError

DEFAULT_MAX_REQUESTS = 200
HARD_MAX_REQUESTS = 500
PLAN_PREVIEW = 10

CONFIRM_ERROR = (
    "ownership confirmation is required for active mode; "
    "pass --poc-confirm-owned (CLI) or tick the ownership checkbox (GUI)"
)
SCOPE_REQUIRED_ERROR = (
    "a scope allowlist is required for active mode; "
    "pass --scope FILE (CLI) or choose a Scope file (GUI)"
)


class GuardError(Exception):
    """Raised when an active run does not pass the safety guard."""


class RequestBudget:
    """Counts follow-up steps against the guard request limit.

    sqlmap has no request cap of its own, so one follow-up step (one sqlmap
    invocation) counts as one request unit. When the budget runs out, the
    follow-up path refuses to start another step.
    """

    def __init__(self, limit: int):
        self.limit = validate_request_limit(limit)
        self.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)

    @property
    def exhausted(self) -> bool:
        return self.used >= self.limit

    def take(self, count: int = 1) -> bool:
        count = max(1, int(count))
        if self.used + count > self.limit:
            return False
        self.used += count
        return True


def validate_request_limit(value) -> int:
    """Return a safe request limit for one active run."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return DEFAULT_MAX_REQUESTS
    if isinstance(value, bool):
        raise GuardError("request limit must be a whole number")
    try:
        limit = int(value)
    except (TypeError, ValueError):
        raise GuardError(f"request limit must be a whole number: {value!r}") from None
    if limit < 1:
        raise GuardError("request limit must be at least 1")
    if limit > HARD_MAX_REQUESTS:
        raise GuardError(
            f"request limit {limit} exceeds safety maximum {HARD_MAX_REQUESTS}")
    return limit


def validate_confirmation(confirmed: bool) -> None:
    if not confirmed:
        raise GuardError(CONFIRM_ERROR)


def require_scope_path(scope_path) -> str:
    path = str(scope_path or "").strip()
    if not path:
        raise GuardError(SCOPE_REQUIRED_ERROR)
    return path


def load_scope(scope_path, target: str = "") -> Scope:
    """Load the explicit scope allowlist and require at least one allow rule."""
    path = require_scope_path(scope_path)
    try:
        scope = Scope.from_file(path, target)
    except ScopeError as exc:
        raise GuardError(f"scope error: {exc}") from exc
    if not scope.allow:
        raise GuardError(f"scope file has no allow rule: {path}")
    return scope


def bare_candidates(raw: str) -> List[str]:
    """Candidate URLs a bare host would be probed with during normalization."""
    text = str(raw or "").strip()
    if not text:
        return []
    path = text.lstrip("/")
    if "/" not in path:
        path += "/"
    return [f"https://{path}", f"http://{path}"]


@dataclass(frozen=True)
class ActiveGuard:
    """Validated safety settings for one active PoC run."""

    target: str
    scope: Scope
    scope_path: str
    max_requests: int
    ownership_confirmed: bool = True

    def check_target(self, target: str) -> "ActiveGuard":
        text = str(target or "").strip()
        if not text:
            raise GuardError("target is empty")
        if not self.scope.allows(text):
            raise GuardError(
                f"target {text} is not allowed by scope file "
                f"{self.scope_path} ({self.scope.describe()})")
        return self

    def with_target(self, target: str) -> "ActiveGuard":
        self.check_target(target)
        return dataclasses.replace(self, target=text_of(target))

    def check_bare(self, raw: str) -> str:
        """Check a bare host against the scope before its scheme probe runs."""
        for candidate in bare_candidates(raw):
            if self.scope.allows(candidate):
                return candidate
        raise GuardError(
            f"target {raw} is not allowed by scope file "
            f"{self.scope_path} ({self.scope.describe()})")


def text_of(value) -> str:
    return str(value or "").strip()


def load_guard(*, confirmed: bool, scope_path, max_requests,
               target: str = "") -> ActiveGuard:
    """Validate all active-mode guard inputs or raise GuardError."""
    validate_confirmation(bool(confirmed))
    limit = validate_request_limit(max_requests)
    scope = load_scope(scope_path, target)
    guard = ActiveGuard(
        target=text_of(target),
        scope=scope,
        scope_path=require_scope_path(scope_path),
        max_requests=limit,
    )
    if guard.target:
        guard.check_target(guard.target)
    return guard


def describe_modules(plugin_ids: Optional[Iterable[str]] = None,
                     total: Optional[int] = None) -> str:
    if plugin_ids:
        items = [str(item).strip() for item in plugin_ids
                 if str(item).strip()]
        if items:
            shown = ", ".join(items[:3])
            extra = f", +{len(items) - 3} more" if len(items) > 3 else ""
            return f"{len(items)} selected ({shown}{extra})"
    if total:
        return f"all enabled modules ({total})"
    return "all enabled modules"


def plan_summary(guard: ActiveGuard, report, plugin_ids=None,
                 total_modules: Optional[int] = None) -> str:
    """Human-readable plan shown before an active run starts."""
    planned = list(getattr(report, "planned_requests", []) or [])
    target = guard.target or text_of(getattr(report, "target", "")) or "-"
    lines = [
        "Active PoC plan",
        f"  Target          : {target}",
        "  Ownership       : confirmed",
        f"  Scope           : {guard.scope.describe()}",
        f"  Request limit   : {guard.max_requests} "
        f"(safety max {HARD_MAX_REQUESTS})",
        f"  Modules         : {describe_modules(plugin_ids, total_modules)}",
    ]
    login_source = text_of(getattr(report, "login_source", ""))
    login_state = text_of(getattr(report, "login", ""))
    if login_source or login_state:
        lines.append(
            f"  Login/bootstrap : {login_source or '-'} "
            f"({login_state or 'planned'})")
    lines.append(
        f"  Planned requests: {len(planned)} (dry-run planning sent 0)")
    for index, item in enumerate(planned[:PLAN_PREVIEW], start=1):
        method = str(item.get("method") or "GET")
        url = str(item.get("url") or "-")
        lines.append(f"    {index:>3}. {method:<7} {url}")
    if len(planned) > PLAN_PREVIEW:
        lines.append(f"    ... {len(planned) - PLAN_PREVIEW} more")
    if len(planned) >= guard.max_requests:
        lines.append("  Note            : planning reached the request limit")
    blocked = int(getattr(report, "blocked", 0) or 0)
    if blocked:
        lines.append(f"  Blocked by scope: {blocked}")
    return "\n".join(lines)


def plan_active(registry, options, guard: ActiveGuard, plugin_ids=None,
                total_modules: Optional[int] = None):
    """Run one dry-run plan and return ``(plan_report, summary_text)``."""
    from .engine import PocEngine

    plan_options = dataclasses.replace(
        options, dry_run=True, artifacts_dir=None, har_out=None, state=None)
    report = PocEngine(registry).run(plan_options)
    summary = plan_summary(guard, report, plugin_ids, total_modules)
    return report, summary


def plan_replay(guard: ActiveGuard, method: str, url: str) -> str:
    """Check one Replay target against the scope and return its plan summary."""
    target = text_of(url)
    guard.check_target(target)
    verb = str(method or "GET").strip().upper() or "GET"
    lines = [
        "Active PoC plan (replay)",
        f"  Target          : {target}",
        "  Ownership       : confirmed",
        f"  Scope           : {guard.scope.describe()}",
        f"  Request limit   : {guard.max_requests} "
        f"(safety max {HARD_MAX_REQUESTS})",
        "  Planned requests: 1 (replay sends one request)",
        f"    1. {verb:<7} {target}",
    ]
    return "\n".join(lines)


def follow_plan_summary(guard: ActiveGuard, steps,
                        action: str = "") -> str:
    """Plan summary shown before an active sqlmap follow-up sends requests."""
    items = [item for item in (steps or []) if isinstance(item, dict)]
    target = ""
    if items:
        target = text_of(items[0].get("url", ""))
    if not target:
        target = guard.target or "-"
    lines = [
        "Active PoC plan (follow-up)",
        f"  Target          : {target}",
        "  Ownership       : confirmed",
        f"  Scope           : {guard.scope.describe()}",
        f"  Request limit   : {guard.max_requests} "
        f"(safety max {HARD_MAX_REQUESTS})",
    ]
    label = str(action or "").strip()
    if label:
        lines.append(f"  Action          : {label}")
    lines.append(
        f"  Planned requests: {len(items)} (sqlmap follow-up; each step "
        "counts as one request and the limit caps the total)")
    for index, item in enumerate(items[:PLAN_PREVIEW], start=1):
        verb = str(item.get("action") or "step").strip()
        value = str(item.get("value") or "").strip()
        url = str(item.get("url") or "-")
        detail = verb + (f" {value}" if value else "")
        lines.append(f"    {index:>3}. sqlmap {detail} {url}")
    if len(items) > PLAN_PREVIEW:
        lines.append(f"    ... {len(items) - PLAN_PREVIEW} more")
    if len(items) > guard.max_requests:
        lines.append(
            f"  Note            : request limit {guard.max_requests} reached; "
            f"{len(items) - guard.max_requests} step(s) will not run")
    return "\n".join(lines)
