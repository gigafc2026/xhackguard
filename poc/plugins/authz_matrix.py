"""Two-account access matrix, beyond a single IDOR comparison.

IDOR asks "can B read A's object". This asks the broader question for every
endpoint: who may read it at all. Two classes matter:

* only B may read it, while A is refused - the guard is attached to the wrong
  account, not to the resource;
* both may read it but the bodies differ - the data is per-user, which is what
  a horizontal leak would expose.

Requires ``--as-a`` and ``--as-b`` with a login URL.
"""

from __future__ import annotations

from core import response_diff
from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

DENIED = (401, 403)
MAX_TARGETS = 10


class AuthzMatrix(PocPlugin):
    id = "poc.authz"
    name = "Access matrix (two accounts)"
    description = "Compares what account A and account B may read."
    version = "1.0.0"
    order = 90
    needs = ("login",)

    def run(self, ctx: PocContext) -> None:
        clients = ctx.config.get("_clients") or {}
        other = clients.get("b") if isinstance(clients, dict) else None
        if other is None:
            return

        seen = set()
        for endpoint in ctx.endpoints()[:MAX_TARGETS]:
            url = endpoint.url
            if url in seen:
                continue
            seen.add(url)

            mine = ctx.http.get(url)
            theirs = other.get(url)
            if mine is None or theirs is None:
                continue
            if mine.blocked or theirs.blocked or mine.error or theirs.error:
                continue
            if ctx.is_soft(mine) or ctx.is_soft(theirs):
                continue

            if mine.status in DENIED and theirs.status == 200:
                self._inverted(ctx, url, mine, theirs)
                continue
            if mine.status == 200 and theirs.status == 200:
                diff = response_diff.compare(mine, theirs, ctx.soft())
                if diff.interesting:
                    self._per_user(ctx, url, mine, theirs, diff)

    def _inverted(self, ctx, url, mine, theirs):
        ctx.emit(
            title="Endpoint refuses account A but serves account B",
            severity=Severity.MEDIUM, status=Status.LIKELY, confidence="medium",
            category="poc.authz", url=url, method="GET",
            evidence=ctx.evidence_block(mine, mine) +
                     "\n\n=== as account B ===\n" + ctx.evidence_block(theirs, theirs),
            description=f"Account A got {mine.status}, account B got 200 with "
                        f"{len(theirs.body)} bytes.",
            impact="The guard is bound to an identity rather than to the route, so "
                   "another account reaches data it should not.",
            remediation="Check the role or ownership on the route itself, not on "
                        "the caller's identity.",
            cwe="CWE-863", owasp="A01:2021", tags=["authz", "matrix"])

    def _per_user(self, ctx, url, mine, theirs, diff):
        ctx.emit(
            title="Both accounts read different bodies from the same URL",
            severity=Severity.LOW, status=Status.OBSERVED, confidence="low",
            category="poc.authz", url=url, method="GET",
            evidence=ctx.evidence_block(mine, mine) +
                     "\n\n=== as account B ===\n" + ctx.evidence_block(theirs, theirs),
            description="Both accounts receive 200 but the content differs "
                        f"({diff.describe()}). The page is per-user; check whether "
                        "the identifier is actually validated.",
            impact="Per-user pages are where horizontal access control is usually "
                   "missing; swapping the identifier is the next step.",
            remediation="Verify ownership of the identifier on every read, not "
                        "only the presence of a session.",
            cwe="CWE-639", owasp="A01:2021", tags=["authz", "matrix"])
