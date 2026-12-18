"""Verb tampering on paths that refuse GET.

A path that answers 403 to GET but 200 to OPTIONS or TRACE is usually guarded by
a method rule rather than by an auth check, which is exactly the gap worth
reporting. PUT and PATCH are only tried when state-changing is allowed.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

DENIED = (401, 403, 405)
SAFE_TRY = ("OPTIONS", "TRACE", "HEAD")
RISKY_TRY = ("PUT", "PATCH")
RISKY_LISTED = ("put", "delete", "patch")
MAX_TARGETS = 6


class VerbTamper(PocPlugin):
    id = "poc.verbs"
    name = "HTTP verb tampering"
    description = "Retries refused paths with other methods and reads Allow."
    version = "1.0.0"
    order = 83
    needs = ()

    def run(self, ctx: PocContext) -> None:
        allow_risky = str(ctx.config.get("allow_state_changing")) == "True"
        targets = [ctx.target] + [e.url for e in ctx.endpoints()[:MAX_TARGETS]]
        seen = set()
        for url in targets:
            if url in seen:
                continue
            seen.add(url)
            base = ctx.get(url)
            if base is None or base.blocked or base.status not in DENIED:
                continue

            methods = list(SAFE_TRY) + (list(RISKY_TRY) if allow_risky else [])
            for method in methods:
                res = ctx.http.request(method, url)
                if res.blocked or res.error:
                    continue
                if res.status in (200, 201, 204):
                    self._report(ctx, url, base, method, res)
                    break
            else:
                self._check_allow(ctx, url, base)

    def _check_allow(self, ctx, url, base):
        allowed = (base.header("allow") or "").lower()
        risky = [verb for verb in RISKY_LISTED if verb in allowed]
        if not risky:
            return
        ctx.emit(
            title=f"Path refuses GET but advertises {', '.join(risky).upper()}",
            severity=Severity.LOW, status=Status.OBSERVED, confidence="low",
            category="poc.verbs", url=url, method="GET",
            evidence=ctx.evidence_block(base, base),
            description=f"GET answered {base.status} while Allow lists "
                        f"{allowed.strip()}. Re-run with --state-changing to try "
                        "them.",
            impact="A write method may be reachable where the read path is closed.",
            remediation="Apply the same authorisation check to every method, not "
                        "just GET.",
            cwe="CWE-650", owasp="A01:2021", tags=["verbs", "methods"])

    def _report(self, ctx, url, base, method, res):
        ctx.emit(
            title=f"GET is {base.status} but {method} succeeds",
            severity=Severity.MEDIUM, status=Status.LIKELY, confidence="medium",
            category="poc.verbs", url=url, method=method,
            evidence=ctx.evidence_block(base, base) +
                     f"\n\n=== {method} ===\n" + ctx.evidence_block(res, res),
            description=f"GET returned {base.status} while {method} returned "
                        f"{res.status} with {len(res.body)} bytes.",
            impact="The guard is attached to a method, not to the resource, so a "
                   "different verb slips past it.",
            remediation="Authorise on the route, not per verb; deny unknown "
                         "methods explicitly.",
            cwe="CWE-650", owasp="A01:2021", tags=["verbs", "methods"],
            artifacts=[ctx.artifact("verb-tamper.sh",
                                    ctx.curl(method, url) + "\n", True)])
