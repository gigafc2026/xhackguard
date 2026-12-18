"""Forced browsing: consoles, actuators and docs nobody linked.

Distinct from the exposure module, which looks for files with known content.
Here the question is only whether a management surface answers at all, so the
soft-404 reference does the deciding and a marker upgrades the claim.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

# path, marker, severity
TARGETS = [
    ("admin", None, Severity.LOW),
    ("administrator", None, Severity.LOW),
    ("manager/html", "Tomcat", Severity.MEDIUM),
    ("actuator", "href", Severity.MEDIUM),
    ("actuator/env", "propertySources", Severity.HIGH),
    ("actuator/health", "status", Severity.LOW),
    ("console", None, Severity.MEDIUM),
    ("debug", None, Severity.LOW),
    ("metrics", None, Severity.LOW),
    ("swagger.json", "swagger", Severity.MEDIUM),
    ("openapi.json", "openapi", Severity.MEDIUM),
    ("api/docs", None, Severity.LOW),
]


class ForcedBrowsing(PocPlugin):
    id = "poc.forced"
    name = "Forced browsing"
    description = "Probes common admin, actuator and documentation paths."
    version = "1.0.0"
    order = 82
    needs = ()

    def run(self, ctx: PocContext) -> None:
        base = ctx.target.rstrip("/")
        for path, marker, severity in TARGETS:
            url = f"{base}/{path}"
            res = ctx.get(url)
            if res is None or res.status != 200 or res.blocked:
                continue
            if ctx.is_soft(res):
                continue

            body = res.text
            if marker and marker.lower() not in body.lower():
                continue
            hit = bool(marker)
            ctx.emit(
                title=f"Reachable management path /{path}",
                severity=severity,
                status=Status.LIKELY if hit else Status.OBSERVED,
                confidence="medium" if hit else "low",
                category="poc.forced", url=url, method="GET",
                evidence=ctx.evidence_block(res, res),
                description=f"GET /{path} answered 200 with {len(res.body)} bytes "
                            "and did not match the missing-page template."
                            + (" The expected marker is present."
                               if hit else
                               " No marker confirms the content, so this stays "
                               "a lead."),
                impact="An unauthenticated management surface widens the attack "
                       "surface: environment values, health detail or a console.",
                remediation=f"Put /{path} behind authentication, or restrict it to "
                            "an internal network or IP allowlist.",
                cwe="CWE-425", owasp="A01:2021", tags=["forced", "admin"])
