"""Allowed methods and TRACE."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

RISKY = {"PUT": Severity.MEDIUM, "DELETE": Severity.MEDIUM, "TRACE": Severity.LOW,
         "PATCH": Severity.LOW}


class Methods(PocPlugin):
    id = "poc.methods"
    name = "HTTP methods"
    description = "Reads the Allow header and probes TRACE."
    version = "1.0.1"
    order = 90

    def run(self, ctx: PocContext) -> None:
        res = ctx.http.options(ctx.target)
        if res is None or res.error or res.blocked:
            return

        allow = res.header("allow")
        listed = [m.strip().upper() for m in allow.split(",") if m.strip()]
        risky = [m for m in listed if m in RISKY]
        if risky:
            severity = max((RISKY[m] for m in risky), key=lambda s: s.rank)
            ctx.emit(
                title="Risky methods advertised: " + ", ".join(risky),
                severity=severity, status=Status.OBSERVED, confidence="high",
                category="poc.methods", url=ctx.target,
                evidence=f"Allow: {allow}",
                description="OPTIONS lists methods beyond GET/HEAD/POST.",
                impact="PUT/DELETE can alter content, TRACE reflects request data.",
                remediation="Disable unneeded methods at the server or proxy.",
                cwe="CWE-650", owasp="A05:2021", tags=["methods"])

        trace = ctx.http.request("TRACE", ctx.target)
        if trace.error or trace.blocked:
            return
        if trace.status == 200 and "TRACE /" in trace.text:
            ctx.emit(
                title="TRACE method enabled",
                severity=Severity.LOW, status=Status.CONFIRMED, confidence="high",
                category="poc.methods", url=ctx.target,
                evidence=ctx.evidence_block(trace, trace),
                description="The server answers TRACE with the request echoed.",
                impact="Cross-site tracing in legacy setups; header disclosure.",
                remediation="Disable TRACE unless needed.",
                cwe="CWE-693", tags=["methods", "trace"])
