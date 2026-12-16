"""Host header reflection."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

HOST = "xhackguard.invalid"


class HostHeader(PocPlugin):
    id = "poc.hostheader"
    name = "Host header reflection"
    description = "Sends a foreign Host and looks for it in the response."
    version = "1.0.0"
    order = 130

    def run(self, ctx: PocContext) -> None:
        baseline = ctx.get(ctx.target)
        if baseline is None:
            return
        res = ctx.get(ctx.target, headers={"Host": HOST})
        if res is None or res.status >= 500:
            return
        if HOST in res.text and HOST not in baseline.text:
            ctx.emit(
                title="Host header reflected in the response",
                severity=Severity.LOW, status=Status.LIKELY, confidence="medium",
                category="poc.hostheader", url=ctx.target,
                evidence=ctx.evidence_block(res, res),
                description="The injected Host value appears in the generated HTML.",
                impact="Password-reset links and cache keys can be poisoned if the "
                       "host is trusted blindly.",
                remediation="Use a configured canonical host or an allowlist instead "
                            "of the raw Host header.",
                cwe="CWE-20", tags=["host-header"])