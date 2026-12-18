"""CRLF injection into response headers.

A parameter that lands in a header unsanitised lets the value close the header
and start a new one. The marker header is checked in the response headers first;
if the value only appears in the body the finding drops to observed, because
that may be the page echoing the input.

A body echo is common and would mask a real header hit, so the scan does not
stop there: weak evidence is collected and only emitted when no parameter
produced a header.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

PAYLOADS = (
    "%0d%0aX-XHG:%20injected",
    "%250d%250aX-XHG:%20injected",
    "%0aX-XHG:%20injected",
)
HEADER = "x-xhg"
MAX_TARGETS = 6


class Crlf(PocPlugin):
    id = "poc.crlf"
    name = "CRLF header injection"
    description = "Injects encoded newlines and looks for a new response header."
    version = "1.2.0"
    order = 88
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        weak = None
        for endpoint in ctx.endpoints()[:MAX_TARGETS]:
            if not endpoint.params:
                continue
            url = endpoint.url
            param = endpoint.params[0]
            for payload in PAYLOADS:
                target = ctx.url_with(url, param, payload)
                res = ctx.get(target)
                if res is None or res.blocked or res.error:
                    continue
                if HEADER in res.headers:
                    self._report(ctx, target, param, res, header=True)
                    return
                if weak is None and HEADER in res.text.lower():
                    weak = (target, param, res)
                    break
        if weak is not None:
            self._report(ctx, weak[0], weak[1], weak[2], header=False)

    def _report(self, ctx, target, param, res, header):
        ctx.emit(
            title=("CRLF injection in '" + param + "'"
                   + ("" if header else " (body only)")),
            severity=Severity.MEDIUM,
            status=Status.CONFIRMED if header else Status.OBSERVED,
            confidence="high" if header else "low",
            category="poc.crlf", url=target, param=param, method="GET",
            evidence=ctx.evidence_block(res, res),
            description=("The injected newline produced a new response header "
                         f"({HEADER})." if header else
                         "The injected newline survives into the output but no "
                         "separate header appeared."),
            impact="Header injection enables response splitting: cache poisoning, "
                   "cookie injection and, with the right payload, script "
                   "execution in the client.",
            remediation="Strip CR and LF from any value copied into a header, or "
                        "encode the value properly.",
            cwe="CWE-113", owasp="A03:2021", tags=["crlf", "headers"],
            artifacts=[ctx.artifact("crlf.sh", ctx.curl("GET", target) + "\n", True)])
