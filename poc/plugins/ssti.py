"""Server-side template injection, proven by arithmetic.

The marker is a number the page cannot contain by accident: 7*7 rendered by the
engine. Five syntaxes cover the common engines; the first one that evaluates
wins, because the template language is identified by which payload worked.

Parameters are taken from whatever the crawl found, not from a name allowlist,
so a page using ``q`` or ``name`` is still tested.
"""

from __future__ import annotations

from core import response_diff
from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

# payload, engine family
PAYLOADS = (
    ("{{7*7}}", "Jinja2 / Twig / Nunjucks"),
    ("${7*7}", "JSP EL / Freemarker / Thymeleaf"),
    ("#{7*7}", "JSF / Ruby ERB"),
    ("<%= 7*7 %>", "ERB / EJS"),
    ("${{7*7}}", "Handlebars / Thymeleaf"),
)
MARKER = "49"
MAX_TARGETS = 6


class Ssti(PocPlugin):
    id = "poc.ssti"
    name = "Template injection"
    description = "Sends arithmetic payloads and looks for the evaluated result."
    version = "1.1.0"
    order = 87
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        for endpoint in ctx.endpoints()[:MAX_TARGETS]:
            if not endpoint.params:
                continue
            url = endpoint.url
            param = endpoint.params[0]

            baseline = ctx.get(ctx.url_with(url, param, "1"))
            if baseline is None or baseline.blocked or baseline.status >= 400:
                continue
            if ctx.is_soft(baseline):
                continue
            if MARKER in baseline.text:
                continue
            for payload, engine in PAYLOADS:
                target = ctx.url_with(url, param, payload)
                res = ctx.get(target)
                if res is None or res.blocked or res.status >= 400:
                    continue
                if MARKER not in res.text:
                    continue
                diff = response_diff.compare(baseline, res, ctx.soft())
                if diff.soft:
                    continue
                ctx.emit(
                    title=f"Template injection in '{param}' ({engine})",
                    severity=Severity.HIGH, status=Status.CONFIRMED,
                    confidence="high", category="poc.ssti", url=target,
                    param=param, method="GET",
                    evidence=ctx.evidence_block(res, res),
                    description=f"`{payload}` rendered as {MARKER}, so the value "
                                f"reaches the template engine. {diff.describe()}.",
                    impact="Expression evaluation leads to data read from the "
                           "template context and often to remote code execution "
                           "through the engine's own gadgets.",
                    remediation="Render user input as data, not as template "
                                "source; or sandbox the engine and restrict its "
                                "globals.",
                    cwe="CWE-94", owasp="A03:2021", tags=["ssti", "template"],
                    artifacts=[ctx.artifact("ssti.sh",
                                            ctx.curl("GET", target) + "\n", True)])
                return
