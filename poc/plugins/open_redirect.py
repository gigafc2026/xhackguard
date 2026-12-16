"""Open redirect probe."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

HOST = "xhackguard.invalid"
PAYLOADS = (f"https://{HOST}/poc", f"//{HOST}/poc", f"/\\{HOST}/poc")


class OpenRedirect(PocPlugin):
    id = "poc.redirect"
    name = "Open redirect"
    description = "Injects an external URL and checks Location / body reflection."
    version = "1.0.0"
    order = 70
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        for url, param in ctx.pick("redirect", limit=8):
            for payload in PAYLOADS:
                target = ctx.url_with(url, param, payload)
                res = ctx.get(target, follow=False)
                if res is None:
                    continue
                location = res.header("location")
                if location and HOST in location:
                    ctx.emit(
                        title=f"Open redirect in '{param}'",
                        severity=Severity.MEDIUM, status=Status.CONFIRMED,
                        confidence="high", category="poc.redirect",
                        url=target, param=param,
                        evidence=ctx.evidence_block(res, res),
                        description=f"The response redirects to the injected host "
                                    f"via Location: {location}",
                        impact="Trusted links can bounce users to phishing pages; "
                               "useful for OAuth token leakage.",
                        remediation="Validate the target against an allowlist of "
                                    "hosts or require a relative path.",
                        cwe="CWE-601", owasp="A01:2021", tags=["redirect"])
                    break
                if res.status == 200 and f"href=\"{payload}" in res.text:
                    ctx.emit(
                        title=f"Reflected external URL in '{param}' (redirect candidate)",
                        severity=Severity.LOW, status=Status.LIKELY,
                        confidence="low", category="poc.redirect",
                        url=target, param=param,
                        evidence=ctx.evidence_block(res, res),
                        description="The external URL is echoed into a link but no "
                                    "redirect was issued.",
                        impact="May become an open redirect in the client-side flow.",
                        remediation="Confirm the link target is followed; validate it.",
                        cwe="CWE-601", tags=["redirect"])
                    break