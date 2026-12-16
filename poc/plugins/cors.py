"""CORS origin reflection with credentials."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

ORIGIN = "https://xhackguard.invalid"


class Cors(PocPlugin):
    id = "poc.cors"
    name = "CORS misconfiguration"
    description = "Sends a foreign Origin and inspects the CORS response."
    version = "1.0.0"
    order = 30

    def run(self, ctx: PocContext) -> None:
        res = ctx.get(ctx.target, headers={"Origin": ORIGIN})
        if res is None:
            return
        allow = res.header("access-control-allow-origin")
        creds = res.header("access-control-allow-credentials").lower() == "true"
        if not allow:
            return
        if allow == "*" and creds:
            severity, title = Severity.MEDIUM, "CORS allows any origin with credentials"
        elif allow in (ORIGIN, "*"):
            severity, title = Severity.LOW, f"CORS reflects arbitrary origin ({allow})"
        else:
            return
        ctx.emit(
            title=title, severity=severity, status=Status.CONFIRMED,
            confidence="high", category="poc.cors", url=ctx.target,
            evidence=ctx.evidence_block(res, res),
            description="The server answers a foreign Origin with "
                        f"Access-Control-Allow-Origin: {allow} "
                        f"(credentials: {creds}).",
            impact="A hostile page can read authenticated API responses "
                   "from the victim's browser." if creds else
                   "Foreign pages can read non-credentialed responses.",
            remediation="Echo only an allowlist of origins, and never combine "
                        "'*' with credentials.",
            cwe="CWE-942", owasp="A05:2021", tags=["cors"])