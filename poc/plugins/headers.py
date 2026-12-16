"""Missing security headers, cookie flags, banner leakage."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

CHECKS = [
    ("content-security-policy", Severity.MEDIUM, "CSP", "CWE-693",
     "Add a restrictive Content-Security-Policy (default-src 'self')."),
    ("strict-transport-security", Severity.MEDIUM, "HSTS", "CWE-319",
     "Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("x-content-type-options", Severity.LOW, "nosniff", "CWE-693",
     "Send X-Content-Type-Options: nosniff."),
    ("x-frame-options", Severity.MEDIUM, "frame protection", "CWE-1021",
     "Send X-Frame-Options: DENY or a frame-ancestors CSP directive."),
    ("referrer-policy", Severity.LOW, "referrer policy", "CWE-200",
     "Send Referrer-Policy: strict-origin-when-cross-origin."),
    ("permissions-policy", Severity.LOW, "permissions policy", "CWE-693",
     "Send Permissions-Policy to disable unused features."),
]


class Headers(PocPlugin):
    id = "poc.headers"
    name = "Security headers & cookie flags"
    description = "Checks response headers, cookie attributes and banner leakage."
    version = "1.0.0"
    order = 20

    def run(self, ctx: PocContext) -> None:
        res = ctx.get(ctx.target)
        if res is None or res.status == 0:
            return
        for name, severity, label, cwe, fix in CHECKS:
            if name in res.headers:
                continue
            ctx.emit(
                title=f"Missing {label} header",
                severity=severity, status=Status.OBSERVED, confidence="high",
                category="poc.headers", url=ctx.target,
                evidence=ctx.evidence_block(res, res),
                description=f"The response has no {name} header.",
                impact="Removes a browser-side defence layer: clickjacking, "
                       "sniffing or referrer leakage become easier.",
                remediation=fix, cwe=cwe, owasp="A05:2021",
                tags=["headers", "hardening"])

        cookies = res.headers.get("set-cookie", "")
        if cookies:
            lowered = cookies.lower()
            problems = []
            if "httponly" not in lowered:
                problems.append("HttpOnly")
            if "secure" not in lowered:
                problems.append("Secure")
            if "samesite" not in lowered:
                problems.append("SameSite")
            if problems:
                ctx.emit(
                    title="Session cookie without " + "/".join(problems),
                    severity=Severity.MEDIUM, status=Status.OBSERVED,
                    confidence="high", category="poc.headers", url=ctx.target,
                    evidence=cookies[:400],
                    description="A Set-Cookie response omits " + ", ".join(problems) + ".",
                    impact="Cookie is exposed to JavaScript, plain HTTP or "
                           "cross-site requests depending on the missing flag.",
                    remediation="Set HttpOnly; Secure; SameSite=Lax on session cookies.",
                    cwe="CWE-1004", owasp="A05:2021", tags=["cookie"])

        for header in ("server", "x-powered-by", "x-aspnet-version"):
            value = res.header(header)
            if value and any(ch.isdigit() for ch in value):
                ctx.emit(
                    title=f"Version disclosure in {header}",
                    severity=Severity.INFO, status=Status.OBSERVED,
                    confidence="high", category="poc.headers", url=ctx.target,
                    evidence=f"{header}: {value}",
                    description="The response advertises a component and version.",
                    impact="Shortens the search for known CVEs against that version.",
                    remediation="Strip or genericise the banner at the proxy.",
                    cwe="CWE-200", tags=["banner"])