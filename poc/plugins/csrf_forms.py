"""POST forms without an anti-CSRF token."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import slug


class CsrfForms(PocPlugin):
    id = "poc.csrf"
    name = "Forms without CSRF token"
    description = "Reports state-changing forms that carry no token field."
    version = "1.0.0"
    order = 110
    needs = ("forms",)

    def run(self, ctx: PocContext) -> None:
        for endpoint in ctx.endpoints():
            if not endpoint.is_form or endpoint.has_token:
                continue
            if not endpoint.form_fields:
                continue
            inputs = "\n".join(
                f'<input name="{name}" value="xh9q7z">' for name in endpoint.form_fields)
            html = (f'<!doctype html><meta charset="utf-8">'
                    f'<form id="f" method="POST" action="{endpoint.url}">{inputs}'
                    f'</form><script>f.submit()</script>')
            ctx.emit(
                title="State-changing form without CSRF token",
                severity=Severity.MEDIUM, status=Status.LIKELY, confidence="medium",
                category="poc.csrf", url=endpoint.url, method="POST",
                evidence=f"fields: {', '.join(endpoint.form_fields)}",
                description="The POST form has no field whose name suggests a "
                            "CSRF token and no SameSite-protected cookie is proven.",
                impact="A hostile page can submit the form on behalf of a logged-in user.",
                remediation="Add a per-session CSRF token and verify it server-side; "
                            "set SameSite=Lax on session cookies.",
                cwe="CWE-352", owasp="A01:2021", tags=["csrf"],
                artifacts=[ctx.artifact(f"csrf-{slug(endpoint.url)}.html", html)])