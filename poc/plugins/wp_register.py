"""WordPress open registration.

A site that serves the registration form lets anyone create an account, which is
the cheapest way into a subscriber-level surface. The marker is the form action,
not the word register, because the word appears in the footer of closed sites
too.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity


class WpRegister(PocPlugin):
    id = "poc.wp_register"
    name = "WordPress open registration"
    description = "Checks whether the registration form is served."
    version = "1.0.0"
    order = 52
    needs = ()

    def run(self, ctx: PocContext) -> None:
        cms = ctx.config.get("_cms") or {}
        if cms.get("name") != "wordpress" or cms.get("score", 0) < 2:
            return

        url = ctx.target.rstrip("/") + "/wp-login.php?action=register"
        res = ctx.get(url)
        if res is None or res.blocked or res.status != 200:
            return
        if ctx.is_soft(res):
            return

        body = res.text.lower()
        if "action=register" not in body and 'name="wp-submit"' not in body:
            return
        if "registration disabled" in body or "registration is disabled" in body:
            return

        ctx.emit(
            title="WordPress registration is open",
            severity=Severity.LOW, status=Status.LIKELY, confidence="medium",
            category="poc.wp_register", url=url, method="GET",
            evidence=ctx.evidence_block(res, res),
            description="The registration form is served without a session and "
                        "carries its own submit action, so self sign-up looks "
                        "enabled.",
            impact="Anyone can hold an account. On sites where subscriber roles "
                   "reach a members area or an API, that is the entry point.",
            remediation="Disable registration if it is not needed, and gate new "
                        "accounts behind email confirmation and a captcha.",
            cwe="CWE-284", owasp="A01:2021", tags=["wordpress", "registration"])
