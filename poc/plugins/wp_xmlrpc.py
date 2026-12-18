"""WordPress XML-RPC reachability.

GET on xmlrpc.php answers with a fixed line when the endpoint is live, so no POST
is needed and the module stays inside the read-only contract. A live endpoint
means pingback reflection and unbounded login attempts are both available; the
finding stays OBSERVED because the module does not prove either.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MARKER = "xml-rpc server accepts post requests only"


class WpXmlrpc(PocPlugin):
    id = "poc.wp_xmlrpc"
    name = "WordPress XML-RPC enabled"
    description = "Checks whether xmlrpc.php answers."
    version = "1.0.0"
    order = 53
    needs = ()

    def run(self, ctx: PocContext) -> None:
        cms = ctx.config.get("_cms") or {}
        if cms.get("name") != "wordpress" or cms.get("score", 0) < 2:
            return

        url = ctx.target.rstrip("/") + "/xmlrpc.php"
        res = ctx.get(url)
        if res is None or res.blocked or res.status != 200:
            return
        if ctx.is_soft(res):
            return
        if MARKER not in res.text.lower():
            return

        ctx.emit(
            title="WordPress XML-RPC endpoint is live",
            severity=Severity.LOW, status=Status.OBSERVED, confidence="medium",
            category="poc.wp_xmlrpc", url=url, method="GET",
            evidence=ctx.evidence_block(res, res),
            description="xmlrpc.php answers with the expected banner. The "
                        "endpoint is reachable but nothing here proves which "
                        "methods it allows.",
            impact="A live endpoint gives pingback reflection and a login path "
                   "that is easy to send many passwords at, since system."
                   "multicall batches them in one request.",
            remediation="Disable XML-RPC if no app or client needs it, or block "
                        "it at the edge and rate limit wp-login.php as well.",
            cwe="CWE-16", owasp="A05:2021", tags=["wordpress", "xmlrpc"])
