"""SSRF probe using a collaborator or the target's own origin."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MARK = "xh9q7z"


class Ssrf(PocPlugin):
    id = "poc.ssrf"
    name = "SSRF"
    description = "Feeds URL parameters a collaborator address and checks reflection."
    version = "1.0.0"
    order = 80
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        collab = (ctx.config.get("collab") or "").strip().rstrip("/")
        for url, param in ctx.pick("ssrf", limit=8):
            if collab:
                payload = f"{collab}/{MARK}"
                target = ctx.url_with(url, param, payload)
                res = ctx.get(target)
                if res is None:
                    continue
                ctx.emit(
                    title=f"SSRF candidate in '{param}' (collaborator sent)",
                    severity=Severity.MEDIUM, status=Status.LIKELY,
                    confidence="medium", category="poc.ssrf", url=target, param=param,
                    evidence=ctx.evidence_block(res, res),
                    description=f"The server fetched or forwarded {payload}. "
                                "Confirm the hit in the collaborator log.",
                    impact="Reach internal services, cloud metadata "
                           "(169.254.169.254) or localhost-only admin panels.",
                    remediation="Allowlist schemes, hosts and ports; block link-local "
                                "ranges; disable redirects for fetchers.",
                    cwe="CWE-918", owasp="A10:2021", tags=["ssrf"],
                    artifacts=[ctx.artifact("ssrf.txt",
                                            f"payload: {payload}\nurl: {target}\n")])
                continue

            payload = f"http://127.0.0.1:{ctx.http and 80}"
            target = ctx.url_with(url, param, "http://127.0.0.1/")
            res = ctx.get(target)
            if res is None:
                continue
            if res.status < 400 and len(res.body) > 0:
                ctx.emit(
                    title=f"URL parameter '{param}' accepts an absolute URL",
                    severity=Severity.INFO, status=Status.OBSERVED,
                    confidence="low", category="poc.ssrf", url=target, param=param,
                    evidence=ctx.evidence_block(res, res),
                    description="An absolute localhost URL was accepted; SSRF is "
                                "possible but unproven without a collaborator.",
                    impact="If unvalidated, internal services become reachable.",
                    remediation="Re-run with --collab <your-burp-collaborator> to prove it.",
                    cwe="CWE-918", tags=["ssrf", "lead"])