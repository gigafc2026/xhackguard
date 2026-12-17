"""SSRF proven out-of-band: the target must call our listener."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity


class SsrfOob(PocPlugin):
    id = "poc.ssrf_oob"
    name = "SSRF (out-of-band)"
    description = "Injects a listener URL and waits for the target to connect."
    version = "1.0.0"
    order = 81
    needs = ("oob", "params")

    def run(self, ctx: PocContext) -> None:
        oob = ctx.config.get("_oob")
        if oob is None:
            return
        timeout = float(ctx.config.get("oob_timeout", 15) or 15)

        for url, param in ctx.pick("ssrf", limit=6):
            token = oob.new_token()
            payload = oob.url_for(token, "ssrf")
            target = ctx.url_with(url, param, payload)
            res = ctx.get(target)
            if res is None or res.blocked:
                continue
            hit = oob.wait(token, timeout)
            if hit is None:
                continue

            agent = hit.headers.get("user-agent", "")
            forwarded = hit.headers.get("x-forwarded-for", "")
            ctx.emit(
                title=f"SSRF confirmed via '{param}'",
                severity=Severity.HIGH, status=Status.CONFIRMED, confidence="high",
                category="poc.ssrf_oob", url=target, param=param,
                evidence=(ctx.evidence_block(res, res)
                          + "\n\n=== callback ===\n"
                          + f"{hit.method} {hit.path} from {hit.remote}\n"
                          + f"user-agent: {agent}\n"
                          + f"x-forwarded-for: {forwarded}"),
                description="The target opened a connection to the injected URL. "
                            f"Callback received from {hit.remote or 'unknown'}; "
                            "the response body alone never proved this.",
                impact="Reach internal services, cloud metadata or localhost-only "
                       "admin panels from the server's network position.",
                remediation="Allowlist schemes, hosts and ports; block link-local "
                            "ranges; disable redirects for fetchers.",
                cwe="CWE-918", owasp="A10:2021", tags=["ssrf", "oob"],
                artifacts=[ctx.artifact(
                    "callback.txt",
                    f"payload: {payload}\nfrom: {hit.remote}\n"
                    f"user-agent: {agent}\n")])
            return
