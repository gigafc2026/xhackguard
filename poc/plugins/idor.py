"""Horizontal access control: compare one resource across two accounts."""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import similarity

PROTECTED = (401, 403)


class Idor(PocPlugin):
    id = "poc.idor"
    name = "IDOR (two accounts)"
    description = "Requests the same resource as account A and account B and compares."
    version = "1.0.0"
    order = 45
    needs = ("auth", "params")

    def run(self, ctx: PocContext) -> None:
        clients = ctx.config.get("_clients") or {}
        other = clients.get("b")
        if other is None:
            return
        limit = int(ctx.config.get("idor_limit", 30) or 30)
        done = set()

        for endpoint in ctx.endpoints():
            if len(done) >= limit:
                break
            key = endpoint.url.split("?")[0]
            if key in done:
                continue
            param = endpoint.params[0] if endpoint.params else ""
            if not param and not endpoint.source_ref:
                continue
            done.add(key)
            url = ctx.url_with(endpoint.url, param, "1") if param else endpoint.url

            mine = ctx.get(url)
            if mine is None or mine.status != 200:
                continue
            theirs = other.get(url)
            if theirs is None or theirs.error:
                continue
            if theirs.status in PROTECTED or theirs.status >= 400:
                continue

            sim = similarity(mine.text, theirs.text)
            if sim >= 0.995:
                continue

            severity = Severity.HIGH if sim < 0.97 else Severity.MEDIUM
            ctx.emit(
                title=f"Possible IDOR on '{param or endpoint.url}'",
                severity=severity, status=Status.LIKELY, confidence="medium",
                category="poc.idor", url=url, param=param,
                evidence=("=== account A ===\n" + ctx.evidence_block(mine, mine)
                          + "\n\n=== account B ===\n" + ctx.evidence_block(theirs, theirs)),
                description="Both accounts receive 200 for the same identifier but "
                            f"with different content (similarity {sim:.2f}). B is "
                            "not the owner of the record in A's view.",
                impact="Any authenticated user can read another tenant's or user's "
                       "record by changing the identifier.",
                remediation="Check ownership server-side for every object read, not "
                            "just authentication.",
                cwe="CWE-639", owasp="A01:2021", tags=["idor", "authz"],
                artifacts=[ctx.artifact(
                    "compare.sh",
                    "# account A\n" + ctx.curl("GET", url) + "\n"
                    "# account B (repeat with B's cookie)\n"
                    + ctx.curl("GET", url) + "\n", True)])
