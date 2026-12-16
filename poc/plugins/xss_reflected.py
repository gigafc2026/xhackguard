"""Reflected XSS with marker + context classification."""

from __future__ import annotations

import re

from core.poc_api import PocContext, PocFinding, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import slug

MARKER = "xh9q7z"
PAYLOADS = [f"<{MARKER}>", f'"><{MARKER}>', f"'><{MARKER}>", f"<{MARKER} onmouseover=alert(1)>"]


class ReflectedXss(PocPlugin):
    id = "poc.xss"
    name = "Reflected XSS"
    description = "Injects a unique tag into parameters and checks for unescaped reflection."
    version = "1.0.0"
    order = 40
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        seen = set()
        for url, param in ctx.pick("xss", limit=12):
            if (url.split("?")[0], param) in seen:
                continue
            seen.add((url.split("?")[0], param))
            for payload in PAYLOADS:
                target = ctx.url_with(url, param, payload)
                res = ctx.get(target)
                if res is None or res.status >= 500:
                    continue
                body = res.text
                if payload not in body:
                    continue
                context = self._context(body, payload)
                poc_file = ctx.artifact(
                    f"{slug(param)}-xss.html",
                    self._html(target, payload, context), False)
                ctx.emit(
                    title=f"Reflected XSS in '{param}' ({context})",
                    severity=Severity.HIGH, status=Status.CONFIRMED,
                    confidence="high", category="poc.xss", url=target, param=param,
                    evidence=ctx.evidence_block(res, res),
                    description="The parameter value is echoed into the response "
                                f"without encoding, inside {context} context. "
                                f"Payload `{payload}` survives verbatim.",
                    impact="Arbitrary JavaScript runs in the victim's session: "
                           "cookie theft, request forgery, defacement.",
                    remediation="Encode on output for the exact context "
                                "(HTML entity, attribute, JS string) and add CSP.",
                    cwe="CWE-79", owasp="A03:2021", tags=["xss", "reflected"],
                    artifacts=[poc_file])
                break

    @staticmethod
    def _context(body: str, payload: str) -> str:
        idx = body.find(payload)
        window = body[max(0, idx - 120): idx]
        if re.search(r"<script[^>]*>[^<]*$", window, re.I):
            return "JavaScript string"
        if re.search(r"=\s*[\"'][^\"']*$", window):
            return "HTML attribute"
        if re.search(r"<textarea[^>]*>[^<]*$", window, re.I):
            return "textarea"
        return "HTML text"

    @staticmethod
    def _html(url: str, payload: str, context: str) -> str:
        return f"""<!doctype html>
<meta charset="utf-8">
<title>XSS PoC</title>
<h1>Reflected XSS PoC</h1>
<p>Context: {context}</p>
<p>Payload: <code>{payload}</code></p>
<p><a href="{url}">Open the vulnerable URL</a></p>
<p>If an alert appears, the parameter is exploitable.</p>
"""