"""Cookie attribute hygiene on session-looking cookies."""

from __future__ import annotations

import re

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

SESSION_NAME = re.compile(
    r"(sess|sid|auth|token|jwt|login|remember|csrf|xsrf|user)", re.I)

MAX_COOKIES = 8


class SessionHygiene(PocPlugin):
    id = "poc.cookies"
    name = "Cookie attribute hygiene"
    description = "Flags session cookies without Secure, HttpOnly or SameSite."
    version = "1.0.0"
    order = 80
    needs = ()

    def run(self, ctx: PocContext) -> None:
        targets = [ctx.target]
        targets += [e.url for e in ctx.endpoints()[:4]]
        seen = set()
        for url in targets:
            res = ctx.get(url)
            if res is None or res.blocked:
                continue
            for raw in self._set_cookies(res):
                name, flags = self._parse(raw)
                if not name or name.lower() in seen:
                    continue
                seen.add(name)
                self._check(ctx, url, name, flags, res)
                if len(seen) >= MAX_COOKIES:
                    return

    @staticmethod
    def _set_cookies(res):
        raw = res.header("set-cookie")
        if not raw:
            return []
        return [part.strip() for part in raw.split(",") if "=" in part]

    @staticmethod
    def _parse(raw: str):
        head = raw.split(";")[0]
        if "=" not in head:
            return "", set()
        name = head.split("=", 1)[0].strip()
        flags = {piece.split("=", 1)[0].strip().lower()
                 for piece in raw.split(";")[1:]}
        return name, flags

    def _check(self, ctx, url, name, flags, res):
        missing = []
        if "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")

        session_cookie = bool(SESSION_NAME.search(name))
        if not missing:
            if session_cookie:
                ctx.emit(
                    title=f"Session cookie '{name}' is correctly flagged",
                    severity=Severity.INFO, status=Status.INFO,
                    confidence="high", category="poc.cookies", url=url,
                    evidence=ctx.evidence_block(res, res),
                    description="Secure, HttpOnly and SameSite are all present.",
                    remediation="None needed; keep these flags.",
                    cwe="CWE-614", tags=["cookie", "session"])
            return

        severity = Severity.MEDIUM if session_cookie else Severity.LOW
        status = Status.CONFIRMED if url.startswith("https://") else Status.LIKELY
        confidence = "high" if status == Status.CONFIRMED else "medium"
        ctx.emit(
            title=f"Cookie '{name}' missing {', '.join(missing)}",
            severity=severity, status=status, confidence=confidence,
            category="poc.cookies", url=url,
            evidence=ctx.evidence_block(res, res),
            description=f"Set-Cookie for '{name}' lacks {', '.join(missing)}. "
                        + ("Without Secure the cookie travels over plain HTTP. "
                           if "Secure" in missing else "")
                        + ("Without HttpOnly any script can read it. "
                           if "HttpOnly" in missing else "")
                        + ("Without SameSite it is sent on cross-site requests. "
                           if "SameSite" in missing else ""),
            impact="Session theft via network sniffing or XSS, and cross-site "
                   "request forgery against state-changing endpoints."
                   if session_cookie else
                   "Reduced isolation of a non-session cookie.",
            remediation="Add HttpOnly, Secure and SameSite=Lax (or Strict) to the "
                        "Set-Cookie header.",
            cwe="CWE-1004" if "HttpOnly" in missing else "CWE-614",
            owasp="A05:2021", tags=["cookie", "session"])
