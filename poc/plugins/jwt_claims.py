"""JWT claim hygiene: lifetime, issuer, audience, key id.

Reads the token handed over with ``--jwt``. No request is needed to decode it,
so this runs even when the target is slow; the token is only sent once to see
whether the server still accepts it.
"""

from __future__ import annotations

import base64
import json
import time

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

LONG_LIFETIME = 30 * 24 * 3600


def _decode(part: str) -> dict:
    padded = part + "=" * (-len(part) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode())
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


class JwtClaims(PocPlugin):
    id = "poc.jwtclaims"
    name = "JWT claim hygiene"
    description = "Checks expiry, issuer, audience and kid of the supplied token."
    version = "1.0.0"
    order = 81
    needs = ()

    def available(self) -> tuple:
        return True, ""

    def run(self, ctx: PocContext) -> None:
        token = str(ctx.config.get("jwt") or "").strip()
        if token.count(".") != 2:
            return

        header = _decode(token.split(".")[0])
        payload = _decode(token.split(".")[1])
        if not payload:
            return

        res = ctx.get(ctx.target, headers={"Authorization": "Bearer " + token})
        accepted = bool(res and res.status < 400 and not res.blocked)
        problems = []

        exp = payload.get("exp")
        if exp is None:
            problems.append(("no exp claim", Severity.MEDIUM,
                             "The token never expires, so a stolen copy is valid "
                             "forever.", "CWE-613"))
        else:
            try:
                remaining = int(exp) - int(time.time())
            except (TypeError, ValueError):
                remaining = 0
            if remaining > LONG_LIFETIME:
                problems.append((
                    f"exp {remaining // 86400} day(s) away", Severity.LOW,
                    "A long-lived token widens the window for replay.",
                    "CWE-613"))
            elif remaining < 0:
                problems.append(("expired", Severity.LOW,
                                 "The token is already past exp.", "CWE-613"))

        if not payload.get("iss"):
            problems.append(("no iss claim", Severity.LOW,
                             "Without an issuer any token from a sibling service "
                             "is accepted.", "CWE-345"))
        if not payload.get("aud"):
            problems.append(("no aud claim", Severity.LOW,
                             "Without an audience the token is valid at every "
                             "service that shares the key.", "CWE-345"))
        if not header.get("kid"):
            problems.append(("no kid header", Severity.INFO,
                             "Without kid, key rotation needs a redeploy and "
                             "path traversal in kid is impossible to spot.",
                             "CWE-345"))

        if not problems:
            return

        status = Status.LIKELY if accepted else Status.OBSERVED
        listing = "; ".join(p[0] for p in problems)
        ctx.emit(
            title="JWT claims worth tightening: " + listing,
            severity=max((p[1] for p in problems), key=lambda s: s.rank),
            status=status, confidence="medium", category="poc.jwtclaims",
            url=ctx.target, method="GET",
            evidence=ctx.evidence_block(res, res) if res else "",
            description=f"Decoded header {json.dumps(header, sort_keys=True)} and "
                        f"payload {json.dumps(payload, sort_keys=True)[:600]}. "
                        f"Problems: {listing}. "
                        + ("The server still accepts the token."
                           if accepted else
                           "The token was not accepted on the target page."),
            impact="Weaker revocation and replay resistance for bearer tokens.",
            remediation="Issue short-lived tokens with exp, iss, aud and a kid "
                        "that maps to a rotating key set.",
            cwe=problems[0][3], owasp="A07:2021", tags=["jwt", "session"])
