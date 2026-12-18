"""WordPress leftovers: config backups, debug logs, uploads listing, readme.

Only the paths a default install leaves behind. Soft-404 aware, because plenty
of hosts answer 200 with the front page for anything.
"""

from __future__ import annotations

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import slug

# path, marker, severity, status, label
TARGETS = [
    ("wp-config.php.bak", "DB_NAME", Severity.HIGH, Status.CONFIRMED,
     "WordPress config backup"),
    ("wp-content/debug.log", "PHP", Severity.MEDIUM, Status.LIKELY,
     "WordPress debug log"),
    ("wp-content/uploads/", "Index of", Severity.LOW, Status.CONFIRMED,
     "uploads directory listing"),
    ("readme.html", "Version", Severity.LOW, Status.OBSERVED,
     "readme with version"),
]


class WpExposure(PocPlugin):
    id = "poc.wp_exposure"
    name = "WordPress leftovers"
    description = "Probes config backups, debug logs, uploads listing and readme."
    version = "1.0.0"
    order = 51
    needs = ()

    def run(self, ctx: PocContext) -> None:
        cms = ctx.config.get("_cms") or {}
        if cms.get("name") != "wordpress" or cms.get("score", 0) < 2:
            return

        base = ctx.target.rstrip("/")
        for path, marker, severity, status, label in TARGETS:
            url = f"{base}/{path}"
            res = ctx.get(url)
            if res is None or res.blocked or res.status not in (200, 206):
                continue
            if ctx.is_soft(res):
                continue
            if marker.lower() not in res.text.lower():
                continue
            ctx.emit(
                title=f"{label} reachable at /{path}",
                severity=severity, status=status,
                confidence="high" if status is Status.CONFIRMED else "medium",
                category="poc.wp_exposure", url=url, method="GET",
                evidence=ctx.evidence_block(res, res),
                description=f"/{path} answered {res.status} with the expected "
                            f"content and {len(res.body)} bytes.",
                impact="A config backup leaks database credentials and salts, a "
                       "debug log leaks paths and errors, a listing exposes "
                       "uploads.",
                remediation=f"Deny /{path} at the web server, or move it outside "
                            "the document root.",
                cwe="CWE-538", owasp="A05:2021",
                tags=["wordpress", "exposure"],
                artifacts=[ctx.artifact(f"{slug(path)}.curl.sh",
                                        ctx.curl("GET", url) + "\n", True)])
