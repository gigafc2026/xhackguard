"""WordPress REST user enumeration.

The unauthenticated users endpoint lists author slugs, which is the input a
password spray or an author-archive crawl needs. One request, and only when the
fingerprint already said WordPress.
"""

from __future__ import annotations

import re

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MAX_SLUGS = 5
SLUG = re.compile(r'"slug"\s*:\s*"([^"]+)"')


class WpUsers(PocPlugin):
    id = "poc.wp_users"
    name = "WordPress user enumeration"
    description = "Reads author slugs from the REST users endpoint."
    version = "1.0.0"
    order = 50
    needs = ()

    def run(self, ctx: PocContext) -> None:
        cms = ctx.config.get("_cms") or {}
        if cms.get("name") != "wordpress" or cms.get("score", 0) < 2:
            return

        url = ctx.target.rstrip("/") + "/wp-json/wp/v2/users"
        res = ctx.get(url)
        if res is None or res.blocked or res.status != 200:
            return
        if ctx.is_soft(res):
            return

        slugs = list(dict.fromkeys(SLUG.findall(res.text)))[:MAX_SLUGS]
        if not slugs:
            return

        ctx.emit(
            title="WordPress author names exposed by the REST API",
            severity=Severity.LOW, status=Status.CONFIRMED, confidence="high",
            category="poc.wp_users", url=url, method="GET",
            evidence=ctx.evidence_block(res, res),
            description="The users endpoint answers without a session and names "
                        f"{len(slugs)} account(s): {', '.join(slugs)}. Slugs are "
                        "valid login names on a default install.",
            impact="Known user names turn a blind password spray into a targeted "
                   "one, and author archives leak posting patterns.",
            remediation="Restrict or disable /wp-json/wp/v2/users, or front the "
                        "site with a login rate limit and two-factor auth.",
            cwe="CWE-200", owasp="A01:2021", tags=["wordpress", "enumeration"])
