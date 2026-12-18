"""Cache poisoning via unkeyed headers, and web cache deception.

Two probes, both GET only:

* send a forwarding header and see whether the value is reflected - if it is,
  the cache key probably ignores the header;
* re-fetch without the header - if the value is still there, the poisoned copy
  was stored and the next visitor inherits it.

Cache deception appends a static extension to a dynamic path and checks whether
the same body comes back, which is how a private page ends up in a shared cache.
"""

from __future__ import annotations

from core import response_diff
from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

HOST = "xhackguard.invalid"
HEADERS = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Scheme", "X-Original-URL")
EXTENSIONS = (".css", ".js", ".jpg")
MAX_TARGETS = 4


class CachePoison(PocPlugin):
    id = "poc.cache"
    name = "Cache poisoning"
    description = "Reflects unkeyed headers and probes cache deception extensions."
    version = "1.0.0"
    order = 84
    needs = ()

    def run(self, ctx: PocContext) -> None:
        targets = [ctx.target] + [e.url for e in ctx.endpoints()[:MAX_TARGETS]]
        seen = set()
        for url in targets:
            if url in seen:
                continue
            seen.add(url)
            baseline = ctx.get(url)
            if baseline is None or baseline.blocked or baseline.status >= 400:
                continue
            if ctx.is_soft(baseline):
                continue
            if self._headers(ctx, url, baseline):
                continue
            self._deception(ctx, url, baseline)

    def _headers(self, ctx, url, baseline) -> bool:
        for header in HEADERS:
            probe = ctx.get(url, headers={header: HOST})
            if probe is None or probe.blocked or probe.error:
                continue
            haystack = probe.text + probe.header("location")
            if HOST not in haystack:
                continue
            again = ctx.get(url)
            cached = bool(again and HOST in (again.text + again.header("location")))
            diff = response_diff.compare(baseline, probe, ctx.soft())
            ctx.emit(
                title=f"{header} is reflected into the response",
                severity=Severity.MEDIUM,
                status=Status.CONFIRMED if cached else Status.LIKELY,
                confidence="high" if cached else "medium",
                category="poc.cache", url=url, method="GET",
                evidence=ctx.evidence_block(probe, probe)
                         + ("\n\n=== re-fetch without the header ===\n"
                            + ctx.evidence_block(again, again) if again else ""),
                description=f"Sending {header}: {HOST} changed the response "
                            f"({diff.describe()}). "
                            + ("A plain re-fetch still shows the injected value, "
                               "so a shared cache stored it."
                               if cached else
                               "A plain re-fetch no longer shows it, so the value "
                               "is reflected but not stored yet."),
                impact="With a cache in front, one request can serve a poisoned "
                       "copy to every visitor: wrong host in links, absolute URLs "
                       "or redirects.",
                remediation=f"Add {header} to the cache key, or normalise it at "
                            "the edge before the response is stored.",
                cwe="CWE-525", owasp="A05:2021", tags=["cache", "headers"])
            return True
        return False

    def _deception(self, ctx, url, baseline) -> None:
        base = url.split("?")[0].rstrip("/")
        for extension in EXTENSIONS:
            probe_url = f"{base}/xhackguard{extension}"
            probe = ctx.get(probe_url)
            if probe is None or probe.blocked or probe.status != 200:
                continue
            if ctx.is_soft(probe):
                continue
            diff = response_diff.compare(baseline, probe, ctx.soft())
            if diff.soft:
                continue
            ctx.emit(
                title=f"Dynamic path also answers under {extension}",
                severity=Severity.LOW, status=Status.OBSERVED, confidence="low",
                category="poc.cache", url=probe_url, method="GET",
                evidence=ctx.evidence_block(probe, probe),
                description=f"{probe_url} returned 200 with {len(probe.body)} bytes "
                            f"({diff.describe()}). A cache that keys on the "
                            "extension may store a private page.",
                impact="If the page is authenticated, a shared cache can serve one "
                       "user's copy to another.",
                remediation="Send Cache-Control: private, no-store on authenticated "
                            "responses, or strip unknown extensions at the edge.",
                cwe="CWE-525", owasp="A05:2021", tags=["cache", "deception"])
            return
