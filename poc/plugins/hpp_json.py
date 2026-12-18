"""HTTP parameter pollution and JSON body type confusion.

Duplicating a parameter makes proxies, frameworks and the application disagree
about which value wins. The body variant sends an array where the schema says
string; a handler that trusts its schema without validating turns that into a
type error or a bypass.

Both are read-mostly: the query probe never changes anything, the body probe
only runs when state-changing is allowed.
"""

from __future__ import annotations

import json

from core import response_diff
from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MAX_TARGETS = 4


class HppJson(PocPlugin):
    id = "poc.hpp"
    name = "Parameter pollution"
    description = "Duplicates query parameters and confuses JSON body types."
    version = "1.0.0"
    order = 85
    needs = ("params",)

    def run(self, ctx: PocContext) -> None:
        allow_body = str(ctx.config.get("allow_state_changing")) == "True"
        for url, param in ctx.pick("id", limit=MAX_TARGETS):
            single = ctx.get(ctx.url_with(url, param, "1"))
            if single is None or single.blocked or single.status >= 400:
                continue
            if ctx.is_soft(single):
                continue
            if self._query(ctx, url, param, single):
                continue
            if allow_body:
                self._body(ctx, url, param, single)

    def _query(self, ctx, url, param, single) -> bool:
        polluted = ctx.get(ctx.url_with(url, param, "1") + f"&{param}=2")
        if polluted is None or polluted.blocked or polluted.status >= 400:
            return False
        diff = response_diff.compare(single, polluted, ctx.soft())
        if not diff.interesting:
            return False
        ctx.emit(
            title=f"Duplicate '{param}' changes the response",
            severity=Severity.LOW, status=Status.OBSERVED, confidence="low",
            category="poc.hpp", url=url, param=param, method="GET",
            evidence=ctx.evidence_block(polluted, polluted),
            description=f"Sending {param}=1&{param}=2 differs from a single value "
                        f"({diff.describe()}). The two parsers disagree about "
                        "which value applies.",
            impact="Validation done by a proxy on the first value can be bypassed "
                   "when the application reads the last one.",
            remediation="Read the parameter through one parser only and reject "
                        "duplicates, or normalise them at the edge.",
            cwe="CWE-235", owasp="A03:2021", tags=["hpp", "parser"])
        return True

    def _body(self, ctx, url, param, single) -> None:
        plain = json.dumps({param: "1"})
        confused = json.dumps({param: ["1", "2"]})
        first = ctx.http.request("POST", url, data=plain,
                                 headers={"Content-Type": "application/json"})
        if first.blocked or first.error or first.status >= 400:
            return
        second = ctx.http.request("POST", url, data=confused,
                                  headers={"Content-Type": "application/json"})
        if second.blocked or second.error or second.status >= 400:
            return
        diff = response_diff.compare(first, second, ctx.soft())
        if not diff.interesting:
            return
        ctx.emit(
            title=f"JSON array for '{param}' changes the response",
            severity=Severity.LOW, status=Status.OBSERVED, confidence="low",
            category="poc.hpp", url=url, param=param, method="POST",
            evidence=ctx.evidence_block(second, second),
            description=f"A string and an array for '{param}' produce different "
                        f"results ({diff.describe()}), so the type is not "
                        "validated strictly.",
            impact="Type confusion can slip past schema validation or reach a "
                   "different code path than intended.",
            remediation="Validate the body against a strict schema and reject "
                        "arrays where a scalar is expected.",
            cwe="CWE-843", owasp="A03:2021", tags=["json", "types"])
