"""GraphQL endpoint discovery and introspection.

Introspection is a read, so it runs even without state-changing. The query is
the smallest one that proves the schema is exposed: the list of type names.

The base URL is stripped of its query before candidate paths are appended,
otherwise a target like ``/page?id=1`` would yield ``/page?id=1/graphql``.
"""

from __future__ import annotations

import json

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

PATHS = ("graphql", "api/graphql", "v1/graphql", "query")
QUERY = {"query": "{__schema{types{name kind}}}"}


class Graphql(PocPlugin):
    id = "poc.graphql"
    name = "GraphQL introspection"
    description = "Posts an introspection query and reads the schema back."
    version = "1.1.0"
    order = 86
    needs = ()

    def run(self, ctx: PocContext) -> None:
        base = ctx.target.split("?")[0].rstrip("/")
        candidates = [ctx.target] + [f"{base}/{path}" for path in PATHS]
        seen = set()
        for url in candidates:
            if url in seen:
                continue
            seen.add(url)
            res = ctx.http.request(
                "POST", url, data=json.dumps(QUERY),
                headers={"Content-Type": "application/json"})
            if res.blocked or res.error or res.status >= 400:
                continue
            if ctx.is_soft(res):
                continue
            body = res.text
            if "__schema" not in body and '"types"' not in body:
                continue
            self._report(ctx, url, res)

    def _report(self, ctx, url, res):
        try:
            data = json.loads(res.text)
        except ValueError:
            data = {}
        types = (((data or {}).get("data") or {}).get("__schema") or {}).get("types")
        count = len(types) if isinstance(types, list) else 0
        names = ", ".join(t.get("name", "?") for t in (types or [])[:8]) if count else ""

        ctx.emit(
            title="GraphQL introspection is enabled",
            severity=Severity.MEDIUM, status=Status.CONFIRMED, confidence="high",
            category="poc.graphql", url=url, method="POST",
            evidence=ctx.evidence_block(res, res),
            description=f"The endpoint answered an introspection query"
                        + (f" with {count} type(s): {names}." if count else
                           " with a schema payload."),
            impact="The full schema, including mutations and hidden fields, is "
                   "readable without credentials. That shortens enumeration to "
                   "copying the type list.",
            remediation="Disable introspection in production, or put the endpoint "
                        "behind the same auth as the operations.",
            cwe="CWE-200", owasp="A01:2021", tags=["graphql", "introspection"],
            artifacts=[ctx.artifact("graphql-introspect.sh",
                                    ctx.curl("POST", url,
                                             {"Content-Type": "application/json"},
                                             json.dumps(QUERY)) + "\n", True)])
