"""Error based SQL injection.

Boolean comparison needs the value to survive an appended clause, and plenty of
endpoints only break when the quote is opened, so the two branches look alike
and the boolean module stays quiet. This one opens the quote first and reads the
database error instead of measuring the page.

Every parameter is tried regardless of its name or the shape of its value, since
names like periuk, tes or kot carry no hint. A closing payload follows each
opening one: when the error disappears again, the break is confirmed rather than
being a page that simply dislikes any suffix.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MAX_ENDPOINTS = 8
MAX_PARAMS = 10
MAX_CONFIRMED = 6

OPENERS = ("'", '"', "\\")
CLOSERS = ("'-- -", "'#", "')-- -", "' AND '1'='1")

MARKERS = (
    "you have an error in your sql syntax",
    "sql syntax",
    "warning: mysql",
    "mysqli_sql_exception",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "syntax error at or near",
    "pg_query(",
    "sqlite3.operationalerror",
    "sqlite error",
    "sqlstate[",
    "ora-0",
    "odbc sql server driver",
    "microsoft ole db provider",
    "unknown column",
    "division by zero",
    "mariadb server",
    "check the manual that corresponds",
)


def _rebuild(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    rebuilt = [(key, value if key == name else old) for key, old in pairs]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(rebuilt, quote_via=quote), ""))


def _marker(text: str) -> str:
    low = text.lower()
    for marker in MARKERS:
        if marker in low:
            return marker
    return ""


class SqliError(PocPlugin):
    id = "poc.sqli_error"
    name = "SQL injection (error based)"
    description = "Opens a quote in every parameter and reads the database error."
    version = "1.0.0"
    order = 41
    needs = ("crawl",)
    min_budget = 200

    def run(self, ctx: PocContext) -> None:
        confirmed = 0
        for endpoint in ctx.endpoints()[:MAX_ENDPOINTS]:
            if confirmed >= MAX_CONFIRMED:
                return
            if (endpoint.method or "GET").upper() != "GET":
                continue
            if not endpoint.params:
                continue

            base = ctx.http.get(endpoint.url)
            if base is None or base.blocked or base.error:
                continue
            if ctx.is_soft(base):
                continue
            if _marker(base.text):
                continue

            for name in endpoint.params[:MAX_PARAMS]:
                if confirmed >= MAX_CONFIRMED:
                    return
                original = self._value(endpoint.url, name)
                if original is None:
                    continue
                if self._probe(ctx, endpoint, name, original, base):
                    confirmed += 1

    @staticmethod
    def _value(url: str, name: str):
        for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if key == name:
                return value
        return None

    def _probe(self, ctx: PocContext, endpoint, name: str,
               original: str, base) -> bool:
        for opener in OPENERS:
            broken_url = _rebuild(endpoint.url, name, original + opener)
            broken = ctx.http.get(broken_url)
            if broken is None or broken.blocked or broken.error:
                continue

            marker = _marker(broken.text)
            if not marker:
                continue
            if ctx.is_soft(broken):
                continue

            closing_url = ""
            healed = None
            for closer in CLOSERS:
                closing_url = _rebuild(endpoint.url, name, original + closer)
                healed = ctx.http.get(closing_url)
                if healed is not None and not healed.error and not healed.blocked:
                    break

            if healed is not None and _marker(healed.text):
                healed = None

            status = Status.CONFIRMED if healed is not None else Status.LIKELY
            confidence = "high" if healed is not None else "medium"

            evidence = (
                f"=== baseline ===\n{ctx.evidence_block(base, base)}"
                f"\n\n=== {name}={original}{opener} ===\n"
                f"{ctx.evidence_block(broken, broken)}"
            )
            if healed is not None:
                evidence += (f"\n\n=== healed with {closer!r} ===\n"
                             f"{ctx.evidence_block(healed, healed)}")

            ctx.emit(
                title=f"SQL error disclosed by parameter '{name}'",
                severity=Severity.HIGH,
                status=status,
                confidence=confidence,
                category="poc.sqli",
                url=broken_url,
                param=name,
                method="GET",
                evidence=evidence,
                description=(
                    f"Appending {opener!r} to '{name}' makes the backend answer "
                    f"with a database error ({marker!r})."
                    + (" Closing the quote removes the error again, so the value "
                       "reaches the query unquoted and unescaped."
                       if healed is not None else
                       " The error was not cleared by a closing payload, so the "
                       "break is reported as likely.")
                ),
                impact="The parameter is concatenated into a query, so the "
                       "whole table set behind it is readable and writable.",
                remediation="Bind the value with a prepared statement instead of "
                            "concatenating it, and stop echoing raw driver errors.",
                cwe="CWE-89",
                owasp="A03:2021",
                tags=["sqli", "error", name],
            )
            return True
        return False
