"""
Plugin: Cross-site scripting (XSS)
==================================

Covers the three ways XSS actually gets in:

1. **Server-side reflection** - PHP/Node/Python/Java code echoing request data
   into an HTML response without an escaping call.
2. **DOM sinks** - client-side code writing attacker-reachable data into
   ``innerHTML``, ``document.write``, ``insertAdjacentHTML``, jQuery ``.html()``,
   or a framework raw-HTML prop (``dangerouslySetInnerHTML``, ``v-html``,
   ``[innerHTML]``, ``{!! !!}``, ``|safe``).
3. **Unsafe postMessage / DOM clobbering helpers** - ``postMessage`` handlers
   that do not verify ``event.origin`` and code that trusts ``location.hash``.

The report separates *reflection into an escaping context* (low) from
*reflection into a raw HTML/JS sink* (high), so triage is realistic instead of
firing 400 identical highs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from core.plugin_api import Finding, Plugin, ScanContext, Severity

# --------------------------------------------------------------------------- #
# Framing of what "escaping" looks like per stack (used as a negative signal)
# --------------------------------------------------------------------------- #
ESCAPERS = [
    r"htmlspecialchars\s*\(", r"htmlentities\s*\(", r"strip_tags\s*\(",
    r"escapeHtml", r"escapeHTML", r"\bescape\s*\(", r"encodeURIComponent\s*\(",
    r"encodeURI\s*\(", r"DOMPurify\.sanitize", r"sanitize\s*\(",
    r"markupsafe\.escape", r"\bescape\s*\|\s*e\b", r"bleach\.clean",
    r"html\.escape", r"textContent\s*=", r"innerText\s*=", r"\.text\s*\(",
    r"xss\s*\(", r"cgi\.escape", r"StringEscapeUtils\.escapeHtml",
    r"HtmlEncode", r"HtmlEncoder", r"encodeForHTML",
]
ESCAPER_RX = re.compile("|".join(ESCAPERS), re.IGNORECASE)

# --------------------------------------------------------------------------- #
@dataclass
class XssRule:
    key: str
    title: str
    category: str
    severity: Severity
    cwe: str
    owasp: str
    sink: str
    langs: Tuple[str, ...]
    description: str
    impact: str
    remediation: str
    need_source: bool = True
    window: int = 2
    confidence: str = "high"
    negative: Optional[str] = None


SERVER_REFLECTION = [
    XssRule(
        key="xss.php.reflect",
        title="Reflected XSS - request data echoed into HTML (PHP)",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\b(?:echo|print|printf|print_r|var_dump|die|exit)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|<\?=\s*\$_(?:GET|POST|REQUEST)",
        langs=("php",),
        window=2,
        description=(
            "A superglobal from the request is printed straight into the response "
            "with no htmlspecialchars()/htmlentities() wrapper. The browser parses "
            "the attacker's bytes as markup, so a value like "
            "\"<img src=x onerror=...>\" executes in the victim's session."
        ),
        impact=(
            "Session hijacking (cookie theft), account actions performed as the "
            "victim, credential phishing rendered on the real domain, and wormable "
            "stored XSS when the same value is later rendered to other users."
        ),
        remediation=(
            "Escape at output with htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, "
            "'UTF-8'). Escape in the correct context: htmlspecialchars for HTML "
            "bodies/attributes, json_encode for JS, rawurlencode for URL parts. Add "
            "a CSP without 'unsafe-inline' as defence in depth."
        ),
        negative=r"htmlspecialchars|htmlentities|strip_tags|urlencode|json_encode|intval|\(int\)",
    ),
    XssRule(
        key="xss.js.reflect",
        title="Reflected XSS - request data written into the response (Node.js)",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"(?:res\.(?:send|write|end)\s*\(|response\.(?:send|write)\s*\()[^;]*req\.(?:query|body|params|headers)",
        langs=("js",),
        window=2,
        description=(
            "Request data is sent back in an HTTP response without HTML encoding. "
            "If the response is rendered as HTML, injected tags execute."
        ),
        impact="Reflected XSS in the affected endpoint - session theft and CSRF-bypass actions.",
        remediation="Escape with a template engine's auto-escaping (EJS <%= %>, Handlebars {{ }}), or encodeURIComponent for JSON/JS contexts. Never concatenate request data into HTML.",
        negative=r"escapeHtml|encodeURIComponent|DOMPurify|he\.encode|sanitize",
    ),
    XssRule(
        key="xss.python.reflect",
        title="Reflected XSS - request data returned without escaping (Python)",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=(r"(?:HttpResponse\s*\(|return\s+f\"[^\"]*\{request|"
              r"Markup\s*\(|render_template_string\s*\()"),
        langs=("python",),
        window=2,
        description=(
            "Request data is returned as HTML, or marked safe with Markup(), which "
            "disables Jinja2's auto-escaping for that value."
        ),
        impact="Reflected XSS; stored XSS if the value is persisted and re-rendered.",
        remediation="Return data through a template with auto-escaping on (Jinja2 default). Never wrap request data in Markup(). Use jsonify() for JSON responses.",
    ),
    XssRule(
        key="xss.java.reflect",
        title="Reflected XSS - request parameter printed into HTML (Java/JSP)",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"(?:out\.(?:print|println|write)\s*\([^;]*getParameter|<\s*%=\s*request\.getParameter)",
        langs=("java",),
        window=2,
        description="A request parameter is written directly to the response writer in a JSP/servlet.",
        impact="Reflected XSS in the JSP view.",
        remediation="Use <c:out value=\"${param.x}\"/> or fn:escapeXml(), or a view engine with auto-escaping (Thymeleaf th:text).",
        negative=r"escapeHtml|HtmlEncode|Encode\.forHtml|c:out|fn:escapeXml|th:text",
    ),
]

DOM_SINKS = [
    XssRule(
        key="xss.dom.innerHTML",
        title="DOM XSS sink - innerHTML/outerHTML assignment",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)",
        langs=("js",),
        window=3,
        description=(
            "Markup is assigned to innerHTML/outerHTML. Any attacker-reachable value "
            "in that string (location.hash, a query parameter read by JS, a value "
            "from an API) is parsed as HTML and its event handlers execute."
        ),
        impact="DOM-based XSS that never touches the server, so server-side WAFs and escaping never see it.",
        remediation="Use textContent for text, and element creation APIs for structure. For rich text, run DOMPurify.sanitize() with an explicit allow-list before assignment.",
        negative=r"DOMPurify|sanitizeHtml|\.textContent|\.innerText",
    ),
    XssRule(
        key="xss.dom.write",
        title="DOM XSS sink - document.write with dynamic data",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"document\.(?:write|writeln)\s*\(",
        langs=("js",),
        window=2,
        confidence="medium",
        need_source=False,
        description="document.write() parses its argument as HTML. Dynamic content here is an injection point, and it also blocks the parser.",
        impact="DOM XSS; the payload is parsed in the document's own origin.",
        remediation="Build nodes with createElement/append. Use document.write only for static markup, never with variables.",
    ),
    XssRule(
        key="xss.dom.insertAdjacent",
        title="DOM XSS sink - insertAdjacentHTML with dynamic data",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"insertAdjacentHTML\s*\(",
        langs=("js",),
        window=2,
        confidence="medium",
        need_source=False,
        description="insertAdjacentHTML parses its second argument as HTML.",
        impact="DOM XSS when any part of that string is attacker-influenced.",
        remediation="Use insertAdjacentElement/textContent, or sanitise with DOMPurify first.",
        negative=r"DOMPurify|sanitize",
    ),
    XssRule(
        key="xss.dom.jquery",
        title="DOM XSS sink - jQuery html()/append() with dynamic data",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\$\([^)]*\)\.(?:html|append|prepend|after|before|replaceWith)\s*\(|\.(?:html|append|prepend)\s*\(\s*[^\"']",
        langs=("js",),
        window=3,
        description="jQuery's html()/append() family parses strings as HTML (and $(string) can execute scripts).",
        impact="DOM XSS.",
        remediation="Use .text() for untrusted text and build elements with $('<div>').text(v).",
        negative=r"\.text\s*\(|DOMPurify|encodeURIComponent",
    ),
    XssRule(
        key="xss.react.dangerously",
        title="Raw HTML injection - dangerouslySetInnerHTML",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"dangerouslySetInnerHTML",
        langs=("js",),
        window=3,
        confidence="medium",
        need_source=False,
        description=(
            "React's dangerouslySetInnerHTML bypasses its escaping entirely. The "
            "__html value is inserted verbatim."
        ),
        impact="XSS wherever the interpolated value is attacker-controlled.",
        remediation="Sanitise with DOMPurify.sanitize() immediately before use. Prefer rendering structured data with React elements.",
        negative=r"DOMPurify|sanitize",
    ),
    XssRule(
        key="xss.vue.vhtml",
        title="Raw HTML injection - v-html directive",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\bv-html\s*=",
        langs=("js",),
        window=2,
        confidence="medium",
        need_source=False,
        description="v-html writes its expression into innerHTML, bypassing Vue's escaping.",
        impact="XSS if the bound value contains user data.",
        remediation="Use v-text or {{ }} interpolation. If HTML is required, sanitise it on the server and with DOMPurify on the client.",
    ),
    XssRule(
        key="xss.angular.innerhtml",
        title="Raw HTML injection - Angular [innerHTML] binding",
        category="xss",
        severity=Severity.MEDIUM,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\[innerHTML\]\s*=",
        langs=("js",),
        window=2,
        confidence="low",
        need_source=False,
        description=(
            "[innerHTML] is sanitised by Angular's DomSanitizer, but the value is "
            "often wrapped in bypassSecurityTrustHtml(), which removes that "
            "protection."
        ),
        impact="XSS when bypassSecurityTrustHtml is used with user data.",
        remediation="Avoid bypassSecurityTrustHtml on untrusted content. Sanitise server-side too, and keep a strict CSP.",
    ),
    XssRule(
        key="xss.template.raw",
        title="Raw output in template - auto-escaping disabled",
        category="xss",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"\{\{!!.*!!\}\}|\|\s*safe\b|{%\s*autoescape\s+false\s*%}|<%-",
        langs=("php", "python", "js"),
        window=2,
        confidence="medium",
        need_source=False,
        description=(
            "The template renders this value without escaping ({!! !!} in Blade, "
            "|safe in Jinja/Django, <%- in EJS, autoescape off). Any HTML in the "
            "value is executed by the browser."
        ),
        impact="Stored or reflected XSS in every page that renders this template.",
        remediation="Remove |safe / raw output. If HTML must be rendered, sanitise it server-side with an allow-list (bleach, HTMLPurifier) and keep autoescaping on everywhere else.",
    ),
]

MISC = [
    XssRule(
        key="xss.postmessage",
        title="postMessage listener without origin validation",
        category="xss",
        severity=Severity.MEDIUM,
        cwe="CWE-346",
        owasp="A03:2021",
        sink=r"addEventListener\s*\(\s*[\"']message[\"']",
        langs=("js",),
        window=6,
        confidence="medium",
        need_source=False,
        description=(
            "A message listener is registered. If the handler does not compare "
            "event.origin against a trusted value, any framed or opened page can "
            "send it data and drive whatever the handler does (often DOM writes or "
            "navigation)."
        ),
        impact="Cross-origin data injection, DOM XSS via the handler, or privileged actions performed on the victim's behalf.",
        remediation="Validate event.origin against an allow-list as the first statement in the handler, and validate the message shape before using it.",
    ),
    XssRule(
        key="xss.hash.source",
        title="Attacker-controllable DOM source - location.hash/search read",
        category="xss",
        severity=Severity.LOW,
        cwe="CWE-79",
        owasp="A03:2021",
        sink=r"(?:location\.hash|location\.search|document\.referrer|document\.URL)\b",
        langs=("js",),
        window=4,
        confidence="low",
        need_source=False,
        description=(
            "The code reads a URL fragment/query/referrer, which is fully "
            "attacker-controllable. This is only a finding when it later reaches an "
            "HTML sink - reported at low confidence so the data flow can be "
            "checked."
        ),
        impact="If it reaches a sink, reflected DOM XSS.",
        remediation="Treat URL-derived values as untrusted: parse with URLSearchParams, validate against an allow-list, and never pass them to an HTML sink.",
    ),
]

ALL_RULES: List[XssRule] = SERVER_REFLECTION + DOM_SINKS + MISC

LANG_GROUP = {
    "php": {"php"}, "blade": {"php", "php"},
    "javascript": {"js"}, "typescript": {"js"}, "vue": {"js"}, "svelte": {"js"},
    "html": {"js", "php"},
    "python": {"python"}, "jinja": {"python"}, "twig": {"php"},
    "java": {"java"}, "kotlin": {"java"},
}

COMMENT_PREFIXES = ("//", "#", "*", "/*", "--", "<!--")


class XSSScanner(Plugin):
    id = "xss.flows"
    name = "Cross-Site Scripting (XSS)"
    description = ("Reflected, stored and DOM-based XSS: request data reaching HTML "
                   "sinks, raw-HTML framework props, template autoescape bypasses "
                   "and unchecked postMessage handlers.")
    version = "1.2.0"
    category = "xss"
    order = 30
    accepts = ("file", "directory")

    def __init__(self):
        self._rx = []

    def setup(self, ctx: ScanContext):
        self._rx = [
            (r, re.compile(r.sink),
             re.compile(r.negative) if r.negative else None)
            for r in ALL_RULES
        ]

    def run(self, ctx: ScanContext):
        total = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            group = LANG_GROUP.get(sf.language)
            if not group:
                continue
            try:
                lines = sf.lines()
            except OSError:
                continue
            hits = {}
            for idx, raw in enumerate(lines, start=1):
                stripped = raw.strip()
                if not stripped or stripped.startswith(COMMENT_PREFIXES):
                    continue
                for rule, sink_rx, neg_rx in self._rx:
                    if not (set(rule.langs) & group):
                        continue
                    if hits.get(rule.key, 0) >= 40:
                        continue
                    m = sink_rx.search(raw)
                    if not m:
                        continue
                    if neg_rx and neg_rx.search(raw):
                        continue
                    window_text = "\n".join(
                        lines[max(0, idx - 1 - rule.window): idx + rule.window])
                    has_source = self._has_dynamic_source(window_text, sf.language)
                    if rule.need_source and not has_source:
                        continue
                    if ESCAPER_RX.search(raw) and rule.key.startswith("xss.php"):
                        continue

                    severity = rule.severity
                    confidence = rule.confidence
                    if rule.need_source and not has_source:
                        severity = Severity.MEDIUM
                        confidence = "medium"
                    # a pure sink with no visible data flow is informational
                    if not has_source and not rule.need_source:
                        severity = _downgrade(severity)
                        confidence = "low"

                    ctx.report(Finding(
                        title=rule.title,
                        severity=severity,
                        category="xss",
                        file=sf.relpath,
                        line=idx,
                        column=m.start() + 1,
                        evidence=ctx.snippet(sf, idx, span=2),
                        description=rule.description,
                        impact=rule.impact,
                        remediation=rule.remediation,
                        cwe=rule.cwe,
                        owasp=rule.owasp,
                        confidence=confidence,
                        tags=[rule.key, "xss"] + (["user-input"] if has_source else []),
                    ))
                    hits[rule.key] = hits.get(rule.key, 0) + 1
                    total += 1
        ctx.log(f"xss.flows: {total} finding(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    @staticmethod
    def _has_dynamic_source(text: str, lang: str) -> bool:
        dyn = [
            r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)",
            r"\breq(?:uest)?\.(?:query|body|params|headers|cookies)\b",
            r"\brequest\.(?:args|form|json|values|GET|POST|body)\b",
            r"\bgetParameter\s*\(", r"\bRequest\.(?:QueryString|Form|Params)\b",
            r"\bparams\s*\[",
            r"\blocation\.(?:hash|search|href)\b",
            r"\bwindow\.name\b", r"\bdocument\.(?:URL|referrer)\b",
            r"\b(?:this\.)?(?:state|props)\.\w+",
            r"\bvariables?\b", r"\buser(?:Input|Data|Content|Name|Text)\b",
            r"\bmsg\b", r"\bmessage\b", r"\bdata\b", r"\bvalue\b",
            r"\$\{[^}]+\}", r"\\\([^)]+\\\)",
        ]
        return any(re.search(p, text, re.IGNORECASE) for p in dyn)


def _downgrade(s: Severity) -> Severity:
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    i = order.index(s)
    return order[min(i + 1, len(order) - 1)]
