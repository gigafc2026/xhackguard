"""
Plugin: Broken access control & authentication
==============================================

Access control bugs are the #1 item on the OWASP Top 10 because they are logic
bugs: nothing crashes, nothing looks wrong, and they hand over other people's
data. This plugin looks for the structural causes:

* missing authorisation on a state-changing route
* authorisation decided from client-controlled data (``role`` in the body,
  ``X-User-Role`` header, a JWT claim without verification)
* JWT pitfalls: ``none`` algorithm, no signature verification, decode-only,
  long/absent expiry, token in localStorage
* session handling: predictable ids, session fixation, no rotation on login
* mass assignment: request body merged straight into a model
* IDOR-shaped code: object fetched by a request-supplied id with no ownership
  predicate
* weak password policy / no rate limiting on login
* missing CSRF protection on a state-changing form

Each check is deliberately narrow. The value here is pointing a human at the
handful of places where a missing ownership check actually exists.
"""

from __future__ import annotations

import re
from typing import List

from core.plugin_api import Finding, Plugin, ScanContext, Severity


# --------------------------------------------------------------------------- #
# (regex, languages, title, severity, cwe, description, impact, remediation,
#  negative-regex)
# --------------------------------------------------------------------------- #
Checks = List[tuple]

AUTH_CHECKS: Checks = [
    # ---- JWT ---------------------------------------------------------- #
    (r"(?i)jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|algorithms\s*=\s*\[\s*\]|"
     r"options\s*=\s*\{[^}]*['\"]verify_signature['\"]\s*:\s*False)",
     {"python"},
     "JWT decoded without signature verification",
     Severity.CRITICAL, "CWE-347",
     "jwt.decode() is called with signature verification disabled (verify=False / "
     "options={'verify_signature': False}). The token contents are trusted without "
     "any proof they were issued by this server, so a forged token with any user id "
     "or role is accepted.",
     "Complete authentication bypass: an attacker mints a token claiming to be an "
     "administrator and is logged in as them.",
     "Always verify the signature with the correct algorithm and key: "
     "jwt.decode(token, key, algorithms=['RS256'], options={'verify_signature': True}). "
     "Also pin the algorithm to prevent 'none'/HS-RS confusion attacks.",
     r"algorithms\s*=\s*\[",),

    (r"(?i)algorithms?\s*[:=]\s*\[?\s*['\"]none['\"]",
     {"python", "js", "java"},
     "JWT 'none' algorithm accepted",
     Severity.CRITICAL, "CWE-347",
     'The verifier accepts alg=none. An unsigned token ({"alg":"none"} plus an '
     "empty signature) is treated as valid.",
     "Complete authentication bypass with a trivially crafted token.",
     "Never allow 'none'. Pass an explicit allow-list of one algorithm that matches "
     "the key type.",
     None),

    (r"(?i)jwt\.verify\s*\(\s*[\w.]+\s*,\s*['\"]{2}\s*\)|secretOrPublicKey\s*[:=]\s*['\"]['\"]",
     {"js"},
     "JWT signature verification with an empty secret",
     Severity.CRITICAL, "CWE-321",
     "The JWT verification call passes an empty or omitted key. Depending on the "
     "library this either throws (fail-open in some wrappers) or verifies against "
     "an empty secret that anyone can compute.",
     "Authentication bypass or trivial token forgery.",
     "Load the signing key from configuration and fail closed (refuse to start) when "
     "it is missing.",
     None),

    (r"(?i)jsonwebtoken\.decode\s*\(|(?<![\w.])jwt\.decode\s*\(|jwt_decode\s*\(",
     {"js"},
     "JWT decoded instead of verified",
     Severity.HIGH, "CWE-347",
     "jsonwebtoken.decode() only base64-decodes the token; it performs no signature "
     "check. If its output is used to make an authorisation decision, any token the "
     "attacker writes is believed.",
     "Authentication / authorisation bypass when the decoded claims drive the "
     "access decision.",
     "Use jwt.verify(token, key, {algorithms:['RS256']}) for anything that affects "
     "authorisation. Reserve decode() for logging after a successful verify.",
     r"jwt\.verify"),

    (r"(?i)['\"]?(?:jwt|token|auth)[_-]?secret['\"]?\s*[:=]\s*['\"][^'\"]{4,}['\"]",
     {"python", "js", "php", "java", "ruby", "go", "csharp"},
     "Hardcoded JWT signing secret",
     Severity.CRITICAL, "CWE-798",
     "The HMAC key used to sign session tokens is a literal in the source. Anyone "
     "with the code (or a leaked repository, backup or container image) can sign "
     "arbitrary tokens.",
     "Full authentication bypass and privilege escalation: forge a token for any "
     "user, including administrators.",
     "Generate a 256-bit random secret, store it in a secrets manager, rotate it, "
     "and prefer asymmetric RS256/ES256 so the verifier never holds the signing key.",
     None),

    # ---- client-controlled authorisation ------------------------------- #
    (r"(?i)(?:role|is_?admin|is_?superuser|permission|privilege|access_?level)\s*=\s*"
     r"(?:req(?:uest)?\.(?:body|query|params|headers)|request\.(?:POST|GET|form|json|args)|\$_POST|\$_GET|params\[)",
     {"python", "js", "php", "ruby", "java", "csharp", "go"},
     "Privilege decided from client-supplied data",
     Severity.CRITICAL, "CWE-639",
     "The role/admin flag is assigned directly from the request. The client decides "
     "its own privileges, so adding 'role=admin' to a profile update escalates to "
     "administrator.",
     "Horizontal and vertical privilege escalation, i.e. full account takeover of "
     "the application.",
     "Never accept role/privilege from the client. Derive it server-side from the "
     "authenticated identity, and use an allow-list of fields the user may update.",
     r"is_staff|from_db|current_user"),

    (r"(?i)update\s*\(\s*\*\*\s*(?:request|req)\.(?:json|body|form|POST|GET)|"
     r"\.update\s*\(\s*(?:req(?:uest)?\.)?(?:body|json|data)\s*\)|"
     r"\$model->fill\s*\(\s*\$_POST|\.fill\s*\(\s*req\.body",
     {"python", "js", "php", "ruby"},
     "Mass assignment - whole request body written to the model",
     Severity.HIGH, "CWE-915",
     "The entire request body is used to update a database record. Every column the "
     "model exposes becomes writable, including role, is_admin, balance, "
     "verified_email and similar fields the developer never meant to expose.",
     "Privilege escalation and business-logic abuse (self-crediting balances, "
     "bypassing verification).",
     "Use an explicit allow-list of writable fields (serializer fields, DTOs, "
     "strong parameters, $fillable with a matching $guarded).",
     None),

    # ---- authorisation gaps -------------------------------------------- #
    (r"(?i)@app\.(?:route|get|post|put|delete)\([^)]*\)\s*\n",
     {"python"},
     "Route decorator directly above handler - verify authentication is enforced",
     Severity.INFO, "CWE-306",
     "A Flask/FastAPI route is declared. There is no authentication decorator on the "
     "line, so confirm the handler either enforces a session check internally or is "
     "intentionally public.",
     "Unauthenticated access to functionality intended for logged-in users.",
     "Apply a global authentication middleware or a per-route decorator "
     "(@login_required, Depends(get_current_user)) and make public routes an "
     "explicit opt-out.",
     r"(?:login_required|requires_auth|Depends\(|@auth|authenticated)"),

    (r"(?i)TemplateView\.as_view\s*\(\s*\)|@login_not_required|permission_classes\s*=\s*\[\s*\]|"
     r"@permission_classes\(\s*\[\s*AllowAny\s*\]\s*\)",
     {"python"},
     "Access control explicitly disabled on a view",
     Severity.MEDIUM, "CWE-306",
     "A Django/DRF view allows anonymous access (permission_classes empty or "
     "AllowAny). Verify this view is meant to be public and returns no per-user "
     "data.",
     "Unauthenticated users reach the endpoint; if it touches user data this is "
     "data disclosure or modification.",
     "Set the default permission class to IsAuthenticated and opt individual public "
     "endpoints in, rather than the reverse.",
     r"(?:IsAuthenticated|IsAdminUser|has_permission)"),

    (r"(?i)(?:find|get|filter|select)\w*\s*\(\s*[^)]*(?:id|uuid|pk)\s*=\s*(?:request\.|req\.|\$_GET|\$_POST|params\[)",
     {"python", "js", "php", "ruby"},
     "Object fetched by request id with no ownership predicate (IDOR shape)",
     Severity.HIGH, "CWE-639",
     "A record is loaded using an identifier taken from the request, and the query "
     "has no condition tying the record to the current user. Any authenticated user "
     "can read or modify another user's object by changing the id.",
     "Horizontal privilege escalation: read/modify/delete other users' records "
     "(orders, invoices, messages, profile data, documents).",
     "Add an ownership predicate to the query (filter(..., user=request.user)) and "
     "return 404 rather than 403 so object existence is not disclosed. Do not rely "
     "on the UI to hide ids.",
     r"(?:user|owner|account|tenant|org|workspace|company)\s*=\s*(?:request|req|current_user|g\.user|auth)\w*"),

    # ---- session handling ---------------------------------------------- #
    (r"(?i)localStorage\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|session)",
     {"js"},
     "Session token stored in localStorage",
     Severity.MEDIUM, "CWE-922",
     "The auth token is persisted in localStorage, which is readable by any "
     "JavaScript running in the origin - so a single XSS (or a compromised npm "
     "dependency) exfiltrates it, and it survives tab close.",
     "Token theft leading to full account takeover, made worse because the token "
     "cannot be invalidated per-tab.",
     "Store session state in an HttpOnly; Secure; SameSite cookie so JavaScript "
     "cannot read it, and add CSRF protection for state-changing requests.",
     None),

    (r"(?i)(?:session|sid|sessid)\s*[:=]\s*(?:md5|sha1|rand|mt_rand|uniqid|time\(\)|Date\.now\(\))",
     {"php", "python", "js", "ruby"},
     "Predictable session identifier generation",
     Severity.HIGH, "CWE-330",
     "Session ids are generated from a weak source (md5 of time, rand, uniqid). "
     "Given a few samples the sequence is reconstructable and another user's session "
     "can be guessed.",
     "Session hijacking and account takeover without any password.",
     "Use the platform's CSPRNG-backed session API (secrets.token_urlsafe(32), "
     "crypto.randomBytes(32), session_start() with session.sid_entropy 256).",
     None),

    (r"(?i)session\s*\[\s*['\"]user_id['\"]\s*\]\s*=\s*(?:request|req|\$_)",
     {"python", "php"},
     "Session established from an unvalidated request value",
     Severity.HIGH, "CWE-384",
     "The session's user id is set from request data rather than from a verified "
     "login result, which enables session fixation: the attacker sets the value, "
     "the victim logs in, and the attacker inherits the session.",
     "Account takeover via session fixation.",
     "Regenerate the session id on login, and only ever set the identity from the "
     "output of a successful credential check.",
     None),

    # ---- CSRF ---------------------------------------------------------- #
    (r"(?i)@app\.(?:post|put|delete|patch)|app\.(?:post|put|delete|patch)\s*\(|<form[^>]+method\s*=\s*[\"']post",
     {"python", "js", "php", "html"},
     "State-changing endpoint - verify CSRF protection",
     Severity.LOW, "CWE-352",
     "A state-changing route or form is defined. If it authenticates via a cookie "
     "and has no CSRF token / SameSite protection, another site can trigger it while "
     "the victim is logged in.",
     "Cross-site request forgery: performing actions as the victim (change email, "
     "transfer funds, delete data) without their knowledge.",
     "Require a per-session CSRF token on all cookie-authenticated state-changing "
     "requests (Flask-WTF, Django middleware, csurf/next-csrf), and set "
     "SameSite=Lax on session cookies.",
     r"(?:csrf|_token|X-CSRF|@csrf|verify_csrf)"),

    # ---- login hardening ----------------------------------------------- #
    (r"(?i)(?:def|function|public\s+\w+|private\s+\w+)\s+(?:login|signin|authenticate|doLogin|check_?password)",
     {"python", "js", "php", "java", "ruby", "csharp"},
     "Login handler - verify rate limiting and timing-safe comparison",
     Severity.INFO, "CWE-307",
     "This is an authentication handler. Confirm it has rate limiting / lockout and "
     "that it compares password hashes with a constant-time function and a slow KDF "
     "(bcrypt/Argon2id), and that it does not reveal whether the username exists.",
     "Unlimited password guessing, user enumeration, and account lockout as a DoS.",
     "Add per-account and per-IP rate limiting with exponential backoff, compare "
     "with hmac.compare_digest, use Argon2id, and return one generic error message.",
     r"(?:rate_limit|throttl|limiter|attempts|captcha)"),
]


SKIP_EXT = {".md", ".txt", ".rst", ".csv", ".log", ".map"}


class AccessControlScanner(Plugin):
    id = "authz.access"
    name = "Broken Access Control & Auth"
    description = ("Missing authorisation, IDOR shapes, JWT pitfalls, mass "
                   "assignment, client-controlled roles, session fixation, CSRF "
                   "and login hardening.")
    version = "1.1.0"
    category = "authz"
    order = 25
    accepts = ("file", "directory")

    def __init__(self):
        self._compiled = []
        self._lookahead_rx = None

    def setup(self, ctx: ScanContext):
        # compile once per scan, not once per line
        self._compiled = [
            (re.compile(p), langs, title, sev, cwe, desc, impact, fix,
             re.compile(negative) if negative else None)
            for p, langs, title, sev, cwe, desc, impact, fix, negative in AUTH_CHECKS
        ]
        self._lookahead_rx = re.compile(
            r"(?:login_required|requires_auth|Depends\(|@auth|authenticated)", re.I)

    def run(self, ctx: ScanContext):
        total = 0
        compiled = getattr(self, "_compiled", None) or []
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if sf.ext in SKIP_EXT:
                continue
            lang = sf.language
            if not lang:
                continue
            applicable = [row for row in compiled if not row[1] or lang in row[1]]
            if not applicable:
                continue
            try:
                lines = sf.lines()
            except OSError:
                continue
            per_check = {}
            for idx, raw in enumerate(lines, start=1):
                stripped = raw.strip()
                if not stripped or stripped.startswith(("#", "//", "*", "<!--")):
                    continue
                for (rx, langs, title, sev, cwe, desc, impact, fix,
                     neg_rx) in applicable:
                    if per_check.get(title, 0) >= 12:
                        continue
                    m = rx.search(raw)
                    if not m:
                        continue
                    # multi-line forms (route decorator above handler)
                    if title.startswith("Route decorator"):
                        lookahead = "\n".join(lines[idx: idx + 3])
                        if self._lookahead_rx.search(lookahead):
                            continue
                    if neg_rx and neg_rx.search(raw):
                        continue
                    # the "object fetched by id" check is only interesting when the
                    # same statement has no ownership predicate
                    if "IDOR" in title:
                        continue  # handled separately below

                    ctx.report(Finding(
                        title=title,
                        severity=sev,
                        category="access-control",
                        file=sf.relpath,
                        line=idx,
                        column=m.start() + 1,
                        evidence=ctx.snippet(sf, idx, span=2),
                        description=desc,
                        impact=impact,
                        remediation=fix,
                        cwe=cwe,
                        owasp="A01:2021",
                        confidence="high" if sev in (Severity.CRITICAL, Severity.HIGH) else "medium",
                        tags=["authz", title.split(" - ")[0].lower().replace(" ", "-")],
                    ))
                    per_check[title] = per_check.get(title, 0) + 1
                    total += 1

            total += self._idor_check(ctx, sf, lines)
        ctx.log(f"authz.access: {total} finding(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    def _idor_check(self, ctx: ScanContext, sf, lines) -> int:
        """
        Report the IDOR shape only when a request-supplied id is used to fetch an
        object and the *statement* carries no ownership predicate.
        """
        fetch_rx = re.compile(
            r"(?i)(?:\.filter|\.get|\.findOne|\.findById|\.findUnique|\.where|\.first|\.get_or_404|"
            r"\.objects\.get|\.single|Select|->find)\s*\(")
        id_args = re.compile(
            r"(?i)(?:\bid\b|\buuid\b|\bpk\b)[\"']?\s*[:=]?\s*(?:request\.|req\.|params|\$_GET|\$_POST|event\.pathParameters)")
        owner_rx = re.compile(
            r"(?i)(?:user|owner|account|tenant|org|workspace|company|customer|created_by)\s*=\s*"
            r"(?:request|req|current_user|g\.user|auth|session|ctx\.state)")
        # Weaker but important signal: the scope is expressed inside the query
        # (e.g. "WHERE id = %s AND owner = %s") or through a session identity.
        # Any of these means a human already thought about the ownership
        # boundary, so the shape check must not claim a defect.
        scoped_rx = re.compile(
            r"(?i)(?:\bowner\b|\btenant\b|\bcurrent_user\b|\blogged_in\b|"
            r"\bsession\s*\[|\bsession\.get\b|\brequest\.user\b|\bg\.user\b|"
            r"\buser_id\b|\baccount_id\b|\bworkspace_id\b|\bcreated_by\b|"
            r"\bAND\s+\w*\.?\s*(?:user|owner|tenant|account)\w*\s*=|"
            r"@login_required|\bIsAuthenticated\b|\bhas_permission\b)")
        request_id_rx = re.compile(
            r"(?i)(?:request\.(?:args|GET|POST|json|form)\.get\(\s*['\"](?:id|uuid)['\"]|"
            r"req\.(?:params|query|body)\.(?:id|uuid)|params\[['\"](?:id|uuid)|\$_GET\[['\"](?:id|uuid))")

        found = 0
        for idx, raw in enumerate(lines, start=1):
            if not request_id_rx.search(raw):
                continue
            if owner_rx.search(raw):
                continue
            # only interesting when an actual object lookup happens nearby:
            # a bare "id = request.args.get('id')" assignment is just input parsing
            window = "\n".join(lines[max(0, idx - 4): idx + 4])
            if not fetch_rx.search(window):
                continue
            # a query that also names the owner / session identity is already
            # scoped correctly - do not claim a defect
            if owner_rx.search(window) or scoped_rx.search(window):
                continue
            # the handler being authenticate-decorated is also enough
            upper = "\n".join(lines[max(0, idx - 20): idx])
            if scoped_rx.search(upper):
                continue
            m = request_id_rx.search(raw)
            ctx.report(Finding(
                title="IDOR shape - object loaded by request id without an ownership check",
                severity=Severity.HIGH,
                category="access-control",
                file=sf.relpath,
                line=idx,
                column=(m.start() + 1) if m else 0,
                evidence=ctx.snippet(sf, idx, span=4),
                description=(
                    "An identifier is taken from the request and used to look up an "
                    "object, and neither this statement nor the surrounding two lines "
                    "constrain the query to the caller's own records. Whether this is "
                    "exploitable depends on whether the identifier is guessable or "
                    "leaked - confirm by requesting another account's id with two "
                    "test accounts."
                ),
                impact=(
                    "If the id is enumerable or obtainable (a sequential integer, an "
                    "id returned in a listing or shared link), any authenticated user "
                    "can read, modify or delete other users' records. That is a "
                    "cross-tenant data breach."
                ),
                remediation=(
                    "Scope every lookup to the authenticated principal: "
                    "Model.objects.filter(pk=obj_id, owner=request.user). Return 404 "
                    "when the object exists but is not owned. Never trust an id from "
                    "the client as proof of access."
                ),
                cwe="CWE-639",
                owasp="A01:2021",
                confidence="medium",
                tags=["idor", "authz", "bola"],
            ))
            found += 1
            if found >= 6:
                break
        return found
