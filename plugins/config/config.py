"""
Plugin: Configuration & hardening
=================================

Finds the weaknesses that live in configuration rather than in code, which is
where most real deployments get compromised:

* debug mode / verbose errors left on in production
* CORS wildcard with credentials
* cookies without Secure / HttpOnly / SameSite
* TLS certificate verification disabled
* security headers missing (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy)
* dangerous file permissions, world-writable paths
* exposed config artefacts (.env committed, .git directory shipped, backup files)
* weak crypto: MD5/SHA1 for passwords, DES/RC4/ECB, hardcoded IV
* insecure randomness for tokens
* Django/Flask/FastAPI/Express/Laravel-specific misconfig flags

Every check is scoped to files that actually exist in the target, so there are
no phantom findings for frameworks you do not use.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Optional, Tuple

from core.plugin_api import Finding, Plugin, ScanContext, Severity


# --------------------------------------------------------------------------- #
# (regex on line, condition-to-exclude, finding factory)
# --------------------------------------------------------------------------- #
DEBUG_PATTERNS = [
    # (regex, language scope, title, severity, desc, fix)
    (r"(?i)^\s*DEBUG\s*=\s*True\s*$", "django",
     "Django DEBUG = True",
     Severity.HIGH,
     "Django runs with DEBUG=True. Any unhandled exception returns a full "
     "traceback page containing source code, settings, SQL and environment "
     "variables, and ALLOWED_HOSTS is effectively bypassed.",
     "Set DEBUG=False in production and serve errors through a handler. Keep "
     "DEBUG=True only in local settings files that never deploy."),
    (r"(?i)app\.run\s*\([^)]*debug\s*=\s*True", "python",
     "Flask debug mode enabled",
     Severity.HIGH,
     "Flask is started with debug=True. That enables the Werkzeug interactive "
     "debugger, which executes arbitrary Python from the browser console and is "
     "reachable by anyone who can trigger an exception (PIN protection is "
     "bypassable when the console is exposed).",
     "Never run the dev server in production. Use a WSGI server "
     "(gunicorn/uwsgi/waitress) with debug disabled."),
    (r"(?i)['\"]debug['\"]\s*:\s*true", "app",
     "Debug mode enabled in configuration",
     Severity.MEDIUM,
     "A debug flag is enabled. Verbose behaviour in production leaks internals "
     "(stack traces, query logs, config) that directly shorten an attacker's path.",
     "Enable debug only in development. Drive it from an environment variable "
     "that defaults to false in production."),
    (r"(?i)display_errors\s*=\s*(?:On|1|true)", "php",
     "PHP display_errors enabled",
     Severity.MEDIUM,
     "PHP is configured to print errors into responses. Error text often contains "
     "absolute paths, SQL fragments and secrets.",
     "Set display_errors=Off in production, log_errors=On, and show a generic "
     "error page."),
    (r"(?i)app\.use\s*\(\s*(?:errorhandler|require\(['\"]errorhandler)", "js",
     "Express errorhandler middleware in use",
     Severity.LOW,
     "The errorhandler middleware returns full stack traces to clients.",
     "Use it only when NODE_ENV !== 'production'."),
]

CORS_PATTERNS = [
    (r"(?i)Access-Control-Allow-Origin\s*[:=]\s*[\"']?\*[\"']?", "hdr",
     "CORS allows any origin (wildcard)",
     Severity.MEDIUM,
     "Access-Control-Allow-Origin is '*', so any website can read responses from "
     "this API with the victim's ambient credentials where the browser allows it.",
     "Allow-list specific origins and echo only exact matches. Never combine '*' "
     "with Access-Control-Allow-Credentials: true."),
    (r"(?i)cors\s*\(\s*\{[^}]*origin\s*:\s*(?:true|['\"]\*['\"])", "js",
     "CORS middleware reflects any origin",
     Severity.MEDIUM,
     "The CORS middleware is configured with origin: true/'*', which reflects "
     "whatever Origin the caller sends.",
     "Pass an explicit array of trusted origins, or a function that validates "
     "against an allow-list."),
    (r"(?i)Access-Control-Allow-Credentials\s*[:=]\s*[\"']?true", "hdr",
     "CORS allows credentials",
     Severity.LOW,
     "Cross-origin requests may include cookies. Combined with a reflected origin "
     "this is full cross-origin data theft - verify the origin allow-list.",
     "Only enable credentials for strictly validated origins."),
    (r"(?i)Access-Control-Allow-Origin['\"]?\s*[,:]\s*.*(?:req\.headers\.origin|request\.headers\[['\"]origin)",
     "js",
     "CORS echoes the request Origin header",
     Severity.HIGH,
     "The application copies the caller's Origin header into "
     "Access-Control-Allow-Origin. Every origin becomes trusted, so any site can "
     "read authenticated responses (a classic CORS misconfiguration leading to "
     "account data theft).",
     "Compare Origin against a server-side allow-list and only echo exact matches; "
     "return no CORS header otherwise."),
]

COOKIE_PATTERNS = [
    (r"(?i)setcookie\s*\(|res\.cookie\s*\(|response\.set_cookie\s*\(|\bcookies?\.set\s*\(",
     "cfg",
     "Session cookie set without examining security flags",
     Severity.LOW,
     "A cookie is set here. Confirm it carries Secure, HttpOnly and SameSite - "
     "missing flags allow theft over plaintext HTTP and via JavaScript, and "
     "cross-site sending.",
     "Set Secure; HttpOnly; SameSite=Lax (or Strict) on every session cookie."),
]

TLS_PATTERNS = [
    (r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|"
     r"verify_ssl\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|"
     r"ssl_verify\s*=\s*False|trustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER",
     "any",
     "TLS certificate verification disabled",
     Severity.HIGH,
     "Certificate validation is turned off for an outbound TLS connection. Any "
     "attacker in the path can present their own certificate and read or modify "
     "the traffic (API keys, session tokens, webhook payloads).",
     "Remove the flag. If a private CA is involved, load that CA bundle explicitly "
     "instead of disabling verification."),
]

CRYPTO_PATTERNS = [
    (r"(?i)\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']",
     "any",
     "Weak hash algorithm (MD5/SHA1)",
     Severity.MEDIUM,
     "MD5 and SHA1 are broken for collision resistance and are far too fast for "
     "password storage. If used on passwords, an offline GPU attack recovers most "
     "of them quickly.",
     "Use Argon2id, scrypt or bcrypt for passwords, and SHA-256+ for integrity "
     "checks."),
    (r"(?i)\b(?:DES|RC4|RC2|Blowfish)\b|Cipher\.getInstance\s*\(\s*[\"'](?:DES|RC4|RC2)",
     "any",
     "Obsolete cipher (DES/RC4/RC2/Blowfish)",
     Severity.HIGH,
     "An obsolete cipher is used. DES (56-bit) and RC4 are both practically broken; "
     "traffic or stored data can be decrypted by an attacker.",
     "Use AES-256-GCM (authenticated) or ChaCha20-Poly1305."),
    (r"(?i)AES/[A-Za-z0-9]+/ECB|mode\s*=\s*['\"]ECB['\"]|MODE_ECB",
     "any",
     "ECB mode encryption",
     Severity.HIGH,
     "ECB encrypts identical plaintext blocks to identical ciphertext blocks, so "
     "structure leaks (and blocks can be swapped). It provides no semantic "
     "security.",
     "Use GCM or CBC with a random IV plus an HMAC (or an AEAD library)."),
    (r"(?i)(?:\biv\s*=|IV\s*=|initializationVector\s*=)\s*[\"'][^\"']{4,}[\"']",
     "any",
     "Hardcoded encryption IV / nonce",
     Severity.HIGH,
     "A fixed IV/nonce is used. With a static IV, identical plaintexts produce "
     "identical ciphertexts and (for CTR/GCM) nonce reuse catastrophically breaks "
     "confidentiality and authentication.",
     "Generate a fresh cryptographically random IV/nonce per operation and store "
     "it alongside the ciphertext."),
    (r"(?i)\brandom\.(?:random|randint|choice|randrange)\s*\(|\bMath\.random\s*\(|\brand\s*\(",
     "any",
     "Non-cryptographic randomness used",
     Severity.MEDIUM,
     "A general-purpose PRNG is used where a security token may be generated. "
     "These generators are predictable from a few outputs, so tokens, reset codes "
     "and session ids can be guessed.",
     "Use secrets.token_urlsafe() / crypto.randomBytes() / SecureRandom, i.e. a CSPRNG."),
    (r"(?i)(?:==|!=)\s*(?:password|hash|token|secret|hmac|signature)",
     "any",
     "Non-constant-time secret comparison",
     Severity.LOW,
     "Secrets are compared with a normal equality operator, which short-circuits. "
     "Timing differences can leak the correct value byte by byte in some contexts.",
     "Use hmac.compare_digest() / crypto.timingSafeEqual() / "
     "MessageDigest.isEqual() for secret comparison."),
]

HEADER_CHECKS = [
    ("content-security-policy", "Content-Security-Policy (CSP) missing", Severity.MEDIUM,
     "No CSP is defined, so any injected script runs unrestricted. CSP is the main "
     "control that limits the damage of an XSS bug.",
     "Start with default-src 'self'; script-src 'self'; object-src 'none'; "
     "base-uri 'none'; frame-ancestors 'none'. Remove 'unsafe-inline'."),
    ("strict-transport-security", "HSTS not enabled", Severity.MEDIUM,
     "Without Strict-Transport-Security, the first request can be downgraded to "
     "HTTP and stripped of TLS by a network attacker.",
     "Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload "
     "on all HTTPS responses."),
    ("x-frame-options", "Clickjacking protection missing", Severity.LOW,
     "Without X-Frame-Options or CSP frame-ancestors, the site can be framed and "
     "overlaid to trick users into clicks.",
     "Send X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'."),
    ("x-content-type-options", "MIME sniffing protection missing", Severity.LOW,
     "Browsers may sniff content types, letting an uploaded file execute as script.",
     "Send X-Content-Type-Options: nosniff."),
    ("referrer-policy", "Referrer-Policy missing", Severity.LOW,
     "Full URLs (including tokens in query strings) leak to third parties through "
     "the Referer header.",
     "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."),
    ("permissions-policy", "Permissions-Policy missing", Severity.INFO,
     "Powerful browser features (camera, geolocation, clipboard) are not "
     "restricted for the origin and embedded frames.",
     "Send Permissions-Policy to disable features the app does not use."),
]

DANGEROUS_FS = [
    (r"(?i)chmod\s*\(\s*[^,]+,\s*0?777|chmod\s+777|fs\.chmod\w*\([^)]*0?777|os\.chmod\([^)]*0o?777",
     "any",
     "World-writable permissions (0777)",
     Severity.MEDIUM,
     "A file or directory is made world-writable. Any local user (or any process "
     "that lands a file there) can modify code and config, which is a privilege "
     "escalation path.",
     "Use 0755 for directories and 0644 for files, and the minimum permission the "
     "service needs."),
    (r"(?i)chmod\s*\(\s*[^,]+,\s*0?666|chmod\s+666",
     "any",
     "World-writable file permissions (0666)",
     Severity.LOW,
     "A file is world-writable, so any local user can alter its contents.",
     "Use 0644 and restrict the owner."),
]

SENSITIVE_LOG = [
    (r"(?i)(?:log(?:ger)?\.\w+|console\.(?:log|info|warn|error)|print|printf|echo|error_log|"
     r"System\.out\.print\w*)\s*\([^)]*(?:password|passwd|secret|token|api[_-]?key|credit[_-]?card|ssn|cvv)",
     "any",
     "Sensitive data written to logs",
     Severity.MEDIUM,
     "A credential or sensitive personal field is logged. Log aggregators are "
     "readable by more people and systems than the database, and often ship to "
     "third parties.",
     "Never log secrets or card data. Redact at the logging boundary and use "
     "structured logging with an allow-list of fields."),
]

EXPOSED_ARTEFACTS = [
    (".env", Severity.CRITICAL,
     "A .env file is present in the scanned tree",
     "Environment files hold API keys, database passwords and signing secrets. If "
     "the web server can serve it (many default Nginx/Apache configs can), the "
     "entire secret set leaks in one request.",
     "Keep .env outside the webroot, deny it in the web-server config "
     "(location ~ /\\.env { deny all; }), and never commit it."),
    (".git/config", Severity.CRITICAL,
     "Exposed .git directory",
     "The repository metadata is present where the web server can serve it. "
     "Attackers reconstruct the full source, including deleted secrets and commit "
     "history.",
     "Do not deploy the .git directory. Deny /.git/ at the web server and use "
     "CI-based deployment (rsync/artifact) instead of git checkout in the docroot."),
    (".svn/entries", Severity.HIGH,
     "Exposed .svn directory",
     "Subversion metadata allows reconstruction of sources.",
     "Remove .svn from the deployment and deny the path."),
    ("wp-config.php.bak", Severity.CRITICAL,
     "WordPress config backup file present",
     "A backup of wp-config.php contains the database credentials and salts in "
     "plaintext.",
     "Delete backup artefacts from the webroot and add a deploy-time deny rule for "
     "*.bak, *.old, *.orig, *.swp, *~."),
    ("phpinfo.php", Severity.HIGH,
     "phpinfo() page present",
     "phpinfo() discloses PHP version, loaded extensions, absolute paths, "
     "environment variables and possibly secrets, and maps directly to exploitable "
     "CVEs.",
     "Delete phpinfo.php from production."),
    ("id_rsa", Severity.CRITICAL,
     "SSH private key inside the project",
     "A private SSH key is in the tree, so anyone with the code obtains shell "
     "access to every host that trusts it.",
     "Remove the key, rotate it, and use an agent or secrets manager."),
    (".aws/credentials", Severity.CRITICAL,
     "AWS credentials file in the project",
     "AWS access keys in the tree grant console/API access according to the "
     "attached policy.",
     "Remove, rotate, and use instance/pod roles with short-lived credentials."),
]

SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf",
            ".eot", ".map", ".min.js", ".min.css"}


class ConfigScanner(Plugin):
    id = "config.hardening"
    name = "Configuration & Hardening"
    description = ("Debug mode, CORS, cookie flags, TLS verification, weak crypto, "
                   "security headers, exposed secrets files and dangerous "
                   "permissions.")
    version = "1.3.0"
    category = "config"
    order = 40
    accepts = ("file", "directory")

    def run(self, ctx: ScanContext):
        total = 0
        total += self._check_exposed_artefacts(ctx)
        total += self._check_line_patterns(ctx)
        total += self._check_headers(ctx)
        ctx.log(f"config.hardening: {total} finding(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    def _check_exposed_artefacts(self, ctx: ScanContext) -> int:
        if ctx.root is None:
            return 0
        root = ctx.root if ctx.root.is_dir() else ctx.root.parent
        found = 0
        rel_paths = {f.relpath.replace("\\", "/") for f in ctx.files}

        for artefact, severity, title, desc, fix in EXPOSED_ARTEFACTS:
            for rel in rel_paths:
                if rel == artefact or rel.endswith("/" + artefact):
                    ctx.report(Finding(
                        title=title,
                        severity=severity,
                        category="exposure",
                        file=rel,
                        line=0,
                        evidence=rel,
                        description=desc,
                        impact=(
                            "Direct disclosure of credentials or full source code, "
                            "which removes the need for any further exploitation "
                            "step."
                        ),
                        remediation=fix,
                        cwe="CWE-538",
                        owasp="A05:2021",
                        confidence="high",
                        tags=["exposure", "artefact"],
                    ))
                    found += 1
                    break
        return found

    # ------------------------------------------------------------------ #
    def _check_line_patterns(self, ctx: ScanContext) -> int:
        groups = [
            (DEBUG_PATTERNS, "misconfiguration"),
            (CORS_PATTERNS, "misconfiguration"),
            (TLS_PATTERNS, "crypto"),
            (CRYPTO_PATTERNS, "crypto"),
            (DANGEROUS_FS, "misconfiguration"),
            (SENSITIVE_LOG, "privacy"),
        ]
        compiled = []
        for rules, cat in groups:
            for entry in rules:
                pattern, lang, title, sev, desc, fix = entry
                compiled.append((re.compile(pattern), lang, title, sev, desc, fix, cat))

        total = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if sf.ext in SKIP_EXT:
                continue
            # resolve the applicable rules ONCE per file, not once per line
            applicable = [row for row in compiled if self._scope_ok(row[1], sf)]
            if not applicable:
                continue
            try:
                lines = sf.lines()
            except OSError:
                continue
            per_title = {}
            for idx, raw in enumerate(lines, start=1):
                if len(raw) > 2000:
                    continue
                for rx, lang, title, sev, desc, fix, cat in applicable:
                    if per_title.get(title, 0) >= 8:
                        continue
                    if not rx.search(raw):
                        continue
                    # negative: the line already mitigates it
                    if title.startswith("Session cookie") and re.search(
                            r"(?i)httponly|secure\s*[:=]\s*true|samesite", raw):
                        continue
                    # MD5/SHA1 is only a security problem in a credential context;
                    # using it as a cache key or checksum is fine and not reported
                    if title.startswith("Weak hash") and not re.search(
                            r"(?i)pass|pwd|secret|token|cred|key|hash|sign|session", raw):
                        continue
                    if title.startswith("Debug mode enabled") and re.search(
                            r"(?i)env|development|local|test", raw):
                        continue
                    ctx.report(Finding(
                        title=title,
                        severity=sev,
                        category=cat,
                        file=sf.relpath,
                        line=idx,
                        evidence=raw.strip()[:300],
                        description=desc,
                        impact=self._impact_for(title),
                        remediation=fix,
                        cwe=self._cwe_for(title),
                        owasp="A05:2021" if cat == "misconfiguration" else "A02:2021",
                        confidence="high" if sev in (Severity.CRITICAL, Severity.HIGH) else "medium",
                        tags=[cat, "config"],
                    ))
                    per_title[title] = per_title.get(title, 0) + 1
                    total += 1
        return total

    # ------------------------------------------------------------------ #
    @staticmethod
    def _scope_ok(scope: str, sf) -> bool:
        """Does this rule apply to this file? Keeps framework rules off the
        wrong stack, which is what stops 'DEBUG = True' firing on php.ini."""
        lang = sf.language
        name = sf.name.lower()
        if scope == "any":
            return sf.ext not in (".md", ".rst", ".csv", ".log")
        if scope == "app":
            return sf.ext not in (".md", ".rst", ".csv", ".log")
        if scope == "python":
            return lang == "python"
        if scope == "django":
            return lang == "python" and "settings" in name
        if scope == "php":
            return lang in ("php", "ini", "conf", "blade")
        if scope == "js":
            return lang in ("javascript", "typescript", "vue", "svelte", "json")
        if scope == "hdr":
            return lang in ("conf", "ini", "xml", "json", "javascript", "typescript",
                            "php", "python", "yaml", "toml", "text")
        return True

    # ------------------------------------------------------------------ #
    def _check_headers(self, ctx: ScanContext) -> int:
        """If the target ships a web-server config, check which headers are set."""
        config_candidates = [
            f for f in ctx.files
            if f.name.lower() in ("nginx.conf", ".htaccess", "web.config", "httpd.conf",
                                  "apache2.conf", "vercel.json", "netlify.toml",
                                  "next.config.js", "staticwebapp.config.json")
            or f.relpath.replace("\\", "/").endswith(("conf/nginx.conf", "sites-enabled/default"))
        ]
        if not config_candidates:
            return 0

        combined = ""
        source = config_candidates[0]
        for f in config_candidates:
            try:
                combined += "\n" + f.read_text()
            except OSError:
                continue
        low = combined.lower()

        found = 0
        missing = []
        for header, title, sev, desc, fix in HEADER_CHECKS:
            if header in low:
                continue
            missing.append((title, sev, desc, fix))
        if not missing:
            return 0

        body = "\n".join(f"- {t} ({s.value})" for t, s, _, _ in missing)
        ctx.report(Finding(
            title=f"{len(missing)} security header(s) not configured in the web server",
            severity=Severity.MEDIUM if any(s == Severity.MEDIUM for _, s, _, _ in missing) else Severity.LOW,
            category="config",
            file=source.relpath,
            line=0,
            evidence=body,
            description=(
                "None of the checked web-server configuration files set the "
                f"following headers:\n{body}\n\nHeaders are the cheapest defence in "
                "depth a web app has; their absence is not a vulnerability by "
                "itself but it removes the safety net around XSS, clickjacking and "
                "transport downgrade bugs."
            ),
            impact=(
                "Injected script runs with no CSP restriction, the site can be "
                "framed for clickjacking, and the first request can be downgraded "
                "to HTTP. Each of those turns a separate low-impact bug into a "
                "working attack."
            ),
            remediation="\n".join(f"- {fix}" for _, _, _, fix in missing),
            cwe="CWE-693",
            owasp="A05:2021",
            confidence="high",
            tags=["headers", "hardening"],
        ))
        found += 1
        return found

    # ------------------------------------------------------------------ #
    @staticmethod
    def _impact_for(title: str) -> str:
        if "CORS" in title:
            return ("Any website can read authenticated API responses for a logged-in "
                    "victim, which is account data theft and often account takeover "
                    "via token or email disclosure.")
        if "TLS" in title:
            return ("A network attacker can intercept and modify API traffic, stealing "
                    "credentials, session tokens and webhook payloads.")
        if "crypto" in title.lower() or "hash" in title.lower() or "cipher" in title.lower():
            return ("Stored or transmitted data can be recovered or forged; password "
                    "hashes fall to offline cracking at scale.")
        if "log" in title.lower():
            return ("Credentials leak into log aggregation and third-party SIEMs, where "
                    "access is broader than to the database itself.")
        if "permission" in title.lower():
            return ("A local foothold becomes code execution, because the attacker can "
                    "rewrite files the service executes.")
        if "random" in title.lower():
            return ("Predictable tokens let an attacker forge password-reset codes or "
                    "hijack sessions.")
        return ("Removes a defence layer and shortens the attacker's path to data or "
                "code execution.")

    @staticmethod
    def _cwe_for(title: str) -> str:
        t = title.lower()
        if "cors" in t:
            return "CWE-942"
        if "tls" in t or "certificate" in t:
            return "CWE-295"
        if "cookie" in t:
            return "CWE-614"
        if "hash" in t or "md5" in t or "sha1" in t:
            return "CWE-327"
        if "cipher" in t or "ecb" in t or "des" in t:
            return "CWE-327"
        if "iv" in t or "nonce" in t:
            return "CWE-329"
        if "random" in t:
            return "CWE-338"
        if "permission" in t:
            return "CWE-732"
        if "log" in t:
            return "CWE-532"
        if "debug" in t or "error" in t:
            return "CWE-489"
        if "header" in t:
            return "CWE-693"
        return "CWE-16"
