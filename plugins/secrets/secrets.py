"""
Plugin: Hardcoded secrets & credentials
=======================================

Detects API keys, private keys, tokens, passwords and database URLs committed
straight into source code. This is the single most common real-world leak in
apps and websites, and the fastest one for an attacker to monetise.

Detection strategy
------------------
1. High-confidence provider patterns (AWS, Google, Stripe, Slack, GitHub, ...)
   - these are structurally unique, so no entropy check is needed.
2. Generic ``key = "value"`` assignments, filtered by:
   * keyword allow-list on the left-hand side (password|secret|token|api_key|...)
   * a placeholder reject-list (``changeme``, ``your_key``, ``xxxxx``, ``${...}``)
   * Shannon entropy + length so that ``password = "password"`` in a test file
     does not drown the real leak.
3. PEM private key blocks.
4. Connection strings with embedded credentials.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import List, Tuple

from core.plugin_api import Finding, Plugin, ScanContext, Severity

# --------------------------------------------------------------------------- #
# Provider-specific, structurally unique token formats (high precision)
#
# Each entry carries a tuple of literals that MUST appear in the file for the
# pattern to be worth running. That pre-filter is what keeps this module fast:
# without it, 27 full-text regexes are compiled and run over every file in the
# tree, and the scan is dominated by files that could never match.
# --------------------------------------------------------------------------- #
ProviderEntry = Tuple[str, str, Severity, str, Tuple[str, ...]]

PROVIDER_PATTERNS: List[ProviderEntry] = [
    ("AWS Access Key ID", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b",
     Severity.CRITICAL, "AWS access key id", ("AKIA", "ASIA", "AGPA", "AIDA", "AROA")),
    ("AWS Secret Access Key",
     r"(?i)aws[_.\-]?(?:secret[_.\-]?)?(?:access[_.\-]?)?key[_.\-]?[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b",
     Severity.CRITICAL, "AWS secret access key", ("aws", "AWS")),
    ("Google API key", r"\bAIza[0-9A-Za-z\-_]{35}\b", Severity.HIGH, "Google API key", ("AIza",)),
    ("Google OAuth client secret", r"\bGOCSPX-[0-9A-Za-z\-_]{28}\b", Severity.HIGH,
     "Google OAuth secret", ("GOCSPX-",)),
    ("Stripe live secret key", r"\bsk_live_[0-9A-Za-z]{24,}\b", Severity.CRITICAL,
     "Stripe secret key", ("sk_live_",)),
    ("Stripe restricted key", r"\brk_live_[0-9A-Za-z]{24,}\b", Severity.HIGH,
     "Stripe restricted key", ("rk_live_",)),
    ("Stripe publishable key", r"\bpk_live_[0-9A-Za-z]{24,}\b", Severity.LOW,
     "Stripe publishable key", ("pk_live_",)),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,72}\b", Severity.HIGH, "Slack token",
     ("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-")),
    ("Slack webhook URL",
     r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+",
     Severity.MEDIUM, "Slack incoming webhook", ("hooks.slack.com",)),
    ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36,255}\b", Severity.HIGH, "GitHub token",
     ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    ("GitLab PAT", r"\bglpat-[0-9A-Za-z\-_]{20,}\b", Severity.HIGH,
     "GitLab personal access token", ("glpat-",)),
    ("npm token", r"\bnpm_[0-9A-Za-z]{36}\b", Severity.HIGH, "npm auth token", ("npm_",)),
    ("SendGrid API key", r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b", Severity.HIGH,
     "SendGrid key", ("SG.",)),
    ("Twilio account SID", r"\bAC[0-9a-fA-F]{32}\b", Severity.MEDIUM, "Twilio account SID",
     ("AC",)),
    ("Mailgun API key", r"\bkey-[0-9a-zA-Z]{32}\b", Severity.MEDIUM, "Mailgun key", ("key-",)),
    ("Mailchimp key", r"\b[0-9a-f]{32}-us[0-9]{1,2}\b", Severity.MEDIUM, "Mailchimp API key",
     ("-us",)),
    ("Heroku API key", r"(?i)heroku[_.\-]?api[_.\-]?key\s*[:=]\s*[\"']?([0-9a-fA-F-]{36})",
     Severity.HIGH, "Heroku API key", ("heroku", "Heroku")),
    ("DigitalOcean token", r"\bdop_v1_[0-9a-f]{64}\b", Severity.HIGH, "DigitalOcean token",
     ("dop_v1_",)),
    ("Shopify token", r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b", Severity.HIGH, "Shopify token",
     ("shpat_", "shpca_", "shppa_", "shpss_")),
    ("Discord webhook", r"https://(?:discord|discordapp)\.com/api/webhooks/\d+/[0-9A-Za-z\-_]+",
     Severity.MEDIUM, "Discord webhook", ("discord.com/api/webhooks", "discordapp.com/api/webhooks")),
    ("Telegram bot token", r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b", Severity.MEDIUM,
     "Telegram bot token", (":AA",)),
    ("OpenAI-style key", r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b", Severity.HIGH,
     "API secret key", ("sk-",)),
    ("Anthropic-style key", r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b", Severity.HIGH,
     "API secret key", ("sk-ant-",)),
    ("Supabase service key",
     r"\beyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b",
     Severity.HIGH, "JWT / service role key", ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",)),
    ("Private key block", r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
     Severity.CRITICAL, "private key material", ("-----BEGIN",)),
    ("Basic auth URL",
     r"\b(?:https?|ftp|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|mssql)://[^/\s:@\"']+:[^/\s:@\"']+@",
     Severity.HIGH, "credentials embedded in connection string",
     ("://",)),
]

# --------------------------------------------------------------------------- #
# Generic assignment patterns
# --------------------------------------------------------------------------- #
KEYWORD = (r"(?:api[_.\-]?key|apikey|secret[_.\-]?key|client[_.\-]?secret|"
           r"auth[_.\-]?token|access[_.\-]?token|refresh[_.\-]?token|private[_.\-]?key|"
           r"passwd|password|passphrase|secret|credential|token|"
           r"aws[_.\-]?secret|encryption[_.\-]?key|signing[_.\-]?key|master[_.\-]?key|"
           r"db[_.\-]?pass(?:word)?|smtp[_.\-]?pass(?:word)?|"
           r"admin[_.\-]?pass(?:word)?|session[_.\-]?key)")

GENERIC_ASSIGN = re.compile(
    rf"""(?ix)
    (?P<key>[A-Za-z0-9_]{{0,24}}(?:{KEYWORD}))(?![A-Za-z0-9_])
    [\"']?\s*[:=]\s*              # assignment (= or : for json/yaml/env)
    (?P<q>[\"']?)
    (?P<val>[^\s\"'`,;){{}}]{{8,200}})
    (?P=q)
    """,
)

# bare .env style line:  NAME_WITH_SECRET_IN_IT=value
ENV_ASSIGN = re.compile(
    rf"""(?im)^\s*(?P<key>[A-Z0-9_]*(?:{KEYWORD})[A-Z0-9_]*)\s*=\s*
    (?P<q>[\"']?)(?P<val>[^\s\"'#]{{8,200}})(?P=q)\s*$""",
    re.VERBOSE,
)

PLACEHOLDER_HINTS = re.compile(
    r"(?i)(?:"
    r"your[_-]|my[_-]|example|sample|placeholder|dummy|fake|test[_-]?(?:key|pass)|"
    r"changeme|change[_-]?me|replace[_-]?me|x{6,}|\*{4,}|\.{4,}|"
    r"^<.*>$|^\$\{.*\}$|^\{\{.*\}\}$|^%[A-Z_]+%$|"
    r"^(?:true|false|none|null|nil|undefined|todo|tbd)$|"
    r"^(?:password|passwd|secret|token|apikey|api[_-]?key)$|"
    r"(?:process\.env|os\.environ|getenv|ENV\[|System\.getenv)"
    r")"
)

# values that are actually string concatenation / template variables
CODEISH = re.compile(r"(?:[+]{1}\s*\w|\w+\s*\+|f\"|\$\{|#\{|%\(|\.format\()")

# the value is read from the request / config at runtime, not a literal secret
RUNTIME_SOURCE = re.compile(
    r"(?i)(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$_ENV|getenv|environ|"
    r"process\.env|os\.env|getParameter|getHeader|Request\.|"
    r"\brequest\.|\breq\.|\bparams\b|\bctx\.|\bconfig\[|\bsettings\.)"
)

# Two-stage generic detection. Stage 1 is ONE cheap pass that finds every
# "identifier = value" on a line; stage 2 checks the identifier against the
# keyword list. Doing it in this order is what makes the module fast on big
# trees: a single complex regex with 25 alternatives plus a bounded quantifier
# backtracks badly, and that cost would be paid for every line of every file.
ASSIGN_RX = re.compile(
    r"""(?x)
    (?:^|(?<=[\s;({,&|$@.]))             # plausible start of an assignment
    (?P<key>[A-Za-z_$][A-Za-z0-9_.\-$]{0,47})
    \s*(?::=|=>|=|:)\s*
    (?P<q>[\"']?)
    (?P<val>[^\s\"'`,;#)]{8,200})
    (?P=q)
    """
)

# Does the identifier look like it holds a secret? Anchored on a word boundary
# inside the name, so "api_key" and "jwtSecret" both hit while "keyboard" does not.
KEYWORD_RX = re.compile(
    r"(?:^|[_.\-]|(?<=[a-z])(?=[A-Z]))(?i:" + KEYWORD + r")(?![A-Za-z])"
)

SCAN_EXT = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".php", ".phtml", ".rb", ".go", ".rs", ".java", ".kt", ".cs", ".vb",
    ".c", ".h", ".cpp", ".hpp", ".swift", ".m", ".sql", ".sh", ".bash",
    ".ps1", ".bat", ".cmd", ".yml", ".yaml", ".json", ".xml", ".toml",
    ".ini", ".cfg", ".conf", ".env", ".properties", ".tf", ".tfvars",
    ".dockerfile", ".gradle", ".groovy", ".lua", ".pl", ".md", ".txt",
    ".html", ".htm", ".vue", ".svelte", ".twig", ".j2",
}

MAX_PER_FILE = 25   # avoid flooding on a generated/minified bundle


_PROVIDER_RX_CACHE: dict = {}


def _provider_rx(pattern: str) -> re.Pattern:
    """Compile each provider pattern once for the whole process."""
    rx = _PROVIDER_RX_CACHE.get(pattern)
    if rx is None:
        rx = re.compile(pattern)
        _PROVIDER_RX_CACHE[pattern] = rx
    return rx


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    v = value.strip()
    if len(v) < 8:
        return True
    if PLACEHOLDER_HINTS.search(v):
        return True
    if CODEISH.search(v):
        return True
    if RUNTIME_SOURCE.search(v):
        return True
    if v.isdigit():
        return True
    # a value made of one repeated char, or a path
    if len(set(v)) <= 3:
        return True
    if v.startswith(("/", "./", "../", "http", "C:\\")):
        return False  # URLs are handled by the provider pattern
    return False


class HardcodedSecretScanner(Plugin):
    id = "secrets.hardcoded"
    name = "Hardcoded Secrets & Credentials"
    description = ("Detects API keys, tokens, private keys, passwords and "
                   "credentials embedded in source code and config files.")
    version = "1.1.0"
    author = "XHackGuard"
    category = "secrets"
    order = 10
    accepts = ("file", "directory")

    # files/folders that are noise for this check
    SKIP_NAME = re.compile(
        r"(?i)(?:^|/)(?:package-lock\.json|yarn\.lock|composer\.lock|"
        r"poetry\.lock|pnpm-lock\.yaml|\.min\.js|\.min\.css|\.map)$"
    )

    def run(self, ctx: ScanContext):
        hits = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if self.SKIP_NAME.search(sf.relpath.replace("\\", "/")):
                continue
            if sf.ext and sf.ext not in SCAN_EXT:
                continue
            try:
                text = sf.read_text()
            except OSError as exc:
                ctx.log(f"skip {sf.relpath}: {exc}")
                continue
            if not text:
                continue
            hits += self._scan_providers(ctx, sf, text)
            hits += self._scan_generic(ctx, sf, text)
        ctx.log(f"secrets.hardcoded: {hits} candidate(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    def _scan_providers(self, ctx: ScanContext, sf, text: str) -> int:
        count = 0
        for label, pattern, severity, what, needles in PROVIDER_PATTERNS:
            # cheap literal pre-filter: skip the regex if the marker is absent
            if not any(n in text for n in needles):
                continue
            rx = _provider_rx(pattern)
            for m in rx.finditer(text):
                line = sf.line_of(m.start())
                value = m.group(0)
                if looks_like_placeholder(value):
                    continue
                ctx.report(Finding(
                    title=f"{label} exposed in source",
                    severity=severity,
                    category="secrets",
                    file=sf.relpath,
                    line=line,
                    column=m.start() - text.rfind("\n", 0, m.start()),
                    evidence=self._mask(value),
                    description=(
                        f"A value matching the {label} format is embedded in "
                        f"{sf.relpath}. Credentials committed into a repository "
                        "travel with every clone, backup and fork, and remain in "
                        "git history even after the line is deleted."
                    ),
                    impact=(
                        f"Anyone with read access to the code (or the repository, "
                        f"a leaked backup, a shared archive) obtains the {what} and "
                        "can use the third-party service on the owner's account and "
                        "billing, or pivot into the cloud environment."
                    ),
                    remediation=(
                        "Revoke and rotate this credential now, purge it from git "
                        "history (git filter-repo / BFG), then load it at runtime "
                        "from an environment variable or a secrets manager "
                        "(Vault, AWS Secrets Manager, Azure Key Vault, Doppler). "
                        "Add a pre-commit secret scanner (gitleaks / trufflehog)."
                    ),
                    cwe="CWE-798",
                    owasp="A07:2021",
                    confidence="high",
                    tags=["credential", "secret", label.lower()],
                ))
                count += 1
                if count >= MAX_PER_FILE:
                    return count
        return count

    # ------------------------------------------------------------------ #
    def _scan_generic(self, ctx: ScanContext, sf, text: str) -> int:
        count = 0
        seen_lines: set = set()
        candidates = list(ASSIGN_RX.finditer(text))
        candidates.sort(key=lambda m: m.start())

        for m in candidates:
            key = m.group("key")
            if not KEYWORD_RX.search(key):
                continue
            value = m.group("val")
            if looks_like_placeholder(value):
                continue
            key_pos = m.start("key")
            line_no = sf.line_of(key_pos)
            if (line_no, key.upper()) in seen_lines:
                continue
            seen_lines.add((line_no, key.upper()))
            # entropy gate: random secrets score high, prose does not
            entropy = shannon_entropy(value)
            has_digits = any(c.isdigit() for c in value)
            has_symbol = any(not c.isalnum() for c in value)
            length = len(value)

            if length < 12 and not (has_digits and has_symbol):
                continue
            if entropy < 3.2 and not (length >= 20 and has_symbol):
                continue
            if not (has_digits or has_symbol) and entropy < 4.0:
                continue
            # ignore obvious non-secrets
            if re.match(r"(?i)^(http|https|application|text|multipart|bearer|basic)", value):
                continue
            if re.fullmatch(r"[A-Z_]+", value):   # CONSTANT_NAME
                continue
            # a *_URL / *_URI value that carries no userinfo is only config
            if m.group("key").upper().endswith(("_URL", "_URI", "_PATH", "_HOST")) \
                    and "@" not in value:
                continue

            line = line_no
            ctx.report(Finding(
                title=f"Possible hardcoded credential assigned to '{m.group('key')}'",
                severity=Severity.HIGH if entropy >= 4.0 else Severity.MEDIUM,
                category="secrets",
                file=sf.relpath,
                line=line,
                evidence=self._mask(value),
                description=(
                    f"A literal value is assigned to '{m.group('key')}'. The "
                    "identifier suggests a credential and the value has the "
                    f"shape of a secret (length {length}, Shannon entropy "
                    f"{entropy:.2f}). Verify whether it is a real secret; if it "
                    "is, this is a committed credential (CWE-798)."
                ),
                impact=(
                    "Hardcoded credentials cannot be rotated without a code "
                    "change, are shared by every deployment and developer, and "
                    "leak through source control, error pages and build logs. An "
                    "attacker who obtains the code gains the credential directly."
                ),
                remediation=(
                    "Move the value to an environment variable or secrets "
                    "manager and reference it at runtime. Rotate the current "
                    "value. If it is only a placeholder, rename it so scanners "
                    "and reviewers can tell (e.g. API_KEY_PLACEHOLDER)."
                ),
                cwe="CWE-798",
                owasp="A07:2021",
                confidence="medium",
                tags=["credential", "entropy"],
            ))
            count += 1
            if count >= MAX_PER_FILE:
                break
        return count

    # ------------------------------------------------------------------ #
    @staticmethod
    def _mask(value: str, keep: int = 4) -> str:
        v = value.strip()
        if len(v) <= keep * 2:
            return v[:2] + "*" * max(0, len(v) - 2)
        return f"{v[:keep]}{'*' * (len(v) - keep * 2)}{v[-keep:]}"


class EntropySecretScanner(Plugin):
    """Catches long high-entropy strings that carry no keyword at all."""

    id = "secrets.entropy"
    name = "High-Entropy String Detector"
    description = ("Finds long random-looking strings (unlabelled keys, tokens, "
                   "session secrets) that keyword matching would miss.")
    version = "1.0.0"
    category = "secrets"
    order = 11

    TOKEN = re.compile(r"""[A-Za-z0-9+/=_\-]{32,200}""")
    SKIP_EXT = {".md", ".txt", ".csv", ".log", ".map", ".lock"}

    def run(self, ctx: ScanContext):
        found = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if sf.ext in self.SKIP_EXT or sf.ext not in SCAN_EXT:
                continue
            if sf.relpath.replace("\\", "/").find("node_modules") >= 0:
                continue
            try:
                text = sf.read_text()
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), start=1):
                if len(line) > 4000:          # minified bundle
                    continue
                for m in self.TOKEN.finditer(line):
                    token = m.group(0)
                    if self._is_boring(token):
                        continue
                    if shannon_entropy(token) < 4.3:
                        continue
                    if not self._has_mixed(token):
                        continue
                    ctx.report(Finding(
                        title="High-entropy string (possible unlabelled secret)",
                        severity=Severity.MEDIUM,
                        category="secrets",
                        file=sf.relpath,
                        line=i,
                        evidence=HardcodedSecretScanner._mask(token),
                        description=(
                            "A long high-entropy string with mixed character "
                            f"classes appears here (length {len(token)}, entropy "
                            f"{shannon_entropy(token):.2f}). This shape matches a "
                            "generated key or token that is not labelled with a "
                            "recognisable keyword."
                        ),
                        impact=(
                            "If this is a real key, it is exposed to everyone who "
                            "can read the code or the shipped bundle. Confirm the "
                            "value's purpose before dismissing it."
                        ),
                        remediation=(
                            "Confirm whether the value is a secret. If it is, "
                            "rotate it and move it to configuration. If it is a "
                            "lookup table or encoded asset, no action is needed."
                        ),
                        cwe="CWE-798",
                        confidence="low",
                        tags=["entropy", "triage"],
                    ))
                    found += 1
                    if found > 200:
                        ctx.log("secrets.entropy: result cap reached, stopping")
                        return ctx.summary()
        ctx.log(f"secrets.entropy: {found} candidate(s)")
        return ctx.summary()

    @staticmethod
    def _is_boring(token: str) -> bool:
        if token.isdigit() or token.isalpha() and token.lower() == token:
            pass
        low = token.lower()
        for noise in ("base64", "data:image", "sha256-", "integrity",
                      "font/woff", "application/", "utf-8", "user-agent",
                      "mozilla/5.0", "www.w3.org", "http://", "https://"):
            if noise in low:
                return True
        # long hex used as build hash in filenames/URLs
        if re.fullmatch(r"[0-9a-f]{32,64}", token):
            return True
        # uuid-ish
        if re.fullmatch(r"[0-9a-fA-F\-]{36}", token):
            return True
        return False

    @staticmethod
    def _has_mixed(token: str) -> bool:
        classes = sum([
            any(c.islower() for c in token),
            any(c.isupper() for c in token),
            any(c.isdigit() for c in token),
            any(not c.isalnum() for c in token),
        ])
        return classes >= 3
