"""Exposed sensitive files and backups (soft-404 aware)."""

from __future__ import annotations

import random

from core.poc_api import PocContext, PocFinding, PocPlugin, Status
from core.plugin_api import Severity
from core.poc_util import similarity, slug

# path, marker, severity, note
TARGETS = [
    (".git/config", "[core]", Severity.CRITICAL, "Git repository metadata"),
    (".env", "=", Severity.CRITICAL, "environment file with secrets"),
    (".env.local", "=", Severity.CRITICAL, "local environment file"),
    ("config.php.bak", "<?php", Severity.HIGH, "PHP config backup"),
    ("backup.zip", "PK", Severity.HIGH, "site backup archive"),
    ("db.sql", "INSERT INTO", Severity.HIGH, "database dump"),
    ("composer.lock", "packages", Severity.MEDIUM, "dependency lock file"),
    ("package-lock.json", "lockfileVersion", Severity.MEDIUM, "npm lock file"),
    ("phpinfo.php", "phpinfo()", Severity.MEDIUM, "phpinfo output"),
    ("server-status", "Apache Server Status", Severity.LOW, "mod_status page"),
    (".DS_Store", "Bud1", Severity.LOW, "macOS directory index"),
]


class Exposure(PocPlugin):
    id = "poc.exposure"
    name = "Exposed files & backups"
    description = "Probes for .git, .env, dumps, backups and status pages."
    version = "1.0.0"
    order = 10
    needs = ()

    def run(self, ctx: PocContext) -> None:
        base = ctx.target.rstrip("/")
        noise = f".xhackguard-{random.randint(1000, 9999)}"
        baseline = ctx.get(f"{base}/{noise}")
        for path, marker, severity, label in TARGETS:
            url = f"{base}/{path}"
            res = ctx.get(url)
            if res is None or res.status not in (200, 206):
                continue
            body = res.text
            if baseline is not None and baseline.status == 200:
                if similarity(body, baseline.text) > 0.97:
                    continue
            if marker.lower() not in body.lower():
                continue
            size = len(res.body)
            ctx.emit(
                title=f"Exposed {label} at /{path}",
                severity=severity, status=Status.CONFIRMED, confidence="high",
                category="poc.exposure", url=url, method="GET",
                evidence=ctx.evidence_block(res, res),
                description=f"The server returns /{path} ({size} bytes) to an "
                            "unauthenticated request with the expected content.",
                impact="Secrets, source or metadata readable without login; "
                       ".git allows full source reconstruction, .env leaks keys.",
                remediation=f"Serve only the public document root and deny /{path} "
                            "at the web server, or move it outside the root.",
                cwe="CWE-538", owasp="A05:2021", tags=["exposure", "disclosure"],
                artifacts=[ctx.artifact(f"{slug(path)}.curl.sh",
                                        ctx.curl("GET", url) + "\n", True),
                           ctx.artifact(f"{slug(path)}.body.txt",
                                        res.text[:8000])])