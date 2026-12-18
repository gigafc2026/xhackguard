"""CMS fingerprint: a routing hint, not a vulnerability claim.

The point is to find out whether a known platform is behind the target so later
modules can aim at the paths that platform actually uses. Version numbers are
recorded but never trusted on their own: security plugins mask them, distros
backport without changing them, and readme files go stale.

The landing page costs the first of MAX_PROBES requests and each signal after it
costs one more, so the module never exceeds that ceiling. Two points are needed
before anything is written, so a single coincidental marker does not redirect
the rest of the run. Nothing here reaches CONFIRMED.

Results land in two config keys for other modules to read:

    config["_cms"]        {"name": ..., "version": ..., "score": ..., "signals": [...]}
    config["_cms_paths"]  the paths worth trying on that platform
"""

from __future__ import annotations

import re

from core.poc_api import PocContext, PocPlugin, Status
from core.plugin_api import Severity

MAX_PROBES = 6
THRESHOLD = 2

# path, marker, platform, weight
SIGNALS = [
    ("wp-login.php", "user_login", "wordpress", 2),
    ("wp-json/", "namespaces", "wordpress", 2),
    ("readme.html", "wordpress", "wordpress", 1),
    ("administrator/manifests/files/joomla.xml", "files_joomla", "joomla", 2),
    ("CHANGELOG.txt", "drupal", "drupal", 2),
    ("user/login", "drupal", "drupal", 1),
]

GENERATOR = re.compile(r'name=["\']generator["\'][^>]*content=["\']([^"\']+)', re.I)
VERSION = re.compile(r"(?:version|wordpress|drupal|joomla)\s*([0-9]+(?:\.[0-9]+)+)", re.I)

PATH_HINTS = {
    "wordpress": ["wp-login.php", "wp-json/wp/v2/users", "xmlrpc.php",
                  "wp-content/uploads/", "wp-config.php.bak",
                  "wp-content/debug.log"],
    "joomla": ["administrator/", "administrator/manifests/files/joomla.xml"],
    "drupal": ["user/login", "CHANGELOG.txt", "core/CHANGELOG.txt"],
}

LABEL = {"wordpress": "WordPress", "joomla": "Joomla", "drupal": "Drupal"}


def _version_from(text: str) -> str:
    match = VERSION.search(text or "")
    return match.group(1) if match else ""


class CmsFingerprint(PocPlugin):
    id = "poc.cms"
    name = "CMS fingerprint"
    description = "Identifies WordPress, Joomla or Drupal to aim later modules."
    version = "1.0.0"
    order = 5
    needs = ()

    def run(self, ctx: PocContext) -> None:
        if ctx.config.get("_cms"):
            return

        base = ctx.target.rstrip("/")
        scores: dict[str, int] = {}
        found: list[str] = []
        evidence: list[str] = []
        version = ""
        probes = 0

        landing = ctx.get(ctx.target)
        probes += 1
        if landing is not None and not landing.blocked:
            match = GENERATOR.search(landing.text)
            if match:
                content = match.group(1)
                for platform, label in LABEL.items():
                    if label.lower() in content.lower():
                        scores[platform] = scores.get(platform, 0) + 2
                        found.append(f"generator meta: {content[:60]}")
                        version = _version_from(content)
                        evidence.append(ctx.evidence_block(landing, landing))
                        break

        for path, marker, platform, weight in SIGNALS:
            if probes >= MAX_PROBES:
                break
            probes += 1
            url = f"{base}/{path}"
            res = ctx.get(url)
            if res is None or res.blocked or res.status != 200:
                continue
            if ctx.is_soft(res):
                continue
            if marker.lower() not in res.text.lower():
                continue
            scores[platform] = scores.get(platform, 0) + weight
            found.append(f"/{path} answered with {marker}")
            if not version:
                version = _version_from(res.text)
            if len(evidence) < 2:
                evidence.append(ctx.evidence_block(res, res))

        if not scores:
            return

        platform = max(scores, key=lambda key: scores[key])
        score = scores[platform]
        ctx.config["_cms"] = {"name": platform, "version": version,
                              "score": score, "signals": found}
        ctx.config["_cms_paths"] = list(PATH_HINTS.get(platform, []))
        if score < THRESHOLD:
            ctx.log(f"cms hint only: {platform} ({score})")
            return

        ctx.log(f"cms: {platform} {version or '(version hidden)'} score {score}")
        ctx.emit(
            title=f"{LABEL.get(platform, platform)} detected"
                  + (f" (version {version})" if version else ""),
            severity=Severity.INFO, status=Status.OBSERVED,
            confidence="high" if score >= 4 else "medium",
            category="poc.cms", url=ctx.target, method="GET",
            evidence="\n\n".join(evidence),
            description=f"{len(found)} independent signal(s) point at "
                        f"{LABEL.get(platform, platform)}: "
                        + "; ".join(found) + ". "
                        + (f"The banner claims {version}, which is a hint and not "
                           "a verified patch level." if version else
                           "No version is exposed."),
            impact="A known platform narrows the surface to paths and plugins "
                   "worth trying. It does not by itself prove a weakness.",
            remediation="Keep the core and every plugin patched, and mask the "
                        "version banner where practical.",
            cwe="CWE-200", owasp="A05:2021",
            tags=["cms", platform],
            extra={"cms": platform, "cms_version": version})
