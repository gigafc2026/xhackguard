"""
Plugin: Dependencies & supply chain
==================================

Reads the manifests that actually exist in the project and reports:

* **Known-vulnerable pinned versions** from a local advisory table. This is a
  deliberately small, curated set of widely-deployed CVEs so the tool works
  offline. The table lives in ``ADVISORIES`` and is easy to extend - that is the
  intended way this feature grows without touching core code.
* **Loose version pins** (``*``, ``latest``, ``>=``) which make builds
  non-reproducible and silently pull in future vulnerable versions.
* **Missing lockfile** next to a manifest, which removes the only guarantee of
  what actually ships.
* **Install scripts** (``preinstall``/``postinstall``) in package.json, which are
  the standard npm supply-chain execution vector.
* **Dependencies fetched over plain HTTP** or from a git URL / tarball with no
  integrity pinning.

No network access is used. For a live CVE feed, run ``pip-audit`` / ``npm audit``
/ ``osv-scanner`` and feed the output back in - the report exporter accepts it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from core.plugin_api import Finding, Plugin, ScanContext, Severity


# --------------------------------------------------------------------------- #
# Curated advisory table: (package, ecosystem, vulnerable_below, fixed_in, cve,
# severity, summary)
# --------------------------------------------------------------------------- #
ADVISORIES: List[Tuple[str, str, str, str, str, Severity, str]] = [
    # --- npm ---
    ("lodash", "npm", "4.17.21", "4.17.21", "CVE-2021-23337",
     Severity.HIGH, "Command injection via template() - < 4.17.21"),
    ("lodash", "npm", "4.17.19", "4.17.19", "CVE-2020-8203",
     Severity.HIGH, "Prototype pollution in zipObjectDeep/merge - < 4.17.19"),
    ("express", "npm", "4.19.2", "4.19.2", "CVE-2024-29041",
     Severity.MEDIUM, "Open redirect in res.location - < 4.19.2"),
    ("express", "npm", "4.17.3", "4.17.3", "CVE-2022-24999",
     Severity.HIGH, "qs prototype pollution via query parser - < 4.17.3"),
    ("axios", "npm", "1.6.0", "1.6.0", "CVE-2023-45857",
     Severity.MEDIUM, "XSRF token leak to third-party hosts - < 1.6.0"),
    ("axios", "npm", "0.21.2", "0.21.2", "CVE-2021-3749",
     Severity.HIGH, "ReDoS in trim() - < 0.21.2"),
    ("jsonwebtoken", "npm", "9.0.0", "9.0.0", "CVE-2022-23529",
     Severity.HIGH, "Insecure default / key confusion - < 9.0.0"),
    ("minimist", "npm", "1.2.6", "1.2.6", "CVE-2021-44906",
     Severity.CRITICAL, "Prototype pollution - < 1.2.6"),
    ("moment", "npm", "2.29.4", "2.29.4", "CVE-2022-31129",
     Severity.HIGH, "ReDoS in RFC2822 parsing - < 2.29.4"),
    ("node-fetch", "npm", "2.6.7", "2.6.7", "CVE-2022-0235",
     Severity.HIGH, "Cookie/authorization leak on redirect - < 2.6.7"),
    ("ejs", "npm", "3.1.7", "3.1.7", "CVE-2022-29078",
     Severity.CRITICAL, "Server-side template injection / RCE - < 3.1.7"),
    ("next", "npm", "14.2.10", "14.2.10", "CVE-2024-34351",
     Severity.HIGH, "SSRF in Server Actions - < 14.2.10"),
    ("next", "npm", "13.5.1", "13.5.1", "CVE-2023-46298",
     Severity.MEDIUM, "Missing auth check in middleware redirect - < 13.5.1"),
    ("body-parser", "npm", "1.20.3", "1.20.3", "CVE-2024-45590",
     Severity.HIGH, "DoS via urlencoded body - < 1.20.3"),
    ("tough-cookie", "npm", "4.1.3", "4.1.3", "CVE-2023-26136",
     Severity.MEDIUM, "Prototype pollution - < 4.1.3"),
    ("semver", "npm", "7.5.2", "7.5.2", "CVE-2022-25883",
     Severity.HIGH, "ReDoS - < 7.5.2"),
    ("word-wrap", "npm", "1.2.4", "1.2.4", "CVE-2023-26115",
     Severity.MEDIUM, "ReDoS - < 1.2.4"),
    ("webpack", "npm", "5.94.0", "5.94.0", "CVE-2024-43788",
     Severity.HIGH, "DOM clobbering to prototype pollution - < 5.94.0"),
    ("tar", "npm", "6.2.1", "6.2.1", "CVE-2024-28863",
     Severity.MEDIUM, "DoS via crafted archive - < 6.2.1"),
    ("ws", "npm", "8.17.1", "8.17.1", "CVE-2024-37890",
     Severity.HIGH, "DoS with many headers - < 8.17.1"),
    # --- pip ---
    ("django", "pip", "4.2.16", "4.2.16", "CVE-2024-45230",
     Severity.HIGH, "DoS in urlize/urlizetrunc - < 4.2.16"),
    ("django", "pip", "4.2.14", "4.2.14", "CVE-2024-38875",
     Severity.MEDIUM, "DoS in strip_tags - < 4.2.14"),
    ("flask", "pip", "2.3.2", "2.3.2", "CVE-2023-30861",
     Severity.HIGH, "Cookie caching leaks session across requests - < 2.3.2"),
    ("jinja2", "pip", "3.1.4", "3.1.4", "CVE-2024-34064",
     Severity.MEDIUM, "XSS via xmlattr - < 3.1.4"),
    ("requests", "pip", "2.32.0", "2.32.0", "CVE-2024-35195",
     Severity.MEDIUM, "Proxy-Authorization leak on redirect - < 2.32.0"),
    ("urllib3", "pip", "2.2.2", "2.2.2", "CVE-2024-37891",
     Severity.MEDIUM, "Proxy-Authorization leak - < 2.2.2"),
    ("pyjwt", "pip", "2.4.0", "2.4.0", "CVE-2022-29217",
     Severity.HIGH, "Key confusion between algorithms - < 2.4.0"),
    ("cryptography", "pip", "42.0.4", "42.0.4", "CVE-2024-26130",
     Severity.HIGH, "NULL dereference in pkcs12 - < 42.0.4"),
    ("pillow", "pip", "10.3.0", "10.3.0", "CVE-2024-28219",
     Severity.HIGH, "Buffer overflow in _imagingcms - < 10.3.0"),
    ("sqlalchemy", "pip", "2.0.31", "2.0.31", "CVE-2024-3772",
     Severity.MEDIUM, "Denial of service on crafted input - < 2.0.31"),
    ("fastapi", "pip", "0.109.1", "0.109.1", "CVE-2024-24762",
     Severity.HIGH, "ReDoS in multipart parsing - < 0.109.1"),
    ("aiohttp", "pip", "3.9.4", "3.9.4", "CVE-2024-23334",
     Severity.HIGH, "Path traversal in static file handling - < 3.9.4"),
    ("werkzeug", "pip", "3.0.3", "3.0.3", "CVE-2024-34069",
     Severity.HIGH, "Debugger RCE via crafted host - < 3.0.3"),
    ("gunicorn", "pip", "22.0.0", "22.0.0", "CVE-2024-1135",
     Severity.HIGH, "Request smuggling via invalid Transfer-Encoding - < 22.0.0"),
    # --- composer ---
    ("laravel/framework", "composer", "10.48.0", "10.48.0", "CVE-2024-40075",
     Severity.HIGH, "SQL injection via crafted column names - < 10.48.0"),
    ("symfony/http-foundation", "composer", "6.4.0", "6.4.0", "CVE-2023-41330",
     Severity.HIGH, "Argument injection - < 6.4.0"),
    ("monolog/monolog", "composer", "2.9.1", "2.9.1", "CVE-2022-37433",
     Severity.HIGH, "Header injection in logs - < 2.9.1"),
    ("guzzlehttp/guzzle", "composer", "7.4.5", "7.4.5", "CVE-2022-31090",
     Severity.MEDIUM, "Authorization leak on redirect - < 7.4.5"),
]

LOOSE_PINS = {"*", "latest", "x", "", ">=0.0.0"}


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    line: int
    raw: str


def _normalise(v: str) -> str:
    v = v.strip().lstrip("^~=><v ").strip()
    # keep only the numeric prefix (1.2.3 from 1.2.3-beta.1)
    m = re.match(r"\d+(?:\.\d+){0,2}", v)
    return m.group(0) if m else v


def _version_tuple(v: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", v)
    return tuple(int(p) for p in parts[:4]) or (0,)


def _is_vulnerable(installed: str, vulnerable_below: str) -> bool:
    a = _version_tuple(installed)
    b = _version_tuple(vulnerable_below)
    if not a or not b:
        return False
    # pad to equal length
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return a < b


class DependencyScanner(Plugin):
    id = "deps.audit"
    name = "Dependency & Supply Chain"
    description = ("Known-vulnerable pinned dependency versions, loose pins, "
                   "missing lockfiles, npm install scripts and insecure package "
                   "sources.")
    version = "1.1.0"
    category = "deps"
    order = 50
    accepts = ("file", "directory")

    def run(self, ctx: ScanContext):
        deps: List[Dependency] = []
        deps += self._parse_package_json(ctx)
        deps += self._parse_requirements(ctx)
        deps += self._parse_composer(ctx)
        deps += self._parse_gemfile(ctx)
        deps += self._parse_pom(ctx)

        checked = self._check_advisories(ctx, deps)
        loose = self._check_loose_pins(ctx, deps)
        misc = self._check_manifests(ctx)
        ctx.log(f"deps.audit: {len(deps)} dependency entries, {checked + loose + misc} finding(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    def _parse_package_json(self, ctx: ScanContext) -> List[Dependency]:
        out: List[Dependency] = []
        for sf in ctx.files:
            if sf.name != "package.json" or "/node_modules/" in sf.relpath.replace("\\", "/"):
                continue
            try:
                data = json.loads(sf.read_text())
            except Exception:
                continue
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                block = data.get(section) or {}
                if not isinstance(block, dict):
                    continue
                for name, raw in block.items():
                    version = _normalise(str(raw))
                    line = self._find_line(sf, name)
                    out.append(Dependency(name, version, "npm", sf.relpath, line, str(raw)))
        return out

    def _parse_requirements(self, ctx: ScanContext) -> List[Dependency]:
        out: List[Dependency] = []
        for sf in ctx.files:
            name = sf.name.lower()
            if not (name.startswith("requirements") and name.endswith(".txt")
                    or name in ("pipfile", "pyproject.toml")):
                continue
            try:
                lines = sf.lines()
            except OSError:
                continue
            for idx, raw in enumerate(lines, start=1):
                line = raw.split("#")[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*(?:==|>=|~=|<=|>|<)?\s*([0-9][0-9A-Za-z.\-]*)?", line)
                if not m:
                    continue
                pkg = m.group(1).split("[")[0].lower()
                if pkg in ("python", "pip", "setuptools", "wheel"):
                    continue
                out.append(Dependency(pkg, m.group(2) or "", "pip", sf.relpath, idx, line))
        return out

    def _parse_composer(self, ctx: ScanContext) -> List[Dependency]:
        out: List[Dependency] = []
        for sf in ctx.files:
            if sf.name != "composer.json":
                continue
            try:
                data = json.loads(sf.read_text())
            except Exception:
                continue
            for section in ("require", "require-dev"):
                for name, raw in (data.get(section) or {}).items():
                    if "/" not in name:
                        continue
                    out.append(Dependency(name.lower(), _normalise(str(raw)), "composer",
                                          sf.relpath, self._find_line(sf, name), str(raw)))
        return out

    def _parse_gemfile(self, ctx: ScanContext) -> List[Dependency]:
        out: List[Dependency] = []
        for sf in ctx.files:
            if sf.name not in ("Gemfile", "Gemfile.lock"):
                continue
            for idx, raw in enumerate(sf.lines(), start=1):
                m = re.match(r"""\s*gem\s+['"]([^'"]+)['"]\s*,?\s*['"]([^'"]*)['"]?""", raw)
                if m:
                    out.append(Dependency(m.group(1).lower(), _normalise(m.group(2)),
                                          "gem", sf.relpath, idx, raw.strip()))
        return out

    def _parse_pom(self, ctx: ScanContext) -> List[Dependency]:
        out: List[Dependency] = []
        for sf in ctx.files:
            if sf.name != "pom.xml":
                continue
            try:
                text = sf.read_text()
            except OSError:
                continue
            for m in re.finditer(
                    r"<dependency>.*?<artifactId>\s*([^<]+?)\s*</artifactId>.*?<version>\s*([^<]+?)\s*</version>.*?</dependency>",
                    text, re.S):
                line = text.count("\n", 0, m.start()) + 1
                out.append(Dependency(m.group(1).lower(), m.group(2).strip(),
                                      "maven", sf.relpath, line, m.group(1)))
        return out

    # ------------------------------------------------------------------ #
    @staticmethod
    def _find_line(sf, needle: str) -> int:
        try:
            for i, line in enumerate(sf.lines(), start=1):
                if needle in line:
                    return i
        except OSError:
            pass
        return 0

    # ------------------------------------------------------------------ #
    def _check_advisories(self, ctx: ScanContext, deps: List[Dependency]) -> int:
        found = 0
        seen = set()
        for dep in deps:
            if not dep.version:
                continue
            key = dep.name.lower()
            for pkg, eco, below, fixed, cve, sev, summary in ADVISORIES:
                if pkg.lower() != key or eco != dep.ecosystem:
                    continue
                if not _is_vulnerable(dep.version, below):
                    continue
                dedupe = (dep.name, dep.version, cve)
                if dedupe in seen:
                    continue
                seen.add(dedupe)
                ctx.report(Finding(
                    title=f"{dep.name} {dep.version} is affected by {cve}",
                    severity=sev,
                    category="dependency",
                    file=dep.file,
                    line=dep.line,
                    evidence=f"{dep.name}=={dep.version}  (advisory: fixed in {fixed})",
                    description=(
                        f"The declared version of {dep.name} ({dep.version}) is below "
                        f"the patched release {fixed} for {cve}: {summary}. The "
                        "advisor table in plugins/deps/deps.py is a curated offline "
                        "list; run `npm audit`, `pip-audit` or `osv-scanner` for full "
                        "coverage of the current advisory database."
                    ),
                    impact=(
                        "Depends on how the vulnerable code path is reached. Most of "
                        "these classes give an unauthenticated attacker one of: "
                        "remote code execution, path traversal, SSRF, prototype "
                        "pollution leading to RCE, or a reliable denial of service."
                    ),
                    remediation=(
                        f"Upgrade {dep.name} to {fixed} or later. Roll the lockfile "
                        "and re-deploy, then re-run the scan. Enable automated "
                        "dependency updates (Dependabot/Renovate) and gate CI on "
                        "`npm audit --audit-level=high` / `pip-audit`."
                    ),
                    cwe="CWE-1104",
                    owasp="A06:2021",
                    confidence="high",
                    tags=["dependency", "cve", cve.lower(), dep.ecosystem],
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve}"],
                ))
                found += 1
        return found

    # ------------------------------------------------------------------ #
    def _check_loose_pins(self, ctx: ScanContext, deps: List[Dependency]) -> int:
        found = 0
        per_file = {}
        for dep in deps:
            raw = (dep.raw or "").strip()
            if raw.lower() in LOOSE_PINS or raw.startswith(">=") or raw in ("^", "~"):
                if per_file.get(dep.file, 0) >= 5:
                    continue
                per_file[dep.file] = per_file.get(dep.file, 0) + 1
                ctx.report(Finding(
                    title=f"Unpinned dependency version: {dep.name}",
                    severity=Severity.LOW,
                    category="dependency",
                    file=dep.file,
                    line=dep.line,
                    evidence=f"{dep.name}: {raw or '(no version)'}",
                    description=(
                        f"{dep.name} is declared with a floating or missing version "
                        f"('{raw}'). Builds are not reproducible, and a malicious or "
                        "broken future release is picked up automatically - the "
                        "exact mechanism behind several real supply-chain incidents."
                    ),
                    impact=(
                        "A compromised or yanked upstream release lands in production "
                        "without any code change on your side, and the exact artefact "
                        "that was tested is not the one that ships."
                    ),
                    remediation=(
                        "Pin an exact version and commit the lockfile "
                        "(package-lock.json / yarn.lock / poetry.lock / "
                        "requirements.txt with hashes). Update deliberately through a "
                        "reviewed PR."
                    ),
                    cwe="CWE-1104",
                    owasp="A06:2021",
                    confidence="high",
                    tags=["dependency", "pinning"],
                ))
                found += 1
        return found

    # ------------------------------------------------------------------ #
    def _check_manifests(self, ctx: ScanContext) -> int:
        found = 0
        rel = {f.relpath.replace("\\", "/") for f in ctx.files}

        # npm install scripts + insecure sources
        for sf in ctx.files:
            if sf.name != "package.json" or "/node_modules/" in sf.relpath.replace("\\", "/"):
                continue
            try:
                data = json.loads(sf.read_text())
            except Exception:
                continue
            scripts = data.get("scripts") or {}
            risky = [k for k in scripts if k in
                     ("preinstall", "postinstall", "install", "prepare", "prepublish")]
            if risky:
                ctx.report(Finding(
                    title="npm lifecycle install script executes on install",
                    severity=Severity.MEDIUM,
                    category="dependency",
                    file=sf.relpath,
                    line=self._find_line(sf, risky[0]),
                    evidence=", ".join(f"{k}: {scripts[k]}" for k in risky)[:400],
                    description=(
                        "package.json defines install-time lifecycle scripts. "
                        f"({', '.join(risky)}). They run automatically with the "
                        "developer's or CI account's privileges on every `npm install`, "
                        "including when the package is consumed as a dependency."
                    ),
                    impact=(
                        "Arbitrary code execution on developer laptops and in CI, "
                        "which typically means access to source code, npm tokens, "
                        "cloud credentials and the ability to publish a tampered "
                        "release - the standard supply-chain worm step."
                    ),
                    remediation=(
                        "Remove lifecycle scripts where possible and move build steps "
                        "to explicit, reviewed npm run tasks. Install with "
                        "`npm ci --ignore-scripts` in CI and use a lockfile with "
                        "integrity hashes."
                    ),
                    cwe="CWE-829",
                    owasp="A06:2021",
                    confidence="medium",
                    tags=["dependency", "supply-chain"],
                ))
                found += 1

            for section in ("dependencies", "devDependencies"):
                for name, raw in (data.get(section) or {}).items():
                    v = str(raw).lower()
                    if v.startswith("http://") or v.startswith("git+http://"):
                        ctx.report(Finding(
                            title=f"Dependency fetched over plaintext HTTP: {name}",
                            severity=Severity.MEDIUM,
                            category="dependency",
                            file=sf.relpath,
                            line=self._find_line(sf, name),
                            evidence=f"{name}: {raw}",
                            description=(
                                "The dependency is resolved over HTTP or an unpinned "
                                "git URL, so its content can be swapped in transit and "
                                "there is no integrity hash to detect the change."
                            ),
                            impact="Arbitrary code execution in the build through a network position.",
                            remediation="Use the public registry with HTTPS and an integrity hash, or vendor the tarball with a pinned checksum.",
                            cwe="CWE-494",
                            owasp="A08:2021",
                            confidence="high",
                            tags=["dependency", "supply-chain"],
                        ))
                        found += 1
                    elif re.match(r"^(?:github|gitlab|bitbucket):", v) or "://" in v:
                        ctx.report(Finding(
                            title=f"Unpinned source dependency (git/tarball): {name}",
                            severity=Severity.LOW,
                            category="dependency",
                            file=sf.relpath,
                            line=self._find_line(sf, name),
                            evidence=f"{name}: {raw}",
                            description=(
                                "The dependency points at a repository or tarball "
                                "without an immutable commit/checksum, so the build "
                                "content can change silently."
                            ),
                            impact="Non-reproducible builds and a silent injection path into the artefact.",
                            remediation="Pin a commit SHA plus an integrity hash, or publish an internal mirror.",
                            cwe="CWE-494",
                            owasp="A08:2021",
                            confidence="medium",
                            tags=["dependency", "pinning"],
                        ))
                        found += 1

        # missing lockfiles
        lock_pairs = [
            ("package.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb")),
            ("composer.json", ("composer.lock",)),
            ("Gemfile", ("Gemfile.lock",)),
            ("poetry.lock", ("pyproject.toml",)),
        ]
        for manifest, locks in lock_pairs:
            if not any(r.endswith(manifest) for r in rel):
                continue
            if any(any(r.endswith(l) for r in rel) for l in locks):
                continue
            ctx.report(Finding(
                title=f"No lockfile committed next to {manifest}",
                severity=Severity.LOW,
                category="dependency",
                file=manifest,
                line=0,
                evidence=f"looked for: {', '.join(locks)}",
                description=(
                    f"{manifest} is present but none of {', '.join(locks)} are in the "
                    "tree. Without a lockfile each install resolves a different "
                    "dependency graph, so production may run code nobody reviewed."
                ),
                impact="Unreviewed transitive code in production and builds that cannot be reproduced during incident response.",
                remediation="Commit the lockfile and install from it (`npm ci`, `pip install -r`, `composer install`). Never add it to .gitignore.",
                cwe="CWE-1104",
                owasp="A06:2021",
                confidence="high",
                tags=["dependency", "reproducibility"],
            ))
            found += 1
        return found
