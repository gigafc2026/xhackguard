"""Passive HTTP/HTTPS response inspection for read-only Host Scan probes.

The helpers inspect one ``GET /`` response: page title, redirect to HTTPS,
security headers, cookie attributes, and version fingerprints. No login, form
submission, path brute force, or change to the target is used.
"""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Tuple

from .models import CONFIDENCE_HIGH

HTTP_SAFETY_NOTE = (
    "Passive GET / inspection only; no login, form submission, path brute "
    "force, or change to the target was made."
)

SECURITY_HEADERS: Tuple[Dict[str, Any], ...] = (
    {
        "header": "strict-transport-security",
        "id": "hsts",
        "label": "Strict-Transport-Security (HSTS)",
        "https_only": True,
    },
    {
        "header": "content-security-policy",
        "id": "csp",
        "label": "Content-Security-Policy",
        "https_only": False,
    },
    {
        "header": "x-content-type-options",
        "id": "x-content-type-options",
        "label": "X-Content-Type-Options",
        "https_only": False,
    },
    {
        "header": "x-frame-options",
        "id": "x-frame-options",
        "label": "X-Frame-Options",
        "https_only": False,
    },
    {
        "header": "referrer-policy",
        "id": "referrer-policy",
        "label": "Referrer-Policy",
        "https_only": False,
    },
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


# --------------------------------------------------------------------------- #
# Response helpers
# --------------------------------------------------------------------------- #
def _header(obs: Any, name: str) -> str:
    header = getattr(obs, "header", None)
    if callable(header):
        return str(header(name) or "").strip()
    headers = getattr(obs, "headers", None)
    if isinstance(headers, dict):
        return str(headers.get(name.lower()) or "").strip()
    return ""


def _body_text(body: Any) -> str:
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8", errors="replace")
    return str(body or "")


def parse_html_title(body: Any, limit: int = 200) -> str:
    """Extract the HTML ``<title>`` text from a response body."""
    text = _body_text(body)
    match = re.search(r"<title[^>]*>(.*?)</title\s*>", text, re.I | re.S)
    if not match:
        return ""
    title = re.sub(r"<[^>]+>", " ", match.group(1))
    title = html.unescape(title)
    title = " ".join(title.split())
    return title[:max(1, int(limit))]


def redirect_location(obs: Any) -> str:
    """Return the Location value of a redirect response (or '')."""
    if int(getattr(obs, "status", 0) or 0) not in REDIRECT_STATUSES:
        return ""
    return _header(obs, "location")[:500]


def is_https_redirect(obs: Any) -> bool:
    """True when the response is a redirect whose target uses HTTPS."""
    location = redirect_location(obs)
    return location.lower().startswith("https://")


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #
def extract_set_cookies(obs: Any) -> List[str]:
    values = getattr(obs, "set_cookies", None)
    if isinstance(values, (list, tuple)) and values:
        return [str(value) for value in values if str(value).strip()]
    single = _header(obs, "set-cookie")
    return [single] if single else []


def parse_cookie(set_cookie: Any) -> Dict[str, Any]:
    """Parse one Set-Cookie value and list missing security attributes."""
    text = str(set_cookie or "").strip()
    parts = [part.strip() for part in text.split(";")]
    first = parts[0] if parts else ""
    name = first.split("=", 1)[0].strip() if "=" in first else first
    attrs: Dict[str, str] = {}
    flags = set()
    for part in parts[1:]:
        if not part:
            continue
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        else:
            flags.add(part.strip().lower())
    secure = "secure" in flags or "secure" in attrs
    httponly = "httponly" in flags or "httponly" in attrs
    samesite = attrs.get("samesite", "").strip()
    missing: List[str] = []
    if not secure:
        missing.append("Secure")
    if not httponly:
        missing.append("HttpOnly")
    if not samesite:
        missing.append("SameSite")
    return {
        "name": name or "(unnamed)",
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,
        "missing": missing,
    }


def cookie_summary(cookies: Any) -> str:
    """One-line cookie attribute summary for text reports."""
    if not isinstance(cookies, list) or not cookies:
        return ""
    bits: List[str] = []
    for item in cookies:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "(unnamed)")
        missing = [str(value) for value in (item.get("missing") or [])
                   if value]
        if missing:
            bits.append(f"{name} (missing {', '.join(missing)})")
        else:
            bits.append(f"{name} (Secure, HttpOnly, SameSite)")
    return "; ".join(bits)


# --------------------------------------------------------------------------- #
# Version fingerprint
# --------------------------------------------------------------------------- #
_VERSION_TOKEN_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]*)\s*/\s*v?([0-9][0-9A-Za-z._-]*)")
_PAREN_VERSION_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9 ._-]*?)\(([^()\s]+)\)$")
_GENERATOR_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9 ._+-]*?)\s+v?([0-9][0-9A-Za-z._-]*)$")
_META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.I)
_META_NAME_RE = re.compile(
    r"""\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_META_CONTENT_RE = re.compile(
    r"""\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)


def _token_fingerprints(raw: str) -> List[Tuple[str, str]]:
    """Split a header value into (product, version) pairs."""
    text = " ".join(str(raw or "").split())
    if not text:
        return []
    match = _PAREN_VERSION_RE.match(text)
    if match:
        return [(match.group(1).strip(), match.group(2).strip())]
    found = [(item.group(1), item.group(2))
             for item in _VERSION_TOKEN_RE.finditer(text)]
    if found:
        return found
    return [(text.split()[0], "")]


def _generator_fingerprint(content: str) -> Tuple[str, str]:
    text = " ".join(str(content or "").split())
    if not text:
        return "", ""
    match = _GENERATOR_RE.match(text)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return text.split()[0], ""


def fingerprint_http(obs: Any, body: Any = b"") -> List[Dict[str, str]]:
    """Collect passive version fingerprints from headers and meta generator."""
    entries: List[Dict[str, str]] = []

    def add(source: str, raw: str, product: str = "",
            version: str = "") -> None:
        raw = " ".join(str(raw or "").split())[:200]
        product = str(product or "").strip()[:80]
        version = str(version or "").strip()[:80]
        if not (raw or product or version):
            return
        for item in entries:
            if (item["source"].lower(), item["product"].lower(),
                    item["version"]) == (source.lower(), product.lower(),
                                         version):
                return
        entries.append({
            "source": source,
            "product": product,
            "version": version,
            "raw": raw,
        })

    for header_name, source in (
            ("server", "Server"),
            ("x-powered-by", "X-Powered-By"),
            ("x-generator", "X-Generator")):
        value = _header(obs, header_name)
        if not value:
            continue
        for product, version in _token_fingerprints(value):
            add(source, f"{product}/{version}" if version else product,
                product, version)
    aspnet = _header(obs, "x-aspnet-version")
    if aspnet:
        product, version = _token_fingerprints(aspnet)[0]
        add("X-AspNet-Version", aspnet, "ASP.NET",
            version or product)
    mvc = _header(obs, "x-aspnetmvc-version")
    if mvc:
        product, version = _token_fingerprints(mvc)[0]
        add("X-AspNetMvc-Version", mvc, "ASP.NET MVC",
            version or product)
    text = _body_text(body)
    if text:
        for tag in _META_TAG_RE.findall(text):
            name = _META_NAME_RE.search(tag)
            if not name:
                continue
            meta_name = next((group for group in name.groups() if group),
                             "").strip().lower()
            if meta_name != "generator":
                continue
            content = _META_CONTENT_RE.search(tag)
            if not content:
                continue
            raw = next((group for group in content.groups() if group),
                       "").strip()
            product, version = _generator_fingerprint(raw)
            add("meta generator", raw, product, version)
    return entries


def fingerprint_summary(fingerprints: Any) -> str:
    """One-line version fingerprint summary for text reports."""
    if not isinstance(fingerprints, list) or not fingerprints:
        return ""
    bits: List[str] = []
    for item in fingerprints:
        if not isinstance(item, dict):
            continue
        source = str(item.get("source") or "header")
        product = str(item.get("product") or "").strip()
        version = str(item.get("version") or "").strip()
        label = " ".join(part for part in (product, version) if part)
        if not label:
            label = str(item.get("raw") or "").strip()
        if label:
            bits.append(f"{source}: {label}")
    return "; ".join(bits)


# --------------------------------------------------------------------------- #
# Checks and issues
# --------------------------------------------------------------------------- #
def _check(check_id: str, label: str, status: str, detail: str) -> Dict[str, Any]:
    return {
        "id": check_id,
        "label": label,
        "status": status,
        "detail": detail,
    }


def _issue(rule: str, title: str, detail: str, check_id: str) -> Dict[str, Any]:
    return {
        "rule": rule,
        "title": title,
        "detail": detail,
        "confidence": CONFIDENCE_HIGH,
        "check": check_id,
    }


def check_summary(check: Any) -> str:
    """One-line HTTP check description for text reports."""
    if not isinstance(check, dict):
        return ""
    return (f"{check.get('id') or 'check'}: "
            f"{check.get('status') or 'unknown'} - "
            f"{check.get('detail') or ''}")


def inspect_http_response(obs: Any, body: Any = b"",
                          *, scheme: str = "http") -> Dict[str, Any]:
    """Build the passive HTTP audit block for one GET / response."""
    scheme = "https" if str(scheme or "").lower() == "https" else "http"
    status = int(getattr(obs, "status", 0) or 0)
    title = parse_html_title(body)
    location = redirect_location(obs)
    https_redirect = bool(
        scheme == "http" and location.lower().startswith("https://"))
    cookies = [parse_cookie(value) for value in extract_set_cookies(obs)]
    fingerprints = fingerprint_http(obs, body)

    checks: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []

    if title:
        checks.append(_check("title", "Page title", "ok",
                             f"Page title: {title}."))
    else:
        checks.append(_check(
            "title", "Page title", "ok",
            "No HTML <title> element was found in the GET / body."))

    if scheme == "http":
        if https_redirect:
            checks.append(_check(
                "https-redirect", "Redirect to HTTPS", "ok",
                f"HTTP redirects to HTTPS ({location})."))
        elif location:
            detail = f"HTTP redirects to {location}, not HTTPS."
            checks.append(_check(
                "https-redirect", "Redirect to HTTPS", "issue", detail))
            issues.append(_issue(
                "http-no-https-redirect",
                "HTTP does not redirect to HTTPS", detail,
                "https-redirect"))
        else:
            detail = f"HTTP {status or 'response'} does not redirect to HTTPS."
            checks.append(_check(
                "https-redirect", "Redirect to HTTPS", "issue", detail))
            issues.append(_issue(
                "http-no-https-redirect",
                "HTTP does not redirect to HTTPS", detail,
                "https-redirect"))

    present_headers: List[str] = []
    missing_headers: List[str] = []
    missing_labels: List[str] = []
    for meta in SECURITY_HEADERS:
        header_name = meta["header"]
        label = meta["label"]
        value = _header(obs, header_name)
        if meta["https_only"] and scheme != "https":
            if value:
                present_headers.append(header_name)
            checks.append(_check(
                f"header-{meta['id']}", label, "not_applicable",
                f"{label} applies only to HTTPS responses; plain HTTP is "
                "not checked."))
            continue
        if value:
            present_headers.append(header_name)
            checks.append(_check(
                f"header-{meta['id']}", label, "ok",
                f"{label} header is present."))
        else:
            missing_headers.append(header_name)
            missing_labels.append(label)
            checks.append(_check(
                f"header-{meta['id']}", label, "issue",
                f"{label} header is missing."))
    if missing_headers:
        detail = ("Missing security headers: "
                  + ", ".join(missing_headers) + ".")
        issues.append(_issue(
            "http-missing-security-headers",
            "Missing HTTP security headers", detail,
            "security-headers"))

    if not cookies:
        checks.append(_check(
            "cookies", "Cookie attributes", "ok",
            "No Set-Cookie headers were present in the GET / response."))
    else:
        summary = cookie_summary(cookies)
        insecure = any(cookie.get("missing") for cookie in cookies)
        detail = ("Cookie attributes missing: " + summary + "."
                  if insecure else
                  "Cookies set with Secure, HttpOnly, and SameSite: "
                  + summary + ".")
        checks.append(_check(
            "cookies", "Cookie attributes",
            "issue" if insecure else "ok", detail))
        if insecure:
            issues.append(_issue(
                "http-cookie-insecure",
                "Cookie missing security attributes", detail, "cookies"))

    version_bits = [item for item in fingerprints if item.get("version")]
    if version_bits:
        summary = fingerprint_summary(version_bits)
        detail = f"Version disclosed: {summary}."
        checks.append(_check(
            "version-fingerprint", "Version fingerprint", "issue", detail))
        issues.append(_issue(
            "http-version-disclosure", "HTTP version disclosed",
            detail, "version-fingerprint"))
    elif fingerprints:
        summary = fingerprint_summary(fingerprints)
        checks.append(_check(
            "version-fingerprint", "Version fingerprint", "ok",
            f"Product disclosed without a version: {summary}."))
    else:
        checks.append(_check(
            "version-fingerprint", "Version fingerprint", "ok",
            "No server or framework version was disclosed in headers or "
            "meta generator."))

    return {
        "scheme": scheme,
        "status": status,
        "title": title,
        "redirect_location": location,
        "https_redirect": https_redirect,
        "security_headers": {
            "present": present_headers,
            "missing": missing_headers,
        },
        "cookies": cookies,
        "fingerprints": fingerprints,
        "checks": checks,
        "issues": issues,
        "note": HTTP_SAFETY_NOTE,
    }
