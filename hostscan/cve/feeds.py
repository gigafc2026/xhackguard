"""Fetch and normalize external CVE feeds (NVD, CISA KEV, FIRST EPSS,
vendor advisories). Parsers are pure functions for offline testing."""

from __future__ import annotations

import html as html_lib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .cpe import cpe_effective_version, parse_cpe23
from .versions import compare_versions, version_branch, version_sort_key

USER_AGENT = "xhackguard-hostscan/2.0 (external CVE matching)"
MAX_FETCH_BYTES = 32 * 1024 * 1024

DEFAULT_NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json")
DEFAULT_EPSS_API = "https://api.first.org/data/v1/epss"
DEFAULT_NGINX_ADVISORY_URL = "https://nginx.org/en/security_advisories.html"
DEFAULT_APACHE_ADVISORY_URL = (
    "https://httpd.apache.org/security/vulnerabilities-httpd.json")
DEFAULT_SOURCES = {
    "nvd": DEFAULT_NVD_API,
    "kev": DEFAULT_KEV_URL,
    "epss": DEFAULT_EPSS_API,
    "vendor_nginx": DEFAULT_NGINX_ADVISORY_URL,
    "vendor_apache_httpd": DEFAULT_APACHE_ADVISORY_URL,
}


class CveFeedError(Exception):
    """External feed could not be fetched or parsed."""


def _loads_json(raw, label: str):
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
        return json.loads(text)
    except (ValueError, UnicodeDecodeError) as exc:
        raise CveFeedError(f"{label} response is not valid JSON: {exc}") from None


def default_fetch(url: str, headers: Optional[Dict[str, str]] = None, *,
                  timeout: float = 20.0, max_retries: int = 1,
                  sleep: Callable[[float], None] = time.sleep) -> bytes:
    """HTTP GET with small retry/backoff for 429/503 and network errors."""
    request_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/html;q=0.9, */*;q=0.5",
    }
    if headers:
        request_headers.update(headers)
    last_error = "unknown error"
    for attempt in range(max(0, int(max_retries)) + 1):
        request = urllib.request.Request(
            url, headers=request_headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(MAX_FETCH_BYTES + 1)
            if len(data) > MAX_FETCH_BYTES:
                raise CveFeedError(f"response from {url} is too large")
            return data
        except CveFeedError:
            raise
        except urllib.error.HTTPError as exc:
            retry_after = ""
            if exc.headers:
                retry_after = exc.headers.get("Retry-After", "") or ""
            last_error = f"HTTP {exc.code} {exc.reason}"
            try:
                exc.close()
            except Exception:
                pass
            if exc.code not in (429, 503) or attempt >= max_retries:
                break
            wait = 1.0 * (attempt + 1)
            try:
                wait = min(float(retry_after), 10.0)
            except ValueError:
                pass
            if sleep:
                sleep(wait)
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt >= max_retries:
                break
            if sleep:
                sleep(1.0 * (attempt + 1))
    raise CveFeedError(f"GET {url} failed: {last_error}")


# --------------------------------------------------------------------------- #
# NVD CVE API 2.0
# --------------------------------------------------------------------------- #
def extract_cvss(metrics: Any) -> Dict[str, Any]:
    """Pick the best available CVSS metric (v4 > v3.1 > v3.0 > v2)."""
    if not isinstance(metrics, dict):
        return {"score": None, "severity": "", "vector": "", "version": ""}
    for key, label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not isinstance(entries, list) or not entries:
            continue
        entry = next(
            (item for item in entries
             if isinstance(item, dict)
             and str(item.get("type") or "").lower() == "primary"),
            entries[0])
        if not isinstance(entry, dict):
            continue
        data = entry.get("cvssData") if isinstance(entry.get("cvssData"), dict) else {}
        try:
            score = float(data.get("baseScore"))
        except (TypeError, ValueError):
            score = None
        if score is None:
            continue
        severity = str(data.get("baseSeverity")
                       or entry.get("baseSeverity") or "").upper()
        if not severity:
            if score >= 9.0:
                severity = "CRITICAL"
            elif score >= 7.0:
                severity = "HIGH"
            elif score >= 4.0:
                severity = "MEDIUM"
            else:
                severity = "LOW"
        return {
            "score": score,
            "severity": severity,
            "vector": str(data.get("vectorString") or ""),
            "version": label,
        }
    return {"score": None, "severity": "", "vector": "", "version": ""}


def _walk_cpe_matches(nodes, complex_flag: bool = False):
    """Yield (cpeMatch, conditional) from NVD configuration nodes.

    Configurations with AND operators, child nodes or multiple top-level
    nodes are marked conditional. Negated nodes are skipped.
    """
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        if bool(node.get("negate")):
            continue
        operator = str(node.get("operator") or "OR").upper()
        next_complex = complex_flag or operator == "AND"
        for match in node.get("cpeMatch") or []:
            if isinstance(match, dict):
                yield match, next_complex
        children = node.get("children") or []
        if children:
            # Nested child nodes add platform conditions; mark conditional.
            yield from _walk_cpe_matches(children, True)


def _affected_entry(match: Dict[str, Any],
                    conditional: bool) -> Optional[Dict[str, Any]]:
    criteria = str(match.get("criteria") or "").strip()
    cpe = parse_cpe23(criteria)
    if cpe is None:
        return None
    return {
        "criteria": criteria,
        "version": cpe_effective_version(cpe),
        "update": str(cpe.get("update") or ""),
        "version_start_including": str(match.get("versionStartIncluding") or ""),
        "version_start_excluding": str(match.get("versionStartExcluding") or ""),
        "version_end_including": str(match.get("versionEndIncluding") or ""),
        "version_end_excluding": str(match.get("versionEndExcluding") or ""),
        "conditional": bool(conditional),
    }


def normalize_nvd_cve(cve: Dict[str, Any], ref) -> Optional[Dict[str, Any]]:
    """Turn one NVD ``cve`` object into a compact record for a product ref.

    Returns None when the CVE has no affected configuration for the product.
    """
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "").strip().upper()
    if not cve_id:
        return None
    description = ""
    descriptions = cve.get("descriptions") or []
    for item in descriptions:
        if (isinstance(item, dict)
                and str(item.get("lang") or "").lower() in ("en", "eng")
                and item.get("value")):
            description = str(item["value"]).strip()
            break
    if not description:
        for item in descriptions:
            if isinstance(item, dict) and item.get("value"):
                description = str(item["value"]).strip()
                break
    ref_vendor = str(ref.vendor or "").lower()
    ref_product = str(ref.product or "").lower()
    affected: List[Dict[str, Any]] = []
    seen = set()
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        nodes = config.get("nodes") or []
        if not isinstance(nodes, list):
            continue
        config_complex = len(nodes) > 1
        for match, complex_flag in _walk_cpe_matches(nodes, config_complex):
            if match.get("vulnerable") is not True:
                continue
            entry = _affected_entry(match, complex_flag)
            if entry is None:
                continue
            cpe = parse_cpe23(entry["criteria"])
            if cpe is None:
                continue
            if cpe["vendor"] != ref_vendor or cpe["product"] != ref_product:
                continue
            key = (
                entry["criteria"], entry["version"],
                entry["version_start_including"],
                entry["version_start_excluding"],
                entry["version_end_including"],
                entry["version_end_excluding"],
                entry["conditional"],
            )
            if key in seen:
                continue
            seen.add(key)
            affected.append(entry)
    if not affected:
        return None
    references: List[Dict[str, Any]] = []
    vendor_advisories: List[Dict[str, Any]] = []
    for item in cve.get("references") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        raw_tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        tags = [str(tag) for tag in raw_tags if tag]
        entry = {
            "url": url,
            "source": str(item.get("source") or ""),
            "tags": tags,
        }
        if len(references) < 20:
            references.append(entry)
        normalized_tags = {tag.lower().replace("-", " ").strip()
                           for tag in tags}
        if "vendor advisory" in normalized_tags and len(vendor_advisories) < 10:
            vendor_advisories.append({
                "url": url, "source": entry["source"], "tags": tags,
            })
    cwes: List[str] = []
    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            if not isinstance(desc, dict):
                continue
            value = str(desc.get("value") or "").strip().upper()
            if value.startswith("CWE-") and value not in cwes:
                cwes.append(value)
    cvss = extract_cvss(cve.get("metrics"))
    return {
        "id": cve_id,
        "description": description[:4000],
        "published": str(cve.get("published") or ""),
        "last_modified": str(cve.get("lastModified") or ""),
        "cvss_score": cvss["score"],
        "cvss_severity": cvss["severity"],
        "cvss_vector": cvss["vector"],
        "cvss_version": cvss["version"],
        "cwes": cwes,
        "affected": affected,
        "references": references,
        "vendor_advisories": vendor_advisories,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def normalize_nvd_payload(payload: Any, ref, *,
                          fetched_at: Optional[float] = None) -> Dict[str, Any]:
    """Build a cache document from an NVD API response."""
    if not isinstance(payload, dict):
        raise CveFeedError("NVD payload is not a JSON object")
    records: Dict[str, Dict[str, Any]] = {}
    for item in payload.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        record = normalize_nvd_cve(cve, ref)
        if record is not None:
            records[record["id"]] = record
    return {
        "source": "nvd",
        "source_url": DEFAULT_NVD_API,
        "vendor": ref.vendor,
        "product": ref.product,
        "fetched_at": float(fetched_at if fetched_at is not None else time.time()),
        "count": len(records),
        "cves": [records[cve_id] for cve_id in sorted(records)],
    }


def fetch_nvd_product(ref, http_get: Callable, *,
                      base_url: str = DEFAULT_NVD_API,
                      api_key: str = "", page_size: int = 2000,
                      max_pages: int = 10, pace: Optional[Callable[[], None]] = None,
                      now: Optional[float] = None) -> Dict[str, Any]:
    """Download all NVD CVEs matching a CPE product (with pagination)."""
    if page_size <= 0 or page_size > 2000:
        page_size = 2000
    headers = {"apiKey": api_key} if api_key else {}
    records: Dict[str, Dict[str, Any]] = {}
    start = 0
    pages = 0
    total = None
    while pages < max(1, int(max_pages)):
        params = {
            "virtualMatchString": f"cpe:2.3:{ref.part}:{ref.vendor}:{ref.product}",
            "resultsPerPage": page_size,
            "startIndex": start,
        }
        separator = "&" if "?" in base_url else "?"
        url = base_url + separator + urllib.parse.urlencode(params)
        if pace:
            pace()
        raw = http_get(url, headers)
        payload = _loads_json(raw, "NVD")
        if not isinstance(payload, dict):
            raise CveFeedError("NVD payload is not a JSON object")
        items = payload.get("vulnerabilities") or []
        if not isinstance(items, list):
            items = []
        for item in items:
            if not isinstance(item, dict):
                continue
            cve = item.get("cve")
            if not isinstance(cve, dict):
                continue
            record = normalize_nvd_cve(cve, ref)
            if record is not None:
                records[record["id"]] = record
        try:
            total = int(payload.get("totalResults") or 0)
        except (TypeError, ValueError):
            total = 0
        pages += 1
        start += len(items)
        if not items or start >= total:
            break
    return {
        "source": "nvd",
        "source_url": base_url,
        "vendor": ref.vendor,
        "product": ref.product,
        "fetched_at": float(now if now is not None else time.time()),
        "count": len(records),
        "total_results": int(total or 0),
        "pages": pages,
        "cves": [records[cve_id] for cve_id in sorted(records)],
    }
# --------------------------------------------------------------------------- #
# CISA KEV
# --------------------------------------------------------------------------- #
def parse_kev_payload(payload: Any, *, fetched_at: Optional[float] = None,
                      source_url: str = DEFAULT_KEV_URL) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise CveFeedError("KEV payload is not a JSON object")
    vulns: Dict[str, Dict[str, Any]] = {}
    for item in payload.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve:
            continue
        vulns[cve] = {
            "cve": cve,
            "vendor": str(item.get("vendorProject") or ""),
            "product": str(item.get("product") or ""),
            "name": str(item.get("vulnerabilityName") or ""),
            "date_added": str(item.get("dateAdded") or ""),
            "due_date": str(item.get("dueDate") or ""),
            "required_action": str(item.get("requiredAction") or ""),
            "ransomware": str(item.get("knownRansomwareCampaignUse") or ""),
            "notes": str(item.get("notes") or ""),
            "cwes": [str(c) for c in (item.get("cwes") or []) if c],
            "short_description": str(item.get("shortDescription") or ""),
        }
    return {
        "source": "cisa_kev",
        "source_url": source_url,
        "fetched_at": float(fetched_at if fetched_at is not None else time.time()),
        "catalog_version": str(payload.get("catalogVersion") or ""),
        "date_released": str(payload.get("dateReleased") or ""),
        "count": len(vulns),
        "vulnerabilities": {cve: vulns[cve] for cve in sorted(vulns)},
    }


def fetch_kev(http_get: Callable, *, base_url: str = DEFAULT_KEV_URL,
              now: Optional[float] = None) -> Dict[str, Any]:
    raw = http_get(base_url, {})
    payload = _loads_json(raw, "KEV")
    return parse_kev_payload(payload, fetched_at=now, source_url=base_url)


# --------------------------------------------------------------------------- #
# FIRST EPSS
# --------------------------------------------------------------------------- #
def parse_epss_payload(payload: Any, *,
                       fetched_at: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    if not isinstance(payload, dict):
        raise CveFeedError("EPSS payload is not a JSON object")
    stamp = float(fetched_at if fetched_at is not None else time.time())
    entries: Dict[str, Dict[str, Any]] = {}
    for item in payload.get("data") or []:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or "").strip().upper()
        if not cve:
            continue
        try:
            score = float(item.get("epss"))
            percentile = float(item.get("percentile"))
        except (TypeError, ValueError):
            continue
        entries[cve] = {
            "score": score,
            "percentile": percentile,
            "date": str(item.get("date") or ""),
            "fetched_at": stamp,
        }
    return entries


def fetch_epss(cve_ids: Iterable[str], http_get: Callable, *,
               base_url: str = DEFAULT_EPSS_API, batch_size: int = 100,
               now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    """Fetch EPSS scores in batches (API limits the cve parameter length)."""
    entries: Dict[str, Dict[str, Any]] = {}
    ids = sorted({str(cve).strip().upper() for cve in cve_ids
                  if str(cve).strip()})
    batch_size = max(1, min(int(batch_size), 100))
    for index in range(0, len(ids), batch_size):
        batch = ids[index:index + batch_size]
        separator = "&" if "?" in base_url else "?"
        url = (base_url + separator
               + urllib.parse.urlencode({"cve": ",".join(batch)}))
        raw = http_get(url, {})
        payload = _loads_json(raw, "EPSS")
        entries.update(parse_epss_payload(payload, fetched_at=now))
    return entries


# --------------------------------------------------------------------------- #
# Vendor advisories: nginx.org
# --------------------------------------------------------------------------- #
def _html_to_text(text: str) -> str:
    plain = html_lib.unescape(re.sub(r"<[^>]+>", " ", str(text or "")))
    return " ".join(plain.replace("\xa0", " ").split())


def parse_nginx_advisories(
        html_text: str, *,
        source_url: str = DEFAULT_NGINX_ADVISORY_URL) -> Dict[str, Dict[str, Any]]:
    """Parse nginx.org security advisory list into records keyed by CVE.

    Each list item has a title, an ``Advisory`` link, CVE links and lines
    ``Not vulnerable: 1.31.9+, 1.30.7+`` / ``Vulnerable: 1.19.7-1.31.8``.
    """
    records: Dict[str, Dict[str, Any]] = {}
    raw = str(html_text or "")
    items = re.findall(r"<li>\s*<p>(.*?)</p>\s*</li>", raw, re.S | re.I)
    for item in items:
        cves = sorted({match.upper() for match in
                       re.findall(r"\bCVE-\d{4}-\d{4,}\b", item, re.I)})
        if not cves:
            continue
        anchors = re.findall(
            r'<a\s+[^>]*?href\s*=\s*"([^"]+)"[^>]*>(.*?)</a>',
            item, re.S | re.I)
        advisory_url = ""
        for href, label in anchors:
            href_clean = html_lib.unescape(href).strip()
            label_clean = _html_to_text(label).lower()
            low_href = href_clean.lower()
            if "cve.org" in low_href or "cve.mitre.org" in low_href:
                continue
            if "advisory" in label_clean:
                advisory_url = href_clean
                break
        if not advisory_url:
            for href, label in anchors:
                href_clean = html_lib.unescape(href).strip()
                label_clean = _html_to_text(label).lower()
                low_href = href_clean.lower()
                if "cve.org" in low_href or "cve.mitre.org" in low_href:
                    continue
                if "patch" in label_clean or low_href.endswith((".txt", ".asc", ".sig")):
                    continue
                advisory_url = href_clean
                break
        if not advisory_url:
            advisory_url = source_url
        broken = re.sub(r"<br\s*/?>", "\n", item, flags=re.I)
        plain = html_lib.unescape(re.sub(r"<[^>]+>", " ", broken))
        plain = plain.replace("\xa0", " ")
        lines = [" ".join(line.split()) for line in plain.splitlines()]
        lines = [line for line in lines if line]
        title = lines[0] if lines else ""
        if title.lower() == "advisory":
            title = ""
        fixes: List[str] = []
        vulnerable_all = False
        ranges: List[List[str]] = []
        vuln_segment = ""
        for line in lines:
            low = line.lower()
            if low.startswith("not vulnerable:"):
                fixes = re.findall(
                    r"(\d+(?:\.\d+)+)\s*\+", line.split(":", 1)[1])
            elif low.startswith("vulnerable:"):
                vuln_segment = line.split(":", 1)[1].strip()
        if vuln_segment:
            if re.search(r"\ball\b", vuln_segment, re.I):
                vulnerable_all = True
            for piece in re.split(r"[,;]", vuln_segment):
                piece = piece.strip()
                if not piece or re.search(r"\ball\b", piece, re.I):
                    continue
                version_range = re.search(
                    r"(\d+(?:\.\d+)+)\s*-\s*(\d+(?:\.\d+)+)", piece)
                if version_range:
                    ranges.append([version_range.group(1), version_range.group(2)])
                    continue
                for single in re.findall(r"\d+(?:\.\d+)+", piece):
                    ranges.append([single, single])
        if not ranges and not vulnerable_all:
            continue
        record = {
            "cve": cves[0],
            "title": title,
            "advisory_url": advisory_url,
            "source": "nginx.org",
            "source_url": source_url,
            "not_vulnerable": fixes,
            "vulnerable_ranges": ranges,
            "vulnerable_all": vulnerable_all,
        }
        for cve in cves:
            records.setdefault(cve, dict(record, cve=cve))
    return {cve: records[cve] for cve in sorted(records)}


def nginx_advisory_verdict(version: str,
                           record: Dict[str, Any]) -> Optional[bool]:
    """Return True/False (affected) for an nginx.org advisory record.

    A version is not affected when it is at or above the newest fix, or when
    it is on the same major.minor branch as a fix and at/above that fix.
    """
    if not isinstance(record, dict):
        return None
    version = str(version or "").strip()
    if not version:
        return None
    try:
        in_range = bool(record.get("vulnerable_all"))
        if not in_range:
            for pair in record.get("vulnerable_ranges") or []:
                if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                    continue
                low, high = str(pair[0]), str(pair[1])
                if (compare_versions(version, low) >= 0
                        and compare_versions(version, high) <= 0):
                    in_range = True
                    break
        if not in_range:
            return False
        fixes = [str(item) for item in (record.get("not_vulnerable") or [])
                 if str(item).strip()]
        if not fixes:
            return True
        fixes = sorted(fixes, key=version_sort_key)
        if compare_versions(version, fixes[-1]) >= 0:
            return False
        branch = version_branch(version)
        if branch is not None:
            for fix in fixes:
                if (version_branch(fix) == branch
                        and compare_versions(version, fix) >= 0):
                    return False
        return True
    except (TypeError, ValueError):
        return None


def fetch_vendor_nginx(
        http_get: Callable, *, base_url: str = DEFAULT_NGINX_ADVISORY_URL,
        now: Optional[float] = None) -> Dict[str, Any]:
    raw = http_get(base_url, {})
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    advisories = parse_nginx_advisories(text, source_url=base_url)
    if not advisories:
        raise CveFeedError(
            "no nginx advisories parsed from vendor page (format may have changed)")
    return {
        "source": "vendor_nginx",
        "source_url": base_url,
        "fetched_at": float(now if now is not None else time.time()),
        "count": len(advisories),
        "advisories": advisories,
    }


# --------------------------------------------------------------------------- #
# Vendor advisories: httpd.apache.org
# --------------------------------------------------------------------------- #
def _dedupe_ranges(ranges: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    unique: List[Dict[str, Any]] = []
    seen = set()
    for item in ranges:
        key = (
            item.get("start"), bool(item.get("start_inclusive")),
            item.get("end"), bool(item.get("end_inclusive")),
            bool(item.get("uncertain")),
        )
        if key in seen:
            continue
        if item.get("start") is None and item.get("end") is None:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _apache_v5_record(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    meta = item.get("cveMetadata") or {}
    cve = str(meta.get("cveId") or "").strip().upper()
    if not cve:
        return None
    cna = (item.get("containers") or {}).get("cna") or {}
    title = _html_to_text(str(cna.get("title") or ""))
    ranges: List[Dict[str, Any]] = []
    uncertain = False
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pname = str(aff.get("product") or "").lower()
        vname = str(aff.get("vendor") or "").lower()
        if "http server" not in pname and "httpd" not in pname:
            continue
        if vname and "apache" not in vname:
            continue
        for ver in aff.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            if str(ver.get("status") or "").lower() != "affected":
                continue
            start = str(ver.get("version") or "").strip()
            if start in ("0", "*"):
                start = None
            less_than = str(ver.get("lessThan") or "").strip()
            less_than_eq = str(ver.get("lessThanOrEqual") or "").strip()
            if less_than:
                ranges.append({
                    "start": start, "start_inclusive": True,
                    "end": less_than, "end_inclusive": False,
                    "uncertain": False,
                })
            elif less_than_eq:
                ranges.append({
                    "start": start, "start_inclusive": True,
                    "end": less_than_eq, "end_inclusive": True,
                    "uncertain": False,
                })
            elif start:
                ranges.append({
                    "start": start, "start_inclusive": True,
                    "end": start, "end_inclusive": True,
                    "uncertain": False,
                })
    ranges = _dedupe_ranges(ranges)
    if not ranges:
        return None
    advisory_url = ""
    for ref_item in cna.get("references") or []:
        if not isinstance(ref_item, dict):
            continue
        tags = {str(tag).lower().replace("-", " ").strip()
                for tag in (ref_item.get("tags") or [])}
        if "vendor advisory" in tags and ref_item.get("url"):
            advisory_url = str(ref_item["url"]).strip()
            break
    if not advisory_url:
        advisory_url = "https://httpd.apache.org/security/vulnerabilities_24.html"
    return {
        "cve": cve,
        "title": title,
        "advisory_url": advisory_url,
        "source": "httpd.apache.org",
        "affected_ranges": ranges,
        "uncertain": uncertain,
    }


def _apache_v4_record(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    meta = item.get("CVE_data_meta") or {}
    cve = str(meta.get("ID") or "").strip().upper()
    if not cve:
        return None
    title = _html_to_text(str(meta.get("TITLE") or ""))
    ranges: List[Dict[str, Any]] = []
    uncertain = False
    affects = item.get("affects") if isinstance(item.get("affects"), dict) else {}
    vendor = affects.get("vendor") if isinstance(affects.get("vendor"), dict) else {}
    for vendor_data in vendor.get("vendor_data") or []:
        if not isinstance(vendor_data, dict):
            continue
        vendor_name = str(vendor_data.get("vendor_name") or "").lower()
        if vendor_name and "apache" not in vendor_name:
            continue
        product = vendor_data.get("product") if isinstance(vendor_data.get("product"), dict) else {}
        for product_data in product.get("product_data") or []:
            if not isinstance(product_data, dict):
                continue
            pname = str(product_data.get("product_name") or "").lower()
            if "http server" not in pname and "httpd" not in pname:
                continue
            version = product_data.get("version") if isinstance(product_data.get("version"), dict) else {}
            for ver in version.get("version_data") or []:
                if not isinstance(ver, dict):
                    continue
                value = str(ver.get("version_value") or "").strip()
                op = str(ver.get("version_affected") or "").strip()
                if not value:
                    continue
                if op in ("=", "?="):
                    flag = op == "?="
                    if flag:
                        uncertain = True
                    ranges.append({
                        "start": value, "start_inclusive": True,
                        "end": value, "end_inclusive": True,
                        "uncertain": flag,
                    })
                elif op == "<=":
                    ranges.append({
                        "start": None, "start_inclusive": True,
                        "end": value, "end_inclusive": True,
                        "uncertain": False,
                    })
                elif op == "<":
                    ranges.append({
                        "start": None, "start_inclusive": True,
                        "end": value, "end_inclusive": False,
                        "uncertain": False,
                    })
                elif op == ">=":
                    ranges.append({
                        "start": value, "start_inclusive": True,
                        "end": None, "end_inclusive": False,
                        "uncertain": False,
                    })
                elif op == "!<":
                    uncertain = True
                    ranges.append({
                        "start": value, "start_inclusive": True,
                        "end": None, "end_inclusive": False,
                        "uncertain": True,
                    })
    ranges = _dedupe_ranges(ranges)
    if not ranges:
        return None
    return {
        "cve": cve,
        "title": title,
        "advisory_url": "https://httpd.apache.org/security/vulnerabilities_24.html",
        "source": "httpd.apache.org",
        "affected_ranges": ranges,
        "uncertain": uncertain,
    }


def parse_apache_advisories(payload: Any) -> Dict[str, Dict[str, Any]]:
    """Parse Apache httpd vendor JSON (legacy CVE JSON 4 + CVE JSON 5)."""
    data = payload
    if isinstance(data, (str, bytes)):
        data = _loads_json(data, "Apache advisory")
    if isinstance(data, dict):
        selected = None
        for key in ("vulnerabilities", "advisories", "records"):
            if isinstance(data.get(key), list):
                selected = data[key]
                break
        if selected is None:
            raise CveFeedError(
                "Apache advisory payload has no vulnerabilities list")
        data = selected
    if not isinstance(data, list):
        raise CveFeedError("Apache advisory payload is not a JSON list")
    records: Dict[str, Dict[str, Any]] = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        record = None
        if "cveMetadata" in item:
            record = _apache_v5_record(item)
        elif "CVE_data_meta" in item:
            record = _apache_v4_record(item)
        if record is not None:
            records.setdefault(record["cve"], record)
    return {cve: records[cve] for cve in sorted(records)}


def apache_advisory_verdict(version: str,
                            record: Dict[str, Any]) -> Tuple[Optional[bool], bool]:
    """Return (affected, uncertain) for an httpd.apache.org record."""
    if not isinstance(record, dict):
        return None, False
    version = str(version or "").strip()
    if not version:
        return None, False
    uncertain_hit = False
    for rng in record.get("affected_ranges") or []:
        if not isinstance(rng, dict):
            continue
        start = rng.get("start")
        end = rng.get("end")
        if start is None and end is None:
            continue
        try:
            if start is not None:
                cmp_start = compare_versions(version, str(start))
                if rng.get("start_inclusive", True):
                    if cmp_start < 0:
                        continue
                elif cmp_start <= 0:
                    continue
            if end is not None:
                cmp_end = compare_versions(version, str(end))
                if rng.get("end_inclusive", True):
                    if cmp_end > 0:
                        continue
                elif cmp_end >= 0:
                    continue
        except (TypeError, ValueError):
            continue
        if rng.get("uncertain"):
            uncertain_hit = True
        else:
            return True, False
    if uncertain_hit:
        return True, True
    return False, False


def fetch_vendor_apache(
        http_get: Callable, *, base_url: str = DEFAULT_APACHE_ADVISORY_URL,
        now: Optional[float] = None) -> Dict[str, Any]:
    raw = http_get(base_url, {})
    advisories = parse_apache_advisories(raw)
    if not advisories:
        raise CveFeedError(
            "no Apache advisories parsed from vendor JSON (format may have changed)")
    return {
        "source": "vendor_apache_httpd",
        "source_url": base_url,
        "fetched_at": float(now if now is not None else time.time()),
        "count": len(advisories),
        "advisories": advisories,
    }
