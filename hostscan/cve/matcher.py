"""CVE matching engine: cache management, matching and enrichment."""

from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from ..models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CveAssessment,
    CveMatch,
    ServiceInfo,
    iso_utc,
)
from .cache import CveCache, CveCacheError
from .cpe import describe_match as describe_nvd_match
from .cpe import match_affected_entry
from .feeds import (
    DEFAULT_SOURCES,
    apache_advisory_verdict,
    default_fetch,
    fetch_epss,
    fetch_kev,
    fetch_nvd_product,
    fetch_vendor_apache,
    fetch_vendor_nginx,
    nginx_advisory_verdict,
)
from .products import (
    ProductRef,
    has_distro_suffix,
    products_for,
    unmatchable_reason,
)

_LEVEL_RANK = {
    CONFIDENCE_LOW: 0,
    CONFIDENCE_MEDIUM: 1,
    CONFIDENCE_HIGH: 2,
}
_UNSET = object()


# --------------------------------------------------------------------------- #
# Pure matching helpers
# --------------------------------------------------------------------------- #
def match_nvd_record(version: str, record: Any) -> Optional[Dict[str, Any]]:
    """Return the best matching NVD affected entry for a version, or None."""
    if not isinstance(record, dict):
        return None
    matched = []
    for entry in record.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        result = match_affected_entry(version, entry)
        if result is not None:
            matched.append(result)
    if not matched:
        return None
    matched.sort(key=lambda item: (
        1 if item.get("conditional") else 0,
        1 if item.get("wildcard") else 0,
        0 if item.get("kind") == "exact"
        else 1 if item.get("kind") == "range" else 2,
    ))
    return {"entry": matched[0], "matches": matched}


def _merge_vendor_advisories(nvd_record: Optional[Dict[str, Any]],
                             vendor_record: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen = set()
    if isinstance(vendor_record, dict):
        url = str(vendor_record.get("advisory_url") or "").strip()
        if url:
            seen.add(url)
            merged.append({
                "url": url,
                "source": str(vendor_record.get("source") or ""),
                "title": str(vendor_record.get("title") or ""),
                "tags": ["vendor-advisory"],
            })
    if isinstance(nvd_record, dict):
        for item in nvd_record.get("vendor_advisories") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)
            merged.append({
                "url": url,
                "source": str(item.get("source") or ""),
                "title": str(item.get("title") or ""),
                "tags": list(item.get("tags") or []),
            })
    return merged


def _match_service(service: ServiceInfo, ref: ProductRef,
                   nvd_doc: Optional[Dict[str, Any]],
                   vendor_doc: Optional[Dict[str, Any]]) -> Tuple[List[CveMatch], int]:
    """Match one service against NVD and vendor documents for one product."""
    version = str(service.version or "").strip()
    nvd_records = {}
    for record in (nvd_doc or {}).get("cves") or []:
        if isinstance(record, dict) and record.get("id"):
            nvd_records[str(record["id"]).upper()] = record
    advisories = (vendor_doc or {}).get("advisories") or {}
    if not isinstance(advisories, dict):
        advisories = {}
    advisories = {str(key).upper(): value for key, value in advisories.items()
                  if isinstance(value, dict)}
    drafts: List[CveMatch] = []
    suppressed = 0
    for cve_id in sorted(set(nvd_records) | set(advisories)):
        nvd_record = nvd_records.get(cve_id)
        vendor_record = advisories.get(cve_id)
        vendor_verdict: Optional[bool] = None
        vendor_uncertain = False
        if isinstance(vendor_record, dict):
            if ref.vendor_source == "nginx":
                vendor_verdict = nginx_advisory_verdict(version, vendor_record)
            elif ref.vendor_source == "apache_httpd":
                vendor_verdict, vendor_uncertain = apache_advisory_verdict(
                    version, vendor_record)
        nvd_match = (match_nvd_record(version, nvd_record)
                     if nvd_record is not None else None)
        if vendor_verdict is False:
            if nvd_match is not None:
                suppressed += 1
            continue
        if vendor_verdict is not True and nvd_match is None:
            continue

        reasons: List[str] = []
        sources: List[str] = []
        if nvd_match is not None:
            sources.append("nvd")
            reasons.append(describe_nvd_match(nvd_match))
        if vendor_verdict is True:
            sources.append("vendor_advisory")
            source_name = ((vendor_record or {}).get("source")
                           or ref.vendor_source or "vendor")
            reasons.append(
                f"Vendor advisory ({source_name}) affected range matches "
                f"{version}")
        if nvd_match is not None and vendor_verdict is True:
            reasons.append("NVD and vendor advisory agree")

        level = (CONFIDENCE_HIGH
                 if service.confidence == CONFIDENCE_HIGH
                 and service.version_confidence == CONFIDENCE_HIGH
                 else CONFIDENCE_MEDIUM)
        wildcard_only = bool(
            nvd_match is not None
            and nvd_match["entry"].get("wildcard")
            and vendor_verdict is not True)
        caps: List[str] = []
        if (service.confidence != CONFIDENCE_HIGH
                or service.version_confidence != CONFIDENCE_HIGH):
            caps.append(
                "Detection or version confidence is not high; verify manually")
        if has_distro_suffix(service):
            caps.append(
                "Banner has a distribution/build suffix; distro backports "
                "may already include the fix")
        if nvd_match is not None:
            entry = nvd_match["entry"]
            if entry.get("conditional"):
                caps.append(
                    "NVD configuration includes additional platform conditions")
            if entry.get("wildcard") and vendor_verdict is not True:
                caps.append(
                    "NVD CPE entry has no version range (wildcard); "
                    "version match is unconfirmed")
        if vendor_uncertain:
            caps.append(
                "Vendor advisory marks the matching version range as uncertain")
        if caps and _LEVEL_RANK[level] > _LEVEL_RANK[CONFIDENCE_MEDIUM]:
            level = CONFIDENCE_MEDIUM
        if wildcard_only:
            # A product-only NVD CPE with no version range is too weak to
            # call a confirmed version match; keep it as a low-confidence lead.
            level = CONFIDENCE_LOW
        reasons.extend(caps)

        description = ""
        if nvd_record is not None:
            description = str(nvd_record.get("description") or "")
        if not description and isinstance(vendor_record, dict):
            description = str(vendor_record.get("title") or "")
        if not description:
            description = f"Vendor advisory match for {cve_id}"
        matched_entry: Dict[str, Any] = {}
        if nvd_match is not None:
            matched_entry = dict(nvd_match["entry"])
        if vendor_verdict is True and isinstance(vendor_record, dict):
            matched_entry["vendor_affected_ranges"] = list(
                vendor_record.get("affected_ranges")
                or vendor_record.get("vulnerable_ranges") or [])
            matched_entry["vendor_advisory_url"] = str(
                vendor_record.get("advisory_url") or "")
        cvss_score = nvd_record.get("cvss_score") if nvd_record else None
        if cvss_score is not None:
            try:
                cvss_score = float(cvss_score)
            except (TypeError, ValueError):
                cvss_score = None
        draft = CveMatch(
            cve_id=cve_id,
            description=description[:4000],
            confidence=level,
            confidence_reasons=list(dict.fromkeys(reasons)),
            cvss_score=cvss_score,
            cvss_severity=str(nvd_record.get("cvss_severity") or "")
            if nvd_record else "",
            cvss_vector=str(nvd_record.get("cvss_vector") or "")
            if nvd_record else "",
            cvss_version=str(nvd_record.get("cvss_version") or "")
            if nvd_record else "",
            cwes=list(nvd_record.get("cwes") or []) if nvd_record else [],
            match_sources=sources,
            matched_entry=matched_entry,
            vendor_advisories=_merge_vendor_advisories(
                nvd_record, vendor_record if vendor_verdict is True else None),
            references=list(nvd_record.get("references") or [])
            if nvd_record else [],
            nvd_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        )
        drafts.append(draft)
    return drafts, suppressed


def enrich_matches(matches: Iterable[CveMatch],
                   kev_doc: Optional[Dict[str, Any]],
                   epss_doc: Optional[Dict[str, Any]]) -> None:
    """Attach CISA KEV and FIRST EPSS data to matched CVEs in place."""
    kev_map = (kev_doc or {}).get("vulnerabilities") or {}
    if not isinstance(kev_map, dict):
        kev_map = {}
    epss_entries = (epss_doc or {}).get("entries") or {}
    if not isinstance(epss_entries, dict):
        epss_entries = {}
    for match in matches:
        kev_entry = kev_map.get(match.cve_id)
        if isinstance(kev_entry, dict):
            match.kev = {
                "name": str(kev_entry.get("name") or ""),
                "vendor": str(kev_entry.get("vendor") or ""),
                "product": str(kev_entry.get("product") or ""),
                "date_added": str(kev_entry.get("date_added") or ""),
                "due_date": str(kev_entry.get("due_date") or ""),
                "required_action": str(kev_entry.get("required_action") or ""),
                "ransomware": str(kev_entry.get("ransomware") or ""),
                "notes": str(kev_entry.get("notes") or ""),
            }
        epss_entry = epss_entries.get(match.cve_id)
        if isinstance(epss_entry, dict):
            match.epss = {
                "score": epss_entry.get("score"),
                "percentile": epss_entry.get("percentile"),
                "date": str(epss_entry.get("date") or ""),
            }


def match_sort_key(match: CveMatch) -> tuple:
    """Confidence first, then KEV, CVSS score, EPSS score and CVE id."""
    level = _LEVEL_RANK.get(match.confidence, 0)
    cvss = match.cvss_score if match.cvss_score is not None else -1.0
    epss = 0.0
    if isinstance(match.epss, dict):
        try:
            epss = float(match.epss.get("score") or 0.0)
        except (TypeError, ValueError):
            epss = 0.0
    return (-level, 0 if match.kev else 1, -float(cvss), -epss,
            match.cve_id)


# --------------------------------------------------------------------------- #
# Engine: cache management, refresh, enrichment and reporting
# --------------------------------------------------------------------------- #
class CveEngine:
    """Offline-first CVE matcher with optional feed refresh from the network.

    ``fetcher`` is an injectable callable ``fetcher(url, headers) -> bytes``
    used by tests. Without it the built-in urllib downloader is used.
    """

    def __init__(self, cache_dir="cve_cache", *, offline: bool = False,
                 max_age_hours: float = 24.0, sources: Optional[Dict[str, str]] = None,
                 fetcher: Optional[Callable] = None, timeout: float = 20.0,
                 nvd_api_key: Optional[str] = None,
                 now: Any = None, sleep: Optional[Callable[[float], None]] = None,
                 nvd_min_interval: Optional[float] = None):
        self.cache = CveCache(cache_dir)
        self.offline = bool(offline)
        self.max_age = max(0.0, float(max_age_hours)) * 3600.0
        self.sources = dict(DEFAULT_SOURCES)
        if sources:
            self.sources.update(
                {key: str(value) for key, value in sources.items() if value})
        self._fetcher = fetcher
        self.timeout = float(timeout)
        if callable(now):
            self._now = now
        elif now is not None:
            fixed = float(now)
            self._now = lambda: fixed
        else:
            self._now = time.time
        self._sleep = sleep or time.sleep
        key = (nvd_api_key if nvd_api_key is not None
               else os.environ.get("NVD_API_KEY", ""))
        self.nvd_api_key = str(key or "").strip()
        if nvd_min_interval is not None:
            self.nvd_min_interval = max(0.0, float(nvd_min_interval))
        else:
            self.nvd_min_interval = 0.6 if self.nvd_api_key else 6.0
        self._last_nvd_call: Optional[float] = None
        self.warnings: List[str] = []
        self._warning_seen = set()
        self.feed_status: Dict[str, Dict[str, Any]] = {}
        self._product_docs: Dict[str, Optional[Dict[str, Any]]] = {}
        self._vendor_docs: Dict[str, Optional[Dict[str, Any]]] = {}
        self._kev_doc: Any = _UNSET
        self._epss_doc: Any = _UNSET
        self.suppressed_vendor = 0

    # -- small helpers ------------------------------------------------------ #
    def _warn(self, message: str) -> None:
        text = str(message or "").strip()
        if not text or text in self._warning_seen:
            return
        self._warning_seen.add(text)
        self.warnings.append(text)

    def _http_get(self, url: str, headers: Optional[Dict[str, str]] = None) -> bytes:
        if self._fetcher is not None:
            data = self._fetcher(url, headers or {})
        else:
            data = default_fetch(url, headers=headers, timeout=self.timeout,
                                 sleep=self._sleep)
        if isinstance(data, str):
            data = data.encode("utf-8")
        return data

    def _pace_nvd(self) -> None:
        if self.nvd_min_interval <= 0:
            self._last_nvd_call = time.monotonic()
            return
        now = time.monotonic()
        if self._last_nvd_call is not None:
            wait = self.nvd_min_interval - (now - self._last_nvd_call)
            if wait > 0:
                self._sleep(wait)
        self._last_nvd_call = time.monotonic()

    def _fresh(self, doc: Any) -> bool:
        if not isinstance(doc, dict):
            return False
        stamp = doc.get("fetched_at")
        if stamp is None:
            return False
        try:
            return (self._now() - float(stamp)) <= self.max_age
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _doc_count(doc: Any) -> int:
        if not isinstance(doc, dict):
            return 0
        if "count" in doc:
            try:
                return int(doc.get("count") or 0)
            except (TypeError, ValueError):
                return 0
        entries = doc.get("entries")
        if isinstance(entries, dict):
            return len(entries)
        return 0

    def _record_feed(self, key: str, status: str, *, count: int = 0,
                     fetched_at: Any = None, source_url: str = "",
                     error: str = "") -> None:
        stamp = ""
        if fetched_at is not None:
            try:
                stamp = iso_utc(float(fetched_at))
            except (TypeError, ValueError):
                stamp = ""
        self.feed_status[key] = {
            "status": status,
            "count": int(count or 0),
            "fetched_at": stamp,
            "source_url": str(source_url or ""),
            "error": str(error or ""),
        }

    def _read_cache(self, getter: Callable, label: str):
        try:
            return getter()
        except CveCacheError as exc:
            self._warn(f"CVE cache read failed ({label}): {exc}")
            return None

    def _write_cache(self, writer: Callable, label: str) -> None:
        try:
            writer()
        except CveCacheError as exc:
            self._warn(f"CVE cache write failed ({label}): {exc}")

    # -- NVD product feeds -------------------------------------------------- #
    def ensure_product(self, ref: ProductRef) -> Optional[Dict[str, Any]]:
        key = f"nvd:{ref.key}"
        if key in self._product_docs:
            return self._product_docs[key]
        source_url = self.sources["nvd"]
        cached = self._read_cache(lambda: self.cache.read_product(ref), key)
        if cached is not None and self._fresh(cached):
            self._record_feed(
                key, "cache", count=self._doc_count(cached),
                fetched_at=cached.get("fetched_at"),
                source_url=cached.get("source_url") or source_url)
            self._product_docs[key] = cached
            return cached
        if self.offline:
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error="offline cache is older than max age")
                self._product_docs[key] = cached
                return cached
            error = f"offline and no cached NVD data for {ref.key}"
            self._record_feed(
                key, "missing", source_url=source_url,
                error=error)
            self._warn(f"NVD data unavailable for {ref.key}: {error}")
            self._product_docs[key] = None
            return None
        try:
            doc = fetch_nvd_product(
                ref, self._http_get, base_url=source_url,
                api_key=self.nvd_api_key, pace=self._pace_nvd,
                now=self._now())
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error=error)
                self._warn(
                    f"NVD update failed for {ref.key}; using cached data "
                    f"({error})")
                self._product_docs[key] = cached
                return cached
            self._record_feed(key, "error", source_url=source_url,
                              error=error)
            self._warn(f"NVD data unavailable for {ref.key}: {error}")
            self._product_docs[key] = None
            return None
        self._write_cache(lambda: self.cache.write_product(ref, doc), key)
        self._record_feed(
            key, "fetched", count=self._doc_count(doc),
            fetched_at=doc.get("fetched_at"),
            source_url=doc.get("source_url") or source_url)
        self._product_docs[key] = doc
        return doc

    # -- vendor advisory feeds ---------------------------------------------- #
    def ensure_vendor(self, source_key: str) -> Optional[Dict[str, Any]]:
        if not source_key:
            return None
        key = f"vendor:{source_key}"
        if key in self._vendor_docs:
            return self._vendor_docs[key]
        if source_key not in ("nginx", "apache_httpd"):
            return None
        url_key = f"vendor_{source_key}"
        source_url = self.sources.get(url_key, "")
        fetch_func = (fetch_vendor_nginx if source_key == "nginx"
                      else fetch_vendor_apache)
        cached = self._read_cache(
            lambda: self.cache.read_vendor(source_key), key)
        if cached is not None and self._fresh(cached):
            self._record_feed(
                key, "cache", count=self._doc_count(cached),
                fetched_at=cached.get("fetched_at"),
                source_url=cached.get("source_url") or source_url)
            self._vendor_docs[key] = cached
            return cached
        if self.offline:
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error="offline cache is older than max age")
                self._vendor_docs[key] = cached
                return cached
            error = ("offline and no cached vendor advisory data "
                     f"({source_key})")
            self._record_feed(
                key, "missing", source_url=source_url, error=error)
            self._warn(
                f"Vendor advisory data unavailable for {source_key}: {error}")
            self._vendor_docs[key] = None
            return None
        try:
            doc = fetch_func(self._http_get, base_url=source_url,
                             now=self._now())
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error=error)
                self._warn(
                    f"Vendor advisory update failed for {source_key}; using "
                    f"cached data ({error})")
                self._vendor_docs[key] = cached
                return cached
            self._record_feed(key, "error", source_url=source_url, error=error)
            self._warn(
                f"Vendor advisory data unavailable for {source_key}: {error}")
            self._vendor_docs[key] = None
            return None
        self._write_cache(
            lambda: self.cache.write_vendor(source_key, doc), key)
        self._record_feed(
            key, "fetched", count=self._doc_count(doc),
            fetched_at=doc.get("fetched_at"),
            source_url=doc.get("source_url") or source_url)
        self._vendor_docs[key] = doc
        return doc

    # -- KEV and EPSS enrichment feeds ------------------------------------- #
    def ensure_kev(self) -> Optional[Dict[str, Any]]:
        if self._kev_doc is not _UNSET:
            return self._kev_doc
        key = "kev"
        source_url = self.sources["kev"]
        cached = self._read_cache(self.cache.read_kev, key)
        if cached is not None and self._fresh(cached):
            self._record_feed(
                key, "cache", count=self._doc_count(cached),
                fetched_at=cached.get("fetched_at"),
                source_url=cached.get("source_url") or source_url)
            self._kev_doc = cached
            return cached
        if self.offline:
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error="offline cache is older than max age")
                self._kev_doc = cached
                return cached
            error = "offline and no cached CISA KEV data"
            self._record_feed(
                key, "missing", source_url=source_url, error=error)
            self._warn(f"CISA KEV data unavailable: {error}")
            self._kev_doc = None
            return None
        try:
            doc = fetch_kev(self._http_get, base_url=source_url,
                            now=self._now())
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            if cached is not None:
                self._record_feed(
                    key, "stale_cache", count=self._doc_count(cached),
                    fetched_at=cached.get("fetched_at"),
                    source_url=cached.get("source_url") or source_url,
                    error=error)
                self._warn(
                    f"CISA KEV update failed; using cached data ({error})")
                self._kev_doc = cached
                return cached
            self._record_feed(key, "error", source_url=source_url, error=error)
            self._warn(f"CISA KEV data unavailable: {error}")
            self._kev_doc = None
            return None
        self._write_cache(lambda: self.cache.write_kev(doc), key)
        self._record_feed(
            key, "fetched", count=self._doc_count(doc),
            fetched_at=doc.get("fetched_at"),
            source_url=doc.get("source_url") or source_url)
        self._kev_doc = doc
        return doc

    def ensure_epss(self, cve_ids: Iterable[str]) -> Dict[str, Any]:
        ids = sorted({str(cve).strip().upper() for cve in cve_ids
                      if str(cve).strip()})
        key = "epss"
        source_url = self.sources["epss"]
        if self._epss_doc is _UNSET:
            cached = self._read_cache(self.cache.read_epss, key)
            if isinstance(cached, dict) and isinstance(cached.get("entries"), dict):
                if not isinstance(cached.get("checked"), dict):
                    cached["checked"] = {}
                if cached.get("fetched_at") is None:
                    stamps = []
                    for entry in cached["entries"].values():
                        if (isinstance(entry, dict)
                                and isinstance(entry.get("fetched_at"), (int, float))):
                            stamps.append(float(entry["fetched_at"]))
                    for stamp in cached["checked"].values():
                        if isinstance(stamp, (int, float)):
                            stamps.append(float(stamp))
                    cached["fetched_at"] = max(stamps) if stamps else None
                if not cached.get("source_url"):
                    cached["source_url"] = source_url
                self._epss_doc = cached
            else:
                self._epss_doc = {
                    "source": "first_epss",
                    "source_url": source_url,
                    "fetched_at": None,
                    "entries": {},
                    "checked": {},
                }
        doc = self._epss_doc
        entries = doc["entries"]
        checked = doc["checked"]

        def stamp_fresh(value: Any) -> bool:
            if value is None:
                return False
            try:
                return (self._now() - float(value)) <= self.max_age
            except (TypeError, ValueError):
                return False

        def result_fresh(cve: str) -> bool:
            entry = entries.get(cve)
            if isinstance(entry, dict):
                return stamp_fresh(entry.get("fetched_at"))
            # A remembered "checked, no EPSS row" marker is fresh too.
            return cve in checked and stamp_fresh(checked.get(cve))

        missing = [cve for cve in ids if not result_fresh(cve)]
        if missing and not self.offline:
            try:
                stamp = self._now()
                fetched = fetch_epss(missing, self._http_get,
                                     base_url=source_url, now=stamp)
                for cve in missing:
                    entry = fetched.get(cve)
                    if isinstance(entry, dict):
                        entries[cve] = entry
                    else:
                        # No EPSS row: remember the check and drop any stale
                        # score left from an earlier fetch.
                        entries.pop(cve, None)
                    checked[cve] = stamp
                doc["fetched_at"] = stamp
                doc["source_url"] = source_url
                self._write_cache(
                    lambda: self.cache.write_epss(doc), key)
                self._record_feed(
                    key, "fetched", count=len(entries), fetched_at=stamp,
                    source_url=source_url)
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                self._record_feed(
                    key, "stale_cache" if (entries or checked) else "error",
                    count=len(entries), fetched_at=doc.get("fetched_at"),
                    source_url=source_url, error=error)
                self._warn(
                    "EPSS update failed; using cached scores where present "
                    f"({error})")
        elif missing and self.offline:
            error = ("offline and no fresh EPSS check for "
                     f"{len(missing)} CVE(s)")
            self._record_feed(
                key, "stale_cache" if (entries or checked) else "missing",
                count=len(entries), fetched_at=doc.get("fetched_at"),
                source_url=source_url, error=error)
            if not entries and not checked:
                self._warn(f"EPSS data unavailable: {error}")
        else:
            self._record_feed(
                key, "cache", count=len(entries),
                fetched_at=doc.get("fetched_at"), source_url=source_url)
        return doc

    # -- assessment --------------------------------------------------------- #
    def assess_service(self, service: Optional[ServiceInfo]) -> CveAssessment:
        if service is None:
            return CveAssessment(checked=False, reason="no service detected")
        refs = products_for(service)
        version = str(service.version or "")
        if not refs:
            return CveAssessment(
                checked=False, version=version,
                reason=unmatchable_reason(service))
        product_text = ", ".join(ref.key for ref in refs)
        display = ", ".join(dict.fromkeys(ref.display for ref in refs))
        matches_by_id: Dict[str, CveMatch] = {}
        suppressed = 0
        any_data = False
        sources_used: List[str] = []
        for ref in refs:
            nvd_doc = self.ensure_product(ref)
            vendor_doc = (self.ensure_vendor(ref.vendor_source)
                          if ref.vendor_source else None)
            if nvd_doc is not None:
                any_data = True
                sources_used.append("nvd")
            if vendor_doc is not None:
                any_data = True
                sources_used.append(f"vendor:{ref.vendor_source}")
            drafts, suppressed_count = _match_service(
                service, ref, nvd_doc, vendor_doc)
            suppressed += suppressed_count
            for draft in drafts:
                matches_by_id.setdefault(draft.cve_id, draft)
        self.suppressed_vendor += suppressed
        if not any_data:
            return CveAssessment(
                checked=False, product=product_text, display_product=display,
                version=version,
                reason=(f"no CVE feed data available for {product_text} "
                        "(offline cache missing or feed download failed)"),
                sources=sources_used)
        matches = list(matches_by_id.values())
        if matches:
            kev_doc = self.ensure_kev()
            epss_doc = self.ensure_epss([match.cve_id for match in matches])
            enrich_matches(matches, kev_doc, epss_doc)
            matches.sort(key=match_sort_key)
            if kev_doc is not None:
                sources_used.append("cisa_kev")
            if isinstance(epss_doc, dict) and epss_doc.get("entries"):
                sources_used.append("epss")
            reason = f"{len(matches)} CVE match(es) for {display} {version}"
        else:
            reason = (f"no matching CVE for {display} {version} in the "
                      "checked CVE data")
        return CveAssessment(
            checked=True, product=product_text, display_product=display,
            version=version, reason=reason,
            sources=list(dict.fromkeys(sources_used)), matches=matches)

    def summary(self, assessments: Sequence[CveAssessment]) -> Dict[str, Any]:
        items = list(assessments or [])
        matches = [match for item in items for match in (item.matches or [])]
        by_confidence = {CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 0,
                         CONFIDENCE_LOW: 0}
        for match in matches:
            if match.confidence in by_confidence:
                by_confidence[match.confidence] += 1
        feeds = {key: dict(self.feed_status[key])
                 for key in sorted(self.feed_status)}
        return {
            "enabled": True,
            "offline": self.offline,
            "cache_dir": str(self.cache.root),
            "max_age_hours": round(self.max_age / 3600.0, 3),
            "feeds": feeds,
            "totals": {
                "services_seen": len(items),
                "services_checked": sum(1 for item in items if item.checked),
                "services_with_matches": sum(1 for item in items if item.matches),
                "matched_cves": len(matches),
                "unique_cves": len({match.cve_id for match in matches}),
                "kev": sum(1 for match in matches if match.kev),
                "epss": sum(1 for match in matches if match.epss),
                "by_confidence": by_confidence,
                "suppressed_by_vendor": self.suppressed_vendor,
            },
            "warnings": list(self.warnings),
            "method": (
                "Version matching uses NVD CPE configurations and vendor "
                "advisories. CISA KEV and FIRST EPSS enrich matched CVEs. "
                "A match is based on the banner/version, not proof that the "
                "host is exploitable; distribution backports and build "
                "differences can change the real patch level."),
        }
