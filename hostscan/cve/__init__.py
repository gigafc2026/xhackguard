"""External CVE matching for the host scanner (stage 2).

Data sources: NVD CVE API 2.0 (affected CPE ranges, CVSS, references),
CISA KEV (known exploited vulnerabilities), FIRST EPSS (exploit prediction)
and vendor advisories (nginx.org and httpd.apache.org feeds plus vendor
advisory links tagged in NVD references).

All feeds are cached on disk. Matching is done locally against cached data;
network access is only used to refresh stale or missing cache entries unless
the caller asks for offline mode.
"""

from .cache import CveCache, CveCacheError
from .feeds import CveFeedError, DEFAULT_SOURCES
from .matcher import CveEngine

__all__ = [
    "CveCache",
    "CveCacheError",
    "CveEngine",
    "CveFeedError",
    "DEFAULT_SOURCES",
]
