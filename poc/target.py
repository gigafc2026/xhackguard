"""Turn a bare host or IP into a scheme-qualified base URL.

Typing ``10.0.0.5`` is natural and ``https://10.0.0.5/`` is what the rest of the
tool needs. HTTPS is tried first because it is the common case and the safer
guess; plain HTTP is the fallback, so a self-signed certificate still ends up on
HTTP rather than failing outright.

The probe uses a throwaway client and is not charged to the run budget.
"""

from __future__ import annotations

from typing import Tuple
from urllib.parse import urlsplit

from core.http_client import HttpClient


class TargetError(Exception):
    """Raised when neither scheme answers."""


def looks_bare(raw: str) -> bool:
    text = raw.strip()
    return bool(text) and "://" not in text


def normalize(raw: str, *, timeout: float = 8.0,
              verify_tls: bool = True) -> Tuple[str, str]:
    """Return (url, how). ``how`` is ``explicit`` or the scheme that answered."""
    text = raw.strip()
    if not text:
        raise TargetError("target is empty")
    if not looks_bare(text):
        return text, "explicit"

    path = text.lstrip("/")
    if "/" not in path:
        path += "/"

    last = "no scheme answered"
    for scheme in ("https", "http"):
        candidate = f"{scheme}://{path}"
        client = HttpClient(timeout=timeout, verify_tls=verify_tls,
                            rate=0.0, max_requests=2, retries=0)
        try:
            result = client.head(candidate)
            if result.error:
                result = client.get(candidate)
        except Exception as exc:  # defensive: a probe must never crash the run
            last = f"{scheme}: {type(exc).__name__}"
            continue
        finally:
            try:
                client.close()
            except Exception:
                pass
        if result.blocked:
            continue
        if result.error:
            last = f"{scheme}: {result.error}"
            continue
        return candidate, scheme
    raise TargetError(f"{text} did not answer over https or http ({last})")


def host_of(url: str) -> str:
    return urlsplit(url).netloc.lower()
