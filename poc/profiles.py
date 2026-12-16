"""
Run profiles
============

A profile is a named bundle of pacing and reach defaults, so "run it gently"
is one flag instead of six. Any explicit command-line value overrides the
profile - a profile only fills fields the caller left as ``None``.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Dict


class ProfileError(Exception):
    pass


@dataclass(frozen=True)
class Profile:
    name: str
    rate: float
    max_requests: int
    max_pages: int
    timeout: float
    allow_state_changing: bool
    follow_redirects: bool
    crawl: bool
    max_params_per_module: int
    description: str


PROFILES: Dict[str, Profile] = {
    "safe": Profile(
        name="safe", rate=1.0, max_requests=100, max_pages=15, timeout=15.0,
        allow_state_changing=False, follow_redirects=False, crawl=True,
        max_params_per_module=4,
        description="one request per second, no state changes, shallow crawl"),
    "normal": Profile(
        name="normal", rate=4.0, max_requests=400, max_pages=40, timeout=10.0,
        allow_state_changing=False, follow_redirects=False, crawl=True,
        max_params_per_module=10,
        description="default: GET/HEAD/OPTIONS only, moderate pacing"),
    "aggressive": Profile(
        name="aggressive", rate=10.0, max_requests=1500, max_pages=120,
        timeout=8.0, allow_state_changing=True, follow_redirects=True,
        crawl=True, max_params_per_module=20,
        description="state-changing methods, redirects followed, deep crawl"),
}

DEFAULT_PROFILE = "normal"


def resolve(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError:
        raise ProfileError(
            f"unknown profile '{name}' (choose: {', '.join(sorted(PROFILES))})") from None


def resolve_options(options):
    """Fill unset fields from the requested profile; explicit values win."""
    profile = resolve(getattr(options, "profile", None) or DEFAULT_PROFILE)
    changes = {}
    for field_name in ("rate", "max_requests", "max_pages", "timeout",
                       "allow_state_changing", "follow_redirects", "crawl",
                       "max_params_per_module"):
        if getattr(options, field_name, None) is None:
            changes[field_name] = getattr(profile, field_name)
    changes["profile"] = profile.name
    return dataclasses.replace(options, **changes)
