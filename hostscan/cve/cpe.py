"""CPE 2.3 parsing and version-range matching for NVD records."""

from __future__ import annotations

import fnmatch
from typing import Any, Dict, Optional

from .versions import compare_versions

CPE_FIELDS = (
    "part", "vendor", "product", "version", "update", "edition",
    "language", "sw_edition", "target_sw", "target_hw", "other",
)
WILDCARD_VALUES = ("", "*", "-")


def parse_cpe23(criteria: str) -> Optional[Dict[str, str]]:
    """Parse a CPE 2.3 formatted string into its 11 fields."""
    text = str(criteria or "").strip()
    if not text.startswith("cpe:2.3:"):
        return None
    fields = []
    current = []
    escaped = False
    for char in text[len("cpe:2.3:"):]:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    if len(fields) < 4:
        return None
    data = {
        name: (fields[index] if index < len(fields) else "*")
        for index, name in enumerate(CPE_FIELDS)
    }
    data["part"] = data["part"].lower()
    data["vendor"] = data["vendor"].lower()
    data["product"] = data["product"].lower()
    return data


def cpe_effective_version(cpe: Dict[str, str]) -> str:
    """Version to compare against banner versions.

    NVD stores OpenSSH portable releases as version ``9.6`` plus update
    ``p1``; the banner version is ``9.6p1``. Combine the two when the update
    is a concrete value.
    """
    version = str(cpe.get("version") or "").strip()
    update = str(cpe.get("update") or "").strip()
    if version in WILDCARD_VALUES:
        return version or "*"
    if update not in WILDCARD_VALUES:
        return f"{version}{update}"
    return version


def match_affected_entry(version: str,
                         entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Check one normalized NVD cpeMatch entry against a banner version."""
    criteria_version = str(entry.get("version") or "*").strip() or "*"
    bounds = {
        "version_start_including": str(entry.get("version_start_including") or "").strip(),
        "version_start_excluding": str(entry.get("version_start_excluding") or "").strip(),
        "version_end_including": str(entry.get("version_end_including") or "").strip(),
        "version_end_excluding": str(entry.get("version_end_excluding") or "").strip(),
    }
    has_bounds = any(bounds.values())
    try:
        if criteria_version not in WILDCARD_VALUES:
            if "*" in criteria_version:
                matched = fnmatch.fnmatchcase(
                    str(version).lower(), criteria_version.lower())
            else:
                matched = compare_versions(version, criteria_version) == 0
            kind = "exact"
        elif has_bounds:
            matched = True
            if bounds["version_start_including"]:
                if compare_versions(version, bounds["version_start_including"]) < 0:
                    matched = False
            if matched and bounds["version_start_excluding"]:
                if compare_versions(version, bounds["version_start_excluding"]) <= 0:
                    matched = False
            if matched and bounds["version_end_including"]:
                if compare_versions(version, bounds["version_end_including"]) > 0:
                    matched = False
            if matched and bounds["version_end_excluding"]:
                if compare_versions(version, bounds["version_end_excluding"]) >= 0:
                    matched = False
            kind = "range"
        else:
            matched = True
            kind = "wildcard"
    except (TypeError, ValueError):
        return None
    if not matched:
        return None
    return {
        "criteria": str(entry.get("criteria") or ""),
        "version": criteria_version,
        "kind": kind,
        "wildcard": kind == "wildcard",
        "conditional": bool(entry.get("conditional")),
        "bounds": bounds,
    }


def describe_match(result: Dict[str, Any]) -> str:
    """Short reason text for a matched NVD entry."""
    entry = result.get("entry") if isinstance(result, dict) else None
    if not isinstance(entry, dict):
        entry = result if isinstance(result, dict) else {}
    kind = entry.get("kind")
    if kind == "exact":
        return (f"NVD CPE exact version match ({entry.get('criteria') or '-'})")
    if kind == "wildcard":
        return ("NVD CPE lists the product without a version range "
                f"({entry.get('criteria') or '-'})")
    bounds = entry.get("bounds") or {}
    parts = []
    for key, operator in (
        ("version_start_including", ">="),
        ("version_start_excluding", ">"),
        ("version_end_including", "<="),
        ("version_end_excluding", "<"),
    ):
        if bounds.get(key):
            parts.append(f"{operator} {bounds[key]}")
    if parts:
        return "NVD CPE range match (" + ", ".join(parts) + ")"
    return "NVD CPE range match"
