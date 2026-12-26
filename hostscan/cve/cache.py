"""Disk cache for external CVE feeds (JSON files, atomic writes)."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Optional

KEV_FILE = "kev.json"
EPSS_FILE = "epss.json"


class CveCacheError(Exception):
    """Cache file cannot be read or written."""


def _safe_name(value: str) -> str:
    text = "".join(ch if (ch.isalnum() or ch in "._-") else "_"
                   for ch in str(value or ""))
    return text.strip("._") or "item"


class CveCache:
    """Read/write normalized feed documents below one folder."""

    def __init__(self, root):
        self.root = Path(root)

    # -- low level --------------------------------------------------------- #
    def read(self, name: str) -> Optional[Any]:
        path = self.root / name
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CveCacheError(f"cannot read cache file {path}: {exc}") from None

    def write(self, name: str, data: Any) -> None:
        path = self.root / name
        temp = path.with_name(
            f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temp.write_text(
                json.dumps(data, indent=2, ensure_ascii=False, default=str)
                + "\n", encoding="utf-8")
            os.replace(temp, path)
        except OSError as exc:
            try:
                if temp.exists():
                    temp.unlink()
            except OSError:
                pass
            raise CveCacheError(f"cannot write cache file {path}: {exc}") from None

    # -- named documents --------------------------------------------------- #
    @staticmethod
    def product_file(ref) -> str:
        return f"nvd_{_safe_name(ref.vendor)}_{_safe_name(ref.product)}.json"

    @staticmethod
    def vendor_file(source_key: str) -> str:
        return f"vendor_{_safe_name(source_key)}.json"

    def read_product(self, ref):
        return self.read(self.product_file(ref))

    def write_product(self, ref, doc) -> None:
        self.write(self.product_file(ref), doc)

    def read_vendor(self, source_key: str):
        return self.read(self.vendor_file(source_key))

    def write_vendor(self, source_key: str, doc) -> None:
        self.write(self.vendor_file(source_key), doc)

    def read_kev(self):
        return self.read(KEV_FILE)

    def write_kev(self, doc) -> None:
        self.write(KEV_FILE, doc)

    def read_epss(self):
        return self.read(EPSS_FILE)

    def write_epss(self, doc) -> None:
        self.write(EPSS_FILE, doc)
