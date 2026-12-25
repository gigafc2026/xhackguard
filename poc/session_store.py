"""Session values needed to continue a follow-up without a new scan.

The cookie and User-Agent come from the browser bootstrap or from the run
options. They are kept beside the artifacts in ``session.json`` with owner-only
permissions, never inside the PoC report, because reports get shared.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

FILE_NAME = "session.json"


def path_for(folder) -> Path:
    return Path(folder) / FILE_NAME


def save(folder, cookie: str = "", user_agent: str = "") -> bool:
    """Store the session values; returns False when nothing was written."""
    if folder is None:
        return False
    cookie = str(cookie or "").strip()
    user_agent = str(user_agent or "").strip()
    if not cookie and not user_agent:
        return False
    path = path_for(folder)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {"cookie": cookie, "user_agent": user_agent}
        path.write_text(json.dumps(data, indent=2) + "\n", "utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return True
    except OSError:
        return False


def load(folder) -> dict:
    """Read the stored session; a missing or broken file gives empty values."""
    if folder is None:
        return {}
    try:
        data = json.loads(path_for(folder).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {"cookie": str(data.get("cookie") or ""),
            "user_agent": str(data.get("user_agent") or "")}
