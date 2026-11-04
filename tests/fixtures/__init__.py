"""
Test fixtures.

The vulnerable fixture uses placeholder tokens instead of real provider-shaped
credentials, so this repository is safe to publish and will not trip GitHub push
protection or secret scanners. ``materialize()`` copies the tree to a temporary
directory with the placeholders substituted, which is what the tests scan.

Nothing here touches the fixture on disk - the working copy stays clean.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from .secret_samples import has_placeholders, render

FIXTURES_DIR = Path(__file__).resolve().parent
VULNERABLE = FIXTURES_DIR / "vulnerable_app"
CLEAN = FIXTURES_DIR / "clean_app"

TEXT_SUFFIXES = {".php", ".py", ".js", ".ts", ".env", ".json", ".txt", ".md",
                 ".yml", ".yaml", ".html", ".css", ".conf", ""}


def materialize(src: Path = VULNERABLE, dst: Path | None = None) -> Path:
    """
    Copy ``src`` to a temp dir and substitute credential placeholders in every
    text file. Returns the path of the ready-to-scan copy.
    """
    src = Path(src)
    dst = Path(dst) if dst else Path(tempfile.mkdtemp(prefix="xhg_fixture_"))

    if dst.exists() and dst != src:
        shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)

    for path in dst.rglob("*"):
        if not path.is_file():
            continue
        if path.name != ".env" and path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if has_placeholders(text):
            path.write_text(render(text), encoding="utf-8")

    return dst


def cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
