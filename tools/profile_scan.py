"""Developer helper: profile a scan and show the hottest functions.

Run with:  python tools/profile_scan.py [PATH] [MAX_FILES]
"""

from __future__ import annotations

import cProfile
import io
import pstats
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from core.engine import ScanEngine, ScanOptions
from core.registry import PluginRegistry
from core.plugin_api import collect_files


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(sys.prefix) / "Lib"
    max_files = int(sys.argv[2]) if len(sys.argv) > 2 else 400

    files = collect_files(target, max_files=max_files)
    total_bytes = sum(f.size for f in files)
    print(f"files: {len(files)}  size: {total_bytes / 1e6:.1f} MB")

    reg = PluginRegistry(BASE / "plugins")
    reg.discover()
    engine = ScanEngine(reg)

    pr = cProfile.Profile()
    pr.enable()
    engine.scan(ScanOptions(path=str(target), max_files=max_files, plugin_timeout=120))
    pr.disable()

    stream = io.StringIO()
    stats = pstats.Stats(pr, stream=stream).sort_stats("cumulative")
    stats.print_stats(28)
    print(stream.getvalue())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
