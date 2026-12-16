"""Standalone PoC entry point: python poc_cli.py https://target"""

import sys

from main import main

if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        sys.argv.insert(1, "--poc")
    raise SystemExit(main())