"""External host scanner, stage 1.

Read-only TCP connect scan and basic service/version detection from outside the
host: scope guardrails, limited connection rate, and confidence labels. This
package is separate from the static application scanner and the web PoC engine.

No exploitation, authentication, brute force or state changes are performed.
"""

from core import APP_VERSION

HOST_SCAN_NAME = "XHackGuard Host Scan"
HOST_SCAN_VERSION = APP_VERSION
