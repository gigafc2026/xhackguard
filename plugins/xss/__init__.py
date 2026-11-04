"""Cross-site scripting (XSS) detection."""

from .xss import XSSScanner

__all__ = ["XSSScanner"]


def get_plugins():
    return [XSSScanner()]
