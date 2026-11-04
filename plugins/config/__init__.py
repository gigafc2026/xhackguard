"""Configuration, hardening and infrastructure weakness detection."""

from .config import ConfigScanner

__all__ = ["ConfigScanner"]


def get_plugins():
    return [ConfigScanner()]
