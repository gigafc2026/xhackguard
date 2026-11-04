"""Injection / input-handling weakness detection."""

from .injection import InjectionScanner

__all__ = ["InjectionScanner"]


def get_plugins():
    return [InjectionScanner()]
