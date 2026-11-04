"""Broken access control / authentication weakness detection."""

from .authz import AccessControlScanner

__all__ = ["AccessControlScanner"]


def get_plugins():
    return [AccessControlScanner()]
