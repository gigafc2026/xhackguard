"""Dependency & supply-chain weakness detection."""

from .deps import DependencyScanner

__all__ = ["DependencyScanner"]


def get_plugins():
    return [DependencyScanner()]
