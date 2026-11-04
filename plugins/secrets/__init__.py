"""Secrets / credential exposure detection plugin."""

from .secrets import HardcodedSecretScanner, EntropySecretScanner

__all__ = ["HardcodedSecretScanner", "EntropySecretScanner"]


def get_plugins():
    return [HardcodedSecretScanner(), EntropySecretScanner()]
