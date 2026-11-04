"""Example plugin package - copy this folder to start a new feature."""

from .example_plugin import TodoCommentScanner

__all__ = ["TodoCommentScanner"]


def get_plugins():
    return [TodoCommentScanner()]
