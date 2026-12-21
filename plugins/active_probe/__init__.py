"""XHackGuard - paket plugin active probe."""
from .active_probe import ActiveProbe


def get_plugins():
    return [ActiveProbe()]
