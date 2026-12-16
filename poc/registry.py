"""Discovers PoC plugins under poc/plugins."""

from __future__ import annotations

import importlib
import pkgutil
import traceback
from typing import Dict, List

from core.poc_api import PocPlugin


class PocRegistry:
    def __init__(self) -> None:
        self.plugins: Dict[str, PocPlugin] = {}
        self.errors: List[str] = []

    def discover(self) -> List[PocPlugin]:
        import poc.plugins as package
        self.plugins.clear()
        self.errors.clear()
        for info in pkgutil.iter_modules(package.__path__):
            if info.name.startswith("_"):
                continue
            try:
                module = importlib.import_module(f"poc.plugins.{info.name}")
                importlib.reload(module)
            except Exception:
                self.errors.append(f"{info.name}: {traceback.format_exc(limit=2)}")
                continue
            for attr in vars(module).values():
                if (isinstance(attr, type) and issubclass(attr, PocPlugin)
                        and attr is not PocPlugin and attr.__module__ == module.__name__):
                    try:
                        plugin = attr()
                    except Exception as exc:
                        self.errors.append(f"{info.name}: cannot instantiate: {exc}")
                        continue
                    if plugin.id in self.plugins:
                        self.errors.append(f"duplicate poc plugin id {plugin.id}")
                        continue
                    ok, reason = plugin.available()
                    if not ok:
                        self.errors.append(f"{plugin.id}: {reason}")
                        continue
                    self.plugins[plugin.id] = plugin
        return sorted(self.plugins.values(), key=lambda p: p.order)