"""
XHackGuard - Plugin registry
============================

Discovers every plugin package under ``plugins/`` (plus any extra folders in
``settings.json -> plugin_dirs``), imports it, and keeps a catalogue of
instantiated plugin classes.

The contract for a plugin package:

    plugins/my_feature/
        __init__.py        <-- must expose:  def get_plugins() -> list[Plugin]
        my_feature.py      <-- implementation

``get_plugins()`` may also be omitted; in that case every ``Plugin`` subclass
importable from ``__init__`` is registered automatically.

Reloading at runtime (button in the UI) re-imports everything so a new folder
dropped in ``plugins/`` becomes available without restarting the app.
"""

from __future__ import annotations

import importlib
import inspect
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Type

from . import APP_VERSION
from .plugin_api import Plugin


@dataclass
class PluginRecord:
    """A discovered plugin + its load status."""

    plugin: Plugin
    module: str
    file: str
    error: str = ""

    @property
    def id(self) -> str:
        return self.plugin.id

    @property
    def available(self) -> bool:
        return not self.error


class PluginRegistry:
    def __init__(self, plugins_dir: Path, extra_dirs: Optional[List[Path]] = None):
        self.plugins_dir = Path(plugins_dir)
        self.extra_dirs = [Path(p) for p in (extra_dirs or [])]
        self.records: Dict[str, PluginRecord] = {}
        self.load_errors: List[str] = []
        self._plugin_modules: List[str] = []

    # ------------------------------------------------------------------ #
    # discovery
    # ------------------------------------------------------------------ #
    def _candidate_packages(self) -> List[Path]:
        pkgs: List[Path] = []
        for base in [self.plugins_dir, *self.extra_dirs]:
            if not base or not base.exists():
                continue
            for child in sorted(base.iterdir()):
                if child.is_dir() and (child / "__init__.py").exists():
                    if child.name.startswith("_"):
                        continue
                    pkgs.append(child)
                elif child.is_file() and child.suffix == ".py" and not child.name.startswith("_"):
                    pkgs.append(child)
        return pkgs

    def _purge_modules(self) -> None:
        for mod_name in list(sys.modules):
            if mod_name.startswith("plugins.") or mod_name in self._plugin_modules:
                del sys.modules[mod_name]
        self._plugin_modules.clear()

    def discover(self) -> Dict[str, PluginRecord]:
        """(Re)import all plugin packages. Safe to call repeatedly."""
        self._purge_modules()
        self.records.clear()
        self.load_errors.clear()

        if str(self.plugins_dir.parent) not in sys.path:
            sys.path.insert(0, str(self.plugins_dir.parent))

        for pkg in self._candidate_packages():
            if pkg.is_dir():
                mod_name = f"plugins.{pkg.name}"
            else:
                mod_name = f"plugins.{pkg.stem}"
            try:
                module = importlib.import_module(mod_name)
                importlib.reload(module)
                self._plugin_modules.append(mod_name)
            except Exception:
                self.load_errors.append(
                    f"{pkg.name}: import failed\n{traceback.format_exc(limit=3)}"
                )
                continue

            instances = self._instances_from_module(module, pkg)
            for inst in instances:
                if not inst.id:
                    inst.id = f"{pkg.stem}.{type(inst).__name__.lower()}"
                ok, reason = self._validate(inst)
                rec = PluginRecord(
                    plugin=inst,
                    module=mod_name,
                    file=str(pkg),
                    error="" if ok else reason,
                )
                if inst.id in self.records:
                    self.load_errors.append(
                        f"duplicate plugin id '{inst.id}' in {pkg.name} - skipped"
                    )
                    continue
                self.records[inst.id] = rec

        self.records = dict(sorted(self.records.items(), key=lambda kv: kv[1].plugin.order))
        return self.records

    # ------------------------------------------------------------------ #
    def _instances_from_module(self, module, pkg: Path) -> List[Plugin]:
        # preferred: explicit factory
        factory = getattr(module, "get_plugins", None)
        if callable(factory):
            try:
                produced = list(factory() or [])
                return [p for p in produced if isinstance(p, Plugin)]
            except Exception:
                self.load_errors.append(
                    f"{pkg.name}: get_plugins() raised\n{traceback.format_exc(limit=3)}"
                )
                return []

        # fallback: scan module namespace for Plugin subclasses
        found: List[Plugin] = []
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if obj is Plugin or not issubclass(obj, Plugin):
                continue
            if getattr(obj, "__module__", "") != module.__name__:
                continue
            if inspect.isabstract(obj):
                continue
            try:
                found.append(obj())
            except Exception:
                self.load_errors.append(
                    f"{pkg.name}: cannot instantiate {obj.__name__}\n"
                    f"{traceback.format_exc(limit=2)}"
                )
        return found

    @staticmethod
    def _validate(plugin: Plugin) -> tuple:
        if not plugin.id or not isinstance(plugin.id, str):
            return False, "plugin has no id"
        if not plugin.name:
            return False, "plugin has no name"
        ok, reason = plugin.available()
        if not ok:
            return False, reason
        for attr in ("category", "description"):
            if not getattr(plugin, attr, ""):
                return False, f"plugin is missing '{attr}'"
        return True, ""

    # ------------------------------------------------------------------ #
    # accessors
    # ------------------------------------------------------------------ #
    def active(self) -> List[PluginRecord]:
        return [r for r in self.records.values() if r.available and r.plugin.enabled_by_default]

    def by_id(self, plugin_id: str) -> Optional[Plugin]:
        rec = self.records.get(plugin_id)
        return rec.plugin if rec else None

    def categories(self) -> List[str]:
        return sorted({r.plugin.category for r in self.records.values()})

    def catalogue(self) -> List[dict]:
        rows = []
        for r in self.records.values():
            rows.append({
                "id": r.plugin.id,
                "name": r.plugin.name,
                "version": getattr(r.plugin, "version", "?"),
                "author": getattr(r.plugin, "author", ""),
                "category": r.plugin.category,
                "description": r.plugin.description,
                "accepts": list(getattr(r.plugin, "accepts", [])),
                "enabled": r.plugin.enabled_by_default,
                "available": r.available,
                "error": r.error,
                "file": r.file,
                "app_version": APP_VERSION,
            })
        return rows
