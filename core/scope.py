"""
Request scope
=============

A scope file decides which hosts and paths a run may touch. It is checked in
the HTTP client before a socket is opened, so an out-of-scope URL costs nothing
and never leaves the machine.

File syntax, one rule per line:

    # comment
    staging.example.com              whole host
    *.example.com/api/*              host glob + path glob
    https://shop.example.com/cart    scheme is ignored, host + path are used
    re:^api\\.example\\.com/v[12]/      regular expression over host + path
    !staging.example.com/logout      deny (wins over any allow)

An empty scope allows everything, which keeps single-target runs unchanged.
The scan target's own host is always allowed unless explicitly denied.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Sequence
from urllib.parse import urlsplit


class ScopeError(Exception):
    pass


class ScopeViolation(Exception):
    pass


@dataclass(frozen=True)
class Rule:
    raw: str
    deny: bool
    regex: bool
    pattern: str

    def matches(self, host: str, path: str, full: str) -> bool:
        if self.regex:
            return re.search(self.pattern, full, re.IGNORECASE) is not None
        if "/" in self.pattern:
            return fnmatch.fnmatch(f"{host}{path}".lower(), self.pattern.lower())
        return fnmatch.fnmatch(host.lower(), self.pattern.lower())


class Scope:
    def __init__(self, allow: Sequence[Rule] = (), deny: Sequence[Rule] = (),
                 target_host: str = "", source: str = ""):
        self.allow: List[Rule] = list(allow)
        self.deny: List[Rule] = list(deny)
        self.target_host = target_host.lower()
        self.source = source

    # -- construction ------------------------------------------------------ #
    @classmethod
    def parse(cls, lines: Iterable[str], source: str = "<inline>",
              target: str = "") -> "Scope":
        allow: List[Rule] = []
        deny: List[Rule] = []
        for number, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            is_deny = line.startswith("!")
            if is_deny:
                line = line[1:].strip()
            is_regex = line.startswith("re:")
            if is_regex:
                line = line[3:].strip()
            elif "://" in line:
                parts = urlsplit(line)
                line = f"{parts.netloc}{parts.path}"
            if not line:
                raise ScopeError(f"{source}:{number}: empty rule")
            if is_regex:
                try:
                    re.compile(line)
                except re.error as exc:
                    raise ScopeError(f"{source}:{number}: bad regex: {exc}") from exc
            rule = Rule(raw=raw.strip(), deny=is_deny, regex=is_regex, pattern=line)
            (deny if is_deny else allow).append(rule)
        host = urlsplit(target).netloc.lower() if target else ""
        return cls(allow, deny, target_host=host, source=source)

    @classmethod
    def from_file(cls, path: str | Path, target: str = "") -> "Scope":
        path = Path(path)
        if not path.exists():
            raise ScopeError(f"scope file not found: {path}")
        return cls.parse(path.read_text(encoding="utf-8").splitlines(),
                         source=str(path), target=target)

    @classmethod
    def for_target(cls, target: str) -> "Scope":
        """Scope that permits exactly the target host."""
        return cls(target_host=urlsplit(target).netloc.lower(),
                   source="<target host only>")

    # -- evaluation -------------------------------------------------------- #
    def _parts(self, url: str) -> tuple:
        parts = urlsplit(url)
        path = parts.path or "/"
        return parts.netloc.lower(), path, f"{parts.netloc.lower()}{path}"

    def allows(self, url: str) -> bool:
        host, path, full = self._parts(url)
        if any(rule.matches(host, path, full) for rule in self.deny):
            return False
        if not self.allow:
            return True
        if self.target_host and host == self.target_host:
            return True
        return any(rule.matches(host, path, full) for rule in self.allow)

    def check(self, url: str) -> None:
        if not self.allows(url):
            raise ScopeViolation(f"out of scope: {url}")

    # -- reporting --------------------------------------------------------- #
    @property
    def is_open(self) -> bool:
        return not self.allow and not self.deny

    def describe(self) -> str:
        if self.is_open:
            return "open (no scope file)"
        return (f"{len(self.allow)} allow / {len(self.deny)} deny rule(s) "
                f"from {self.source}")
