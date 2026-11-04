"""
XHackGuard - Plugin API
=======================

This module is the *contract* between the application core and every feature.
A feature is just a Python package inside ``plugins/`` that exposes one or more
classes deriving from :class:`Plugin`.

Adding / updating a feature later means: drop a folder in ``plugins/``, restart
(or hit "Reload Plugin" in the UI). No core file has to change.

Minimal plugin
--------------

    from core.plugin_api import Plugin, Finding, Severity

    class MyPlugin(Plugin):
        id = "my_plugin"
        name = "My Plugin"
        description = "Does something useful"
        version = "1.0.0"
        author = "you"
        category = "sast"
        accepts = ("file", "directory", "text")

        def run(self, ctx):
            for f in ctx.iter_files():
                if "TODO" in f.read_text():
                    ctx.report(Finding(
                        title="TODO left in code",
                        severity=Severity.LOW,
                        category="code-quality",
                        file=str(f.path),
                        line=1,
                        evidence="TODO",
                        description="A TODO marker is present.",
                        remediation="Resolve or track the TODO.",
                    ))
            return ctx.summary()

The engine never trusts a plugin: exceptions inside ``run()`` are captured,
timed out if they exceed ``ctx.timeout``, and reported as plugin errors instead
of crashing the scan.
"""

from __future__ import annotations

import abc
import dataclasses
import fnmatch
import os
import re
import threading
import time
from enum import Enum
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #
class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def color(self) -> str:
        return {
            "critical": "#b3001b",
            "high": "#d9480f",
            "medium": "#c48c00",
            "low": "#2b6cb0",
            "info": "#5a6b7b",
        }[self.value]

    @classmethod
    def parse(cls, raw) -> "Severity":
        if isinstance(raw, Severity):
            return raw
        try:
            return cls(str(raw).strip().lower())
        except ValueError:
            return cls.MEDIUM


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


# --------------------------------------------------------------------------- #
# Finding
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class Finding:
    """One issue discovered by a plugin."""

    title: str
    severity: Severity = Severity.MEDIUM
    category: str = "general"          # e.g. "injection", "secrets", "config"
    file: str = ""                     # absolute or relative path
    line: int = 0                      # 1-based; 0 = unknown
    column: int = 0
    end_line: int = 0
    evidence: str = ""                 # the offending snippet / value
    description: str = ""              # what it is + root cause
    impact: str = ""                   # what an attacker gains
    remediation: str = ""              # how to fix
    cwe: str = ""                      # "CWE-89"
    owasp: str = ""                    # "A03:2021"
    confidence: str = "high"           # high | medium | low
    plugin_id: str = ""
    tags: List[str] = dataclasses.field(default_factory=list)
    references: List[str] = dataclasses.field(default_factory=list)
    extra: Dict[str, str] = dataclasses.field(default_factory=dict)

    # fingerprint used for de-duplication across plugins / runs
    def fingerprint(self) -> str:
        base = f"{self.plugin_id}|{self.category}|{self.title}|{self.file}|{self.line}"
        return re.sub(r"\s+", " ", base).strip().lower()

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d or {})
        d["severity"] = Severity.parse(d.get("severity"))
        known = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in known})

    def location(self) -> str:
        if self.file and self.line:
            return f"{self.file}:{self.line}"
        return self.file or "(no location)"


# --------------------------------------------------------------------------- #
# SourceFile
# --------------------------------------------------------------------------- #
_TEXT_EXT_BLOCKLIST = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svgz",
    ".pdf", ".zip", ".rar", ".7z", ".gz", ".tar", ".bz2", ".xz",
    ".exe", ".dll", ".so", ".dylib", ".pyd", ".class", ".jar", ".apk",
    ".ipa", ".dex", ".o", ".a", ".obj", ".lib", ".bin", ".dat",
    ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".ttf", ".otf",
    ".woff", ".woff2", ".eot", ".pyc", ".pyo", ".db", ".sqlite", ".mo",
}

_LANGUAGE_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".php": "php", ".php3": "php", ".php4": "php", ".php5": "php",
    ".phtml": "php", ".inc": "php",
    ".rb": "ruby", ".go": "go", ".rs": "rust",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".cs": "csharp", ".vb": "vbnet",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp",
    ".swift": "swift", ".m": "objectivec",
    ".sql": "sql", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".html": "html", ".htm": "html", ".xhtml": "html",
    ".css": "css", ".scss": "scss", ".sass": "scss", ".less": "less",
    ".vue": "vue", ".svelte": "svelte",
    ".xml": "xml", ".json": "json", ".yml": "yaml", ".yaml": "yaml",
    ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "conf",
    ".env": "dotenv", ".properties": "properties",
    ".tf": "terraform", ".tfvars": "terraform", ".hcl": "hcl",
    ".dockerfile": "dockerfile", ".gradle": "groovy", ".groovy": "groovy",
    ".lua": "lua", ".pl": "perl", ".pm": "perl", ".r": "r",
    ".md": "markdown", ".txt": "text", ".log": "text", ".csv": "csv",
    ".twig": "twig", ".jinja": "jinja", ".j2": "jinja", ".ejs": "ejs",
    ".pug": "pug", ".jade": "pug", ".haml": "haml",
}

_SPECIAL_NAMES = {
    "dockerfile": "dockerfile",
    "makefile": "makefile",
    ".env": "dotenv",
    ".env.local": "dotenv",
    ".env.production": "dotenv",
    ".htaccess": "conf",
    "nginx.conf": "conf",
    "web.config": "xml",
    "package.json": "json",
    "composer.json": "json",
    "requirements.txt": "text",
    "gemfile": "ruby",
}

MAX_TEXT_BYTES_DEFAULT = 2 * 1024 * 1024  # 2 MB per file


def detect_language(path: str) -> str:
    p = Path(path)
    name = p.name.lower()
    if name in _SPECIAL_NAMES:
        return _SPECIAL_NAMES[name]
    if name.endswith(".blade.php"):
        return "blade"
    suffix = p.suffix.lower()
    return _LANGUAGE_BY_EXT.get(suffix, "")


def looks_binary(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    # heuristic: >30% non-printable
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return (len(sample) - printable) / max(1, len(sample)) > 0.30


class SourceFile:
    """
    A lazily-read text file that plugins can search cheaply.

    Caching matters here: a scan touches every file several times (once per
    plugin). The text, the split lines and the newline offset table are all
    computed once and reused, which keeps a scan over thousands of files linear
    instead of quadratic.
    """

    __slots__ = ("path", "relpath", "size", "_cache", "_lock", "_max_bytes",
                 "_lines", "_newlines", "_binary", "_ext", "_language")

    def __init__(self, path: Path, root: Optional[Path] = None,
                 max_bytes: int = MAX_TEXT_BYTES_DEFAULT):
        self.path = Path(path)
        self.relpath = str(self.path.relative_to(root)) if root else str(self.path)
        try:
            self.size = self.path.stat().st_size
        except OSError:
            self.size = 0
        self._cache: Optional[str] = None
        self._lines: Optional[List[str]] = None
        self._newlines: Optional[List[int]] = None
        self._binary: Optional[bool] = None
        self._ext: Optional[str] = None
        self._language: Optional[str] = None
        self._lock = threading.Lock()
        self._max_bytes = max_bytes

    # -- identity ---------------------------------------------------------- #
    @property
    def name(self) -> str:
        return self.path.name

    @property
    def ext(self) -> str:
        if self._ext is None:
            self._ext = self.path.suffix.lower()
        return self._ext

    @property
    def language(self) -> str:
        if self._language is None:
            self._language = detect_language(str(self.path))
        return self._language

    def __fspath__(self) -> str:
        return str(self.path)

    def __repr__(self) -> str:
        return f"<SourceFile {self.relpath}>"

    # -- content ----------------------------------------------------------- #
    def read_bytes(self, limit: Optional[int] = None) -> bytes:
        limit = limit or self._max_bytes
        with self.path.open("rb") as fh:
            return fh.read(limit)

    def read_text(self) -> str:
        with self._lock:
            if self._cache is not None:
                return self._cache
        raw = self.read_bytes()
        text = self._decode(raw)
        with self._lock:
            self._cache = text
        return text

    @staticmethod
    def _decode(raw: bytes) -> str:
        for enc in ("utf-8", "utf-8-sig", "cp1252", "latin-1"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", errors="replace")

    def lines(self) -> List[str]:
        with self._lock:
            if self._lines is not None:
                return self._lines
        ls = self.read_text().splitlines()
        with self._lock:
            self._lines = ls
        return ls

    def head(self, n: int = 50) -> str:
        return "\n".join(self.lines()[:n])

    def line_of(self, offset: int) -> int:
        """1-based line number for a character offset. O(log n) after warmup."""
        with self._lock:
            table = self._newlines
        if table is None:
            text = self.read_text()
            table = [i for i, ch in enumerate(text) if ch == "\n"]
            with self._lock:
                self._newlines = table
        # bisect without importing it: table is sorted by construction
        lo, hi = 0, len(table)
        while lo < hi:
            mid = (lo + hi) // 2
            if table[mid] < offset:
                lo = mid + 1
            else:
                hi = mid
        return lo + 1

    def is_binary(self) -> bool:
        with self._lock:
            if self._binary is not None:
                return self._binary
        if self.ext in _TEXT_EXT_BLOCKLIST:
            result = True
        else:
            try:
                result = looks_binary(self.read_bytes(2048))
            except OSError:
                result = True
        with self._lock:
            self._binary = result
        return result

    # -- matching ---------------------------------------------------------- #
    def finditer(self, pattern, flags: int = 0) -> Iterator[re.Match]:
        """Regex search over the whole file."""
        text = self.read_text()
        rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        yield from rx.finditer(text)

    def find_lines(self, pattern, flags: int = 0) -> Iterator[tuple]:
        """Yield ``(lineno, line, match)`` - slower but line-accurate."""
        rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        for i, line in enumerate(self.lines(), start=1):
            m = rx.search(line)
            if m:
                yield i, line, m

    def line_at(self, lineno: int) -> str:
        ls = self.lines()
        if 1 <= lineno <= len(ls):
            return ls[lineno - 1]
        return ""


# --------------------------------------------------------------------------- #
# ScanContext - what a plugin gets
# --------------------------------------------------------------------------- #
class ScanContext:
    """
    Everything a plugin is allowed to touch.

    * ``ctx.iter_files()``   - walk the scanned root, text files only
    * ``ctx.files``          - list of SourceFile already materialised
    * ``ctx.report(finding)``- emit a finding
    * ``ctx.log(msg)``       - progress line in the UI
    * ``ctx.summary()``      - return value for ``run()``
    * ``ctx.timeout``        - seconds before the engine aborts the plugin
    * ``ctx.target``         - the path/url the user asked to scan
    * ``ctx.config``         - dict of user settings
    * ``ctx.read(relpath)``  - read any file inside the root
    * ``ctx.snippet(file, line, span=2)`` - pretty evidence helper
    """

    def __init__(self, target: str, root: Optional[Path] = None,
                 files: Optional[List[SourceFile]] = None,
                 config: Optional[dict] = None,
                 on_log: Optional[Callable[[str], None]] = None,
                 timeout: float = 120.0,
                 cancel_event: Optional[threading.Event] = None):
        self.target = target
        self.root = Path(root) if root else None
        self.files: List[SourceFile] = files or []
        self.config = config or {}
        self.timeout = timeout
        self.cancel_event = cancel_event or threading.Event()
        self._on_log = on_log
        self._findings: List[Finding] = []
        self._lock = threading.Lock()
        self.stats: Dict[str, float] = {}

    # -- logging ----------------------------------------------------------- #
    def log(self, msg: str) -> None:
        if self._on_log:
            try:
                self._on_log(str(msg))
            except Exception:
                pass

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def check_cancel(self) -> None:
        if self.cancelled():
            raise PluginCancelled("scan cancelled by user")

    # -- findings ---------------------------------------------------------- #
    def report(self, finding: Finding) -> Finding:
        if not isinstance(finding, Finding):
            raise TypeError("ctx.report() expects a Finding instance")
        with self._lock:
            self._findings.append(finding)
        return finding

    def emit(self, **kwargs) -> Finding:
        """Convenience: ``ctx.emit(title=..., severity="high", ...)``."""
        return self.report(Finding(**kwargs))

    def findings(self) -> List[Finding]:
        with self._lock:
            return list(self._findings)

    def summary(self) -> dict:
        counts: Dict[str, int] = {}
        for f in self.findings():
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return {"findings": len(self._findings), "by_severity": counts}

    # -- file access ------------------------------------------------------- #
    def iter_files(self, extensions: Optional[Sequence[str]] = None,
                   skip_binary: bool = True) -> Iterator[SourceFile]:
        exts = {e.lower() if e.startswith(".") else "." + e.lower()
                for e in extensions} if extensions else None
        for sf in self.files:
            self.check_cancel()
            if exts and sf.ext not in exts:
                continue
            if skip_binary and sf.is_binary():
                continue
            yield sf

    def files_with_ext(self, *extensions: str) -> List[SourceFile]:
        return [f for f in self.iter_files(extensions)]

    def read(self, relpath: str) -> str:
        if self.root is None:
            raise FileNotFoundError("no scan root")
        p = (self.root / relpath).resolve()
        if not str(p).startswith(str(self.root.resolve())):
            raise PermissionError("path escapes scan root")
        return SourceFile(p, self.root).read_text()

    def exists(self, relpath: str) -> bool:
        if self.root is None:
            return False
        return (self.root / relpath).exists()

    # -- evidence helpers -------------------------------------------------- #
    def snippet(self, sf: SourceFile, lineno: int, span: int = 2,
                highlight: bool = True) -> str:
        """Return a small code window with the offending line marked."""
        if not isinstance(sf, SourceFile):
            sf = SourceFile(Path(str(sf)), self.root)
        lines = sf.lines()
        if not lines:
            return ""
        lo = max(1, lineno - span)
        hi = min(len(lines), lineno + span)
        out = []
        for i in range(lo, hi + 1):
            marker = ">>" if (highlight and i == lineno) else "  "
            out.append(f"{marker} {i:>5} | {lines[i - 1][:400]}")
        return "\n".join(out)

    @staticmethod
    def context_around(text: str, match: re.Match, before: int = 40,
                       after: int = 80) -> str:
        s = max(0, match.start() - before)
        e = min(len(text), match.end() + after)
        return text[s:e].replace("\n", " ").strip()


class PluginCancelled(Exception):
    """Raised when the user aborts a scan."""


# --------------------------------------------------------------------------- #
# Plugin base class
# --------------------------------------------------------------------------- #
class Plugin(abc.ABC):
    """Base class for every XHackGuard feature."""

    # -- metadata (override in subclasses) --------------------------------- #
    id: str = ""
    name: str = "Unnamed plugin"
    description: str = ""
    version: str = "1.0.0"
    author: str = "XHackGuard"
    category: str = "general"        # sast | secrets | config | deps | recon | report
    accepts: Sequence[str] = ("file", "directory")
    requires: Sequence[str] = ()     # python module names that must import cleanly
    order: int = 100                 # lower runs first
    enabled_by_default: bool = True
    references: Sequence[str] = ()

    # -- lifecycle (all optional) ------------------------------------------ #
    def available(self) -> tuple:
        """Return ``(True, "")`` or ``(False, "reason")``."""
        for mod in self.requires:
            try:
                __import__(mod)
            except Exception as exc:  # pragma: no cover - env dependent
                return False, f"missing dependency '{mod}': {exc}"
        return True, ""

    def setup(self, ctx: ScanContext) -> None:
        """Called once before :meth:`run`. Raise to skip the plugin."""

    @abc.abstractmethod
    def run(self, ctx: ScanContext) -> dict:
        """Do the work. Report findings through ``ctx.report``."""

    def teardown(self, ctx: ScanContext) -> None:
        """Called once after :meth:`run`, even on error."""

    # -- helpers available to subclasses ---------------------------------- #
    @staticmethod
    def rx(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern:
        return re.compile(pattern, flags)

    def __repr__(self) -> str:
        return f"<Plugin {self.id or type(self).__name__}>"


# --------------------------------------------------------------------------- #
# File discovery
# --------------------------------------------------------------------------- #
DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", ".venv", "venv", "env", "node_modules",
    "bower_components", "dist", "build", "out", "target", "bin", "obj",
    "vendor", "packages", "coverage", ".next", ".nuxt", ".svelte-kit",
    ".terraform", ".gradle", ".serverless", "$RECYCLE.BIN", "System Volume Information",
}


def collect_files(root: Path, include: Optional[Sequence[str]] = None,
                  exclude: Optional[Sequence[str]] = None,
                  max_files: int = 20000, max_file_bytes: int = MAX_TEXT_BYTES_DEFAULT,
                  follow_symlinks: bool = False,
                  on_progress: Optional[Callable[[int, str], None]] = None,
                  ) -> List[SourceFile]:
    """
    Walk ``root`` and return SourceFile objects.

    ``include`` / ``exclude`` are fnmatch globs matched against the relative
    posix path (e.g. ``"*.py"`` or ``"tests/*"``).
    """
    root = Path(root).resolve()
    files: List[SourceFile] = []
    excluded_dirs = set(DEFAULT_EXCLUDED_DIRS)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        dirnames[:] = [d for d in dirnames if d not in excluded_dirs and not d.startswith(".cache")]
        for fname in filenames:
            if len(files) >= max_files:
                return files
            full = Path(dirpath) / fname
            try:
                if full.stat().st_size > max_file_bytes * 4:  # skip huge blobs early
                    continue
            except OSError:
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            if include and not any(fnmatch.fnmatch(rel, pat) for pat in include):
                continue
            if exclude and any(fnmatch.fnmatch(rel, pat) for pat in exclude):
                continue
            files.append(SourceFile(full, root, max_file_bytes))
            if on_progress and len(files) % 200 == 0:
                on_progress(len(files), rel)
    return files


# --------------------------------------------------------------------------- #
# Report model (shared by engine + UI + exporters)
# --------------------------------------------------------------------------- #
@dataclasses.dataclass
class PluginResult:
    plugin_id: str
    plugin_name: str
    ok: bool = True
    error: str = ""
    duration: float = 0.0
    findings: List[Finding] = dataclasses.field(default_factory=list)
    cancelled: bool = False

    def to_dict(self) -> dict:
        return {
            "plugin_id": self.plugin_id,
            "plugin_name": self.plugin_name,
            "ok": self.ok,
            "error": self.error,
            "duration": round(self.duration, 3),
            "cancelled": self.cancelled,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclasses.dataclass
class ScanReport:
    target: str
    started_at: float = dataclasses.field(default_factory=time.time)
    finished_at: float = 0.0
    files_scanned: int = 0
    results: List[PluginResult] = dataclasses.field(default_factory=list)
    app_version: str = "1.0.0"
    scan_id: str = ""

    # -- aggregate views --------------------------------------------------- #
    @property
    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for r in self.results:
            out.extend(r.findings)
        return out

    @property
    def duration(self) -> float:
        end = self.finished_at or time.time()
        return max(0.0, end - self.started_at)

    def counts(self) -> Dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.value] += 1
        return c

    def dedupe(self) -> int:
        """Drop duplicate findings across plugins. Returns number removed."""
        seen = set()
        removed = 0
        for r in self.results:
            keep = []
            for f in r.findings:
                fp = f.fingerprint()
                if fp in seen:
                    removed += 1
                    continue
                seen.add(fp)
                keep.append(f)
            r.findings = keep
        return removed

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.category, f.file, f.line),
        )

    def to_dict(self) -> dict:
        return {
            "app": "XHackGuard",
            "app_version": self.app_version,
            "scan_id": self.scan_id,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration": round(self.duration, 2),
            "files_scanned": self.files_scanned,
            "counts": self.counts(),
            "results": [r.to_dict() for r in self.results],
        }
