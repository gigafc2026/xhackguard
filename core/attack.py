"""Attack method and patch text for a finding.

A finding that only says "SQL injection at line 22" still leaves the reader
asking two questions: how do I prove it, and what do I type to fix it. This
module answers both from ``data/attack_methods.json``, shaped by what the
finding actually contains - the request source, the parameter name and whether
the value sits inside a quoted literal.

When the sink line only shows a local variable, the assignment is looked up a
few dozen lines above so the real request parameter can be named. That lookup
needs the scan root; without it the text falls back to a PARAM placeholder.

Text is written into ``finding.extra["attack"]`` and ``finding.extra["patch"]``
so nothing downstream has to change shape, and so a plugin that already wrote
its own text keeps it. Nothing here raises: a broken table or an exotic finding
just yields no text.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TABLE = Path(__file__).resolve().parents[1] / "data" / "attack_methods.json"
MAX_TEXT = 2600
LOOKBACK = 40

# rule tag prefix -> class
CLASS_BY_KEY = {
    "sqli": "sqli",
    "cmdi": "cmdi",
    "ssti": "ssti",
    "eval": "eval",
    "deser": "deser",
    "pathtraversal": "pathtraversal",
    "ssrf": "ssrf",
    "open-redirect": "open-redirect",
    "upload": "upload",
    "xss": "xss",
}

# CWE -> class, for plugins that only set a CWE
CLASS_BY_CWE = {
    "CWE-89": "sqli",
    "CWE-78": "cmdi",
    "CWE-1336": "ssti",
    "CWE-95": "eval",
    "CWE-502": "deser",
    "CWE-22": "pathtraversal",
    "CWE-918": "ssrf",
    "CWE-601": "open-redirect",
    "CWE-434": "upload",
    "CWE-79": "xss",
}

LANG_BY_EXT = {
    ".php": "php", ".phtml": "php", ".php3": "php", ".php4": "php",
    ".php5": "php", ".inc": "php", ".blade.php": "php",
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".jsx": "javascript",
    ".rb": "ruby", ".go": "go", ".java": "java", ".kt": "java",
    ".cs": "dotnet", ".vb": "dotnet",
}

_SOURCES = (
    (re.compile(r"\$_GET\b"), "GET"),
    (re.compile(r"\$_POST\b"), "POST"),
    (re.compile(r"\$_REQUEST\b"), "REQUEST"),
    (re.compile(r"\$_COOKIE\b"), "COOKIE"),
    (re.compile(r"\$_FILES\b"), "FILES"),
    (re.compile(r"\$_SERVER\s*\[\s*['\"]PHP_SELF"), "SELF"),
    (re.compile(r"\$_SERVER\b"), "SERVER"),
    (re.compile(r"\breq(?:uest)?\.(?:query|params)\b"), "GET"),
    (re.compile(r"\breq(?:uest)?\.body\b"), "POST"),
    (re.compile(r"\breq(?:uest)?\.cookies\b"), "COOKIE"),
    (re.compile(r"\brequest\.(?:args|GET)\b"), "GET"),
    (re.compile(r"\brequest\.(?:form|POST|json)\b"), "POST"),
    (re.compile(r"\brequest\.cookies\b"), "COOKIE"),
    (re.compile(r"\bgetParameter\s*\("), "GET"),
    (re.compile(r"\bRequest\.(?:QueryString|Form|Params|Cookies)\b"), "GET"),
    (re.compile(r"\bparams\s*\["), "GET"),
)

_PARAMS = (
    re.compile(r"""\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\[\s*['"]?([A-Za-z0-9_.\-]{1,40})['"]?\s*\]"""),
    re.compile(r"""\breq(?:uest)?\.(?:query|body|params|cookies|headers)\.([A-Za-z_][\w]{0,39})"""),
    re.compile(r"""\brequest\.(?:args|form|values|json|GET|POST|params)\.get\(\s*['"]([A-Za-z0-9_.\-]{1,40})['"]"""),
    re.compile(r"""\brequest\.(?:args|form|values|json)\[\s*['"]([A-Za-z0-9_.\-]{1,40})['"]"""),
    re.compile(r"""\bparams\[\s*:?['"]?([A-Za-z0-9_.\-]{1,40})"""),
)

_VAR = re.compile(r"\$([A-Za-z_]\w{0,39})")

_CACHE: Optional[dict] = None
_LAST_ERROR = ""
_FILE_CACHE: Dict[str, List[str]] = {}


def _load(path: Optional[Path] = None) -> dict:
    """Parsed table, or {} when unreadable. Cached after the first success."""
    global _CACHE, _LAST_ERROR
    if _CACHE is not None and path is None:
        return _CACHE
    target = Path(path) if path else TABLE
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except OSError as exc:
        _LAST_ERROR = f"{target}: {exc.__class__.__name__}"
        return {}
    except ValueError as exc:
        _LAST_ERROR = f"{target}: {exc}"
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("classes"), dict):
        _LAST_ERROR = f"{target}: no classes"
        return {}
    if path is None:
        _CACHE = data
    return data


def table_error() -> str:
    return _LAST_ERROR


def _class_of(finding) -> str:
    for tag in getattr(finding, "tags", None) or []:
        head = str(tag).split(".")[0].strip().lower()
        if head in CLASS_BY_KEY:
            return CLASS_BY_KEY[head]
    cwe = (getattr(finding, "cwe", "") or "").strip().upper()
    return CLASS_BY_CWE.get(cwe, "")


def _sink_of(finding) -> str:
    extra = getattr(finding, "extra", None)
    if isinstance(extra, dict):
        return str(extra.get("sink") or "")
    return ""


def _source_of(text: str) -> str:
    for rx, kind in _SOURCES:
        if rx.search(text):
            return kind
    return ""


def _param_of(text: str) -> str:
    for rx in _PARAMS:
        m = rx.search(text)
        if m:
            name = m.group(1).strip("[]")
            if name and name.upper() != "PHP_SELF":
                return name
    return ""


def _lines_of(path: Path) -> List[str]:
    key = str(path)
    cached = _FILE_CACHE.get(key)
    if cached is not None:
        return cached
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    if len(_FILE_CACHE) > 2000:
        _FILE_CACHE.clear()
    _FILE_CACHE[key] = lines
    return lines


def _resolve(finding, root) -> Tuple[str, str, str]:
    """(sink, source kind, parameter) - chasing a local variable upward."""
    sink = _sink_of(finding)
    kind = _source_of(sink)
    if kind:
        return sink, kind, _param_of(sink)
    if root is None:
        return sink, "", ""

    rel = str(getattr(finding, "file", "") or "")
    line = int(getattr(finding, "line", 0) or 0)
    if not rel or line < 1:
        return sink, "", ""

    lines = _lines_of(Path(root) / rel)
    if not lines or line > len(lines):
        return sink, "", ""

    for var in dict.fromkeys(_VAR.findall(sink)):
        assign = re.compile(r"\$" + re.escape(var) + r"\s*=\s*(.+)")
        for back in range(1, LOOKBACK + 1):
            idx = line - 1 - back
            if idx < 0:
                break
            m = assign.search(lines[idx])
            if not m:
                continue
            found = m.group(1)
            inner = _source_of(found)
            if inner:
                return sink, inner, _param_of(found)
    return sink, "", ""


def _is_quoted(text: str, param: str) -> Tuple[bool, bool]:
    """(single, double) - is the value used inside that kind of literal?

    Detection follows the PHP variable form (``$name``) because that is the
    token that actually lands in the SQL. The array key in ``$_GET['name']`` is
    always quoted and says nothing about the query, so it is never used. When
    the variable is not on the line, a quoted interpolation such as ``'$x'``
    or ``"$x"`` is taken as the signal instead.
    """
    if param:
        for match in re.finditer(re.escape("$" + param), text):
            pos = match.start()
            if pos == 0:
                continue
            before = text[pos - 1]
            if before == "'":
                return True, False
            if before == '"':
                return False, True
            return False, False
    if re.search(r"""['"]\s*\$[A-Za-z_]""", text) or re.search(r"""['"]\s*\{""", text):
        return True, False
    return False, False


def _variant(kind: str, single: bool, double: bool, payloads: dict) -> str:
    if kind == "COOKIE" and "cookie" in payloads:
        return "cookie"
    if (single or double) and "quoted" in payloads:
        return "quoted"
    if not (single or double) and "bare" in payloads:
        return "bare"
    return "generic"


def _target_url(finding) -> str:
    path = str(getattr(finding, "file", "") or "").replace("\\", "/").lstrip("./")
    return f"https://TARGET/{path}" if path else "https://TARGET/"


def _attack_text(cls: str, data: dict, variant: str, param: str,
                 kind: str, finding) -> str:
    payloads = data.get("payloads") or {}
    chosen = payloads.get(variant) or payloads.get("generic") or []
    if not chosen:
        return ""
    name = param or "PARAM"
    url = _target_url(finding)

    out = []
    method = (data.get("method") or "").strip()
    if method:
        out.append(method)
        out.append("")

    steps = data.get("steps") or []
    if steps:
        out.append("Langkah:")
        for i, step in enumerate(steps[:4], start=1):
            out.append(f"{i}. {step}")
        out.append("")

    out.append("Contoh (ganti TARGET dan nama parameter):")
    for raw in chosen[:4]:
        payload = raw.replace("{param}", name)
        if kind in ("GET", "REQUEST", "SELF", "SERVER"):
            out.append(f"  curl -s '{url}?{payload}'")
        elif kind in ("POST", "FILES"):
            out.append(f"  curl -s '{url}' -d '{payload}'")
        elif kind == "COOKIE":
            out.append(f"  curl -s '{url}' -b '{payload}'")
        else:
            out.append(f"  {payload}")
    if kind in ("GET", "POST", "COOKIE", "REQUEST"):
        out.append("  (kutip dan spasi perlu di-encode bila lewat browser)")
    out.append("")

    if not param:
        out.append("Nama parameter belum terlihat di baris sink; telusuri "
                   "pemanggilnya dan ganti PARAM dengan nama sebenarnya.")
        out.append("")

    verify = (data.get("verify") or "").strip()
    if verify:
        out.append(f"Cara memastikan: {verify}")
        out.append("")

    fp = (data.get("false_positive") or "").strip()
    if fp:
        out.append(f"Bisa keliru: {fp}")

    return "\n".join(out).strip()[:MAX_TEXT]


def _patch_text(data: dict, lang: str, sink: str) -> str:
    patches = data.get("patch") or {}
    block = patches.get(lang) or patches.get("generic") or {}
    if not block:
        return ""
    out = []
    before = (block.get("before") or "").replace("{sink}", sink or "baris temuan")
    after = block.get("after") or ""
    if before:
        out.append("Sebelum:")
        out.append(before)
        out.append("")
    if after:
        out.append("Sesudah:")
        out.append(after)
        out.append("")
    also = block.get("also") or ""
    if also:
        out.append(f"Catatan: {also}")
    return "\n".join(out).strip()[:MAX_TEXT]


def describe(finding, root=None) -> Tuple[str, str]:
    """(attack, patch) text for a finding. Either may be empty."""
    cls = _class_of(finding)
    if not cls:
        return "", ""
    data = (_load().get("classes") or {}).get(cls)
    if not isinstance(data, dict):
        return "", ""

    sink, kind, param = _resolve(finding, root)
    single, double = _is_quoted(sink, param)
    variant = _variant(kind, single, double, data.get("payloads") or {})

    lang = LANG_BY_EXT.get(Path(str(getattr(finding, "file", ""))).suffix.lower(), "generic")
    return _attack_text(cls, data, variant, param, kind, finding), _patch_text(data, lang, sink)


def enrich(finding, root=None) -> bool:
    """Fill ``extra['attack']`` and ``extra['patch']`` when empty. Never raises."""
    try:
        extra = getattr(finding, "extra", None)
        if not isinstance(extra, dict):
            finding.extra = extra = {}
        if extra.get("attack") and extra.get("patch"):
            return False
        attack, patch = describe(finding, root)
        changed = False
        if attack and not extra.get("attack"):
            extra["attack"] = attack
            changed = True
        if patch and not extra.get("patch"):
            extra["patch"] = patch
            changed = True
        return changed
    except Exception:
        return False


def enrich_all(findings, root=None) -> int:
    """Enrich a sequence. Returns how many were changed."""
    return sum(1 for f in findings if enrich(f, root))


def reset_cache() -> None:
    """Drop cached file contents and the table (tests, long-lived processes)."""
    global _CACHE
    _CACHE = None
    _FILE_CACHE.clear()
