"""Drive sqlmap instead of reimplementing it.

sqlmap keeps technique state per host, so it does not rediscover the filler, the
quote, the comment and the column count on every run. This module hands it the
endpoint, the live session cookie and a bounded set of options, then reads the
result back.

Environment:
  XHG_SQLMAP             path to sqlmap.py, the sqlmap binary, or its folder
  XHG_SQLMAP_QUERY       run this SQL with --sql-query instead of dumping
  XHG_SQLMAP_EXTRA       extra arguments, split on spaces
  XHG_SQLMAP_TIMEOUT     seconds per endpoint, default 600
  XHG_SQLMAP_TECHNIQUE   techniques for --technique, default BEU
  XHG_SQLMAP_LEVEL       --level 1..5, default 2
  XHG_SQLMAP_RISK        --risk 1..3, default 2
  XHG_SQLMAP_TAMPER      comma separated tamper scripts (--tamper)
  XHG_SQLMAP_RANDOM_AGENT 1 to add --random-agent
  XHG_SQLMAP_DBMS        force --dbms (mysql, postgresql, mssql, ...)
  XHG_SQLI_TABLE         schema.table:col,col to dump
  XHG_SQLI_WHERE         condition for the dump
  XHG_SQLI_ROWS          row limit for the dump (--stop)

Dumped rows are read from the CSV files sqlmap writes under the output folder.
``SqlmapRun`` ranks endpoints by risky parameter names and by SQLi findings
from the other PoC modules, and forwards the chosen parameters with ``-p``.

Follow-up actions (databases, tables, columns, dump, SQL query) run on one
finding through ``follow_up``. They skip ``--flush-session`` so sqlmap reuses
the session saved by the first run and does not test the parameter again.
``auto_follow`` chains dbs, tables, columns and a bounded dump on one finding.
Both accept an optional ``budget`` object (``take() -> bool``): each sqlmap
invocation consumes one unit and is refused with ``LIMIT_REACHED`` when the
budget is exhausted, so an active follow-up stays inside the guard request
limit. Follow-up history is kept in ``follow-history.json`` next to the sqlmap
artifacts, and every saved command has the cookie value redacted.
"""

from __future__ import annotations

import csv
import json
import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from core.poc_api import (MAX_EVIDENCE, PocContext, PocFinding, PocPlugin,
                          Status, finding_fingerprints)
from core.plugin_api import Severity
from core.poc_util import PARAM_HINTS

MAX_ENDPOINTS = 3
DETECT_TIMEOUT = 600
INJECTABLE_MARKERS = ("is vulnerable", "appears to be", "injection point")
MAX_LOG_LINES = 80
MAX_ROWS = 200
TECHNIQUES = "BEUSTQ"
DEFAULT_TECHNIQUE = "BEU"
DEFAULT_LEVEL = 2
DEFAULT_RISK = 2
HISTORY_FILE = "follow-history.json"
NOT_FOLLOWABLE = ("not found", "no injection", "timed out",
                  "could not be started", "dibatalkan")
FOLLOW_ACTIONS = {
    "dbs": "Daftar database",
    "tables": "Daftar tabel",
    "columns": "Daftar kolom",
    "dump": "Dump data",
    "query": "SQL query",
}
AUTO_SKIP_DBS = ("information_schema", "mysql", "performance_schema", "sys",
                 "postgres", "template0", "template1")
AUTO_MAX_DBS = 2
AUTO_MAX_TABLES = 3
AUTO_MAX_ROWS = 25
AUTO_MAX_COLUMNS = 30
LIMIT_REACHED = "request limit reached"
SQLMAP_PARAM_HINTS = tuple(dict.fromkeys(
    PARAM_HINTS.get("sqli", ()) + (
        "q", "s", "search", "query", "keyword", "keywords", "filter",
        "where", "name", "view", "file", "path", "cmd", "exec", "debug",
        "type", "action", "lang", "no", "key", "token")))
SQLI_HINT_PLUGINS = ("poc.sqli", "poc.sqli_error", "poc.sqli_dump",
                     "poc.sqli_shell", "poc.sqli_oob")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
STAMP_RE = re.compile(r"^\[\d{1,2}:\d{2}:\d{2}\]")
STAR_RE = re.compile(r"^\s*\[\*\]\s+(\S.*?)\s*$")


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _timeout_limit() -> int:
    raw = _env("XHG_SQLMAP_TIMEOUT")
    if raw.isdigit():
        return max(30, int(raw))
    return DETECT_TIMEOUT


def _technique() -> str:
    raw = _env("XHG_SQLMAP_TECHNIQUE", DEFAULT_TECHNIQUE).upper()
    cleaned = "".join(ch for ch in raw if ch in TECHNIQUES)
    return cleaned or DEFAULT_TECHNIQUE


def _bounded_env(name: str, default: int, low: int, high: int) -> int:
    raw = _env(name)
    if raw.isdigit():
        return min(high, max(low, int(raw)))
    return default


def _tamper_scripts() -> list:
    raw = _env("XHG_SQLMAP_TAMPER")
    out = []
    for item in re.split(r"[\s,;]+", raw):
        name = item.strip()
        if name and name not in out:
            out.append(name)
    return out


def _flag_on(name: str) -> bool:
    return _env(name).lower() in ("1", "true", "yes", "on")


def _dbms_name() -> str:
    return re.sub(r"\s+", " ", _env("XHG_SQLMAP_DBMS")).strip()


def _injectable(output: str) -> bool:
    low = output.lower()
    return any(marker in low for marker in INJECTABLE_MARKERS)


def is_followable(finding) -> bool:
    """True when a finding came from sqlmap and has a URL to continue on."""
    if finding is None:
        return False
    if getattr(finding, "plugin_id", "") != "poc.sqlmap":
        return False
    url = str(getattr(finding, "url", "") or "")
    if not url.startswith(("http://", "https://")):
        return False
    title = str(getattr(finding, "title", "") or "").lower()
    if any(part in title for part in NOT_FOLLOWABLE):
        return False
    return "sqlmap" in title and any(
        part in title for part in ("confirmed", "extracted", "follow", "dump"))


def redact_command(command) -> list:
    """Copy the command with cookie values replaced, safe for files."""
    out = [str(item) for item in (command or [])]
    index = 0
    while index < len(out):
        item = out[index]
        low = item.lower()
        if low == "--cookie" and index + 1 < len(out):
            out[index + 1] = "***"
            index += 2
            continue
        if low.startswith("--cookie="):
            out[index] = "--cookie=***"
        index += 1
    return out


def _tool() -> list:
    explicit = _env("XHG_SQLMAP")
    if explicit:
        raw = explicit.strip().strip('"').strip("'")
        folder = Path(raw)
        if folder.is_dir():
            for name, via_python in (("sqlmap.py", True),
                                     ("sqlmap", False),
                                     ("sqlmap.exe", False)):
                target = folder / name
                if target.is_file():
                    return ([sys.executable, str(target)] if via_python
                            else [str(target)])
            return []
        if folder.is_file():
            if raw.lower().endswith(".py"):
                return [sys.executable, raw]
            return [raw]
        if raw.lower().endswith(".py") and " " not in raw:
            return []
        parts = [item.strip('"') for item in shlex.split(explicit, posix=False)]
        if parts and parts[0].lower().endswith(".py"):
            return [sys.executable] + parts
        return parts
    found = shutil.which("sqlmap")
    if found:
        return [found]
    for candidate in ("sqlmap.py", "sqlmap"):
        if Path(candidate).is_file():
            return [sys.executable, candidate]
    return []


def _artifact_dir(ctx: PocContext) -> Path:
    base = ctx.artifacts_dir
    if not base:
        raw = ctx.config.get("artifacts_dir")
        base = Path(raw) if raw else None
    folder = (Path(base) if base else Path("poc_out")) / "sqlmap"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return folder


def _csv_snapshot(folder: Path) -> dict:
    stamp = {}
    for path in folder.rglob("*.csv"):
        try:
            info = path.stat()
        except OSError:
            continue
        stamp[path] = (info.st_mtime_ns, info.st_size)
    return stamp


def _parse_target(raw: str) -> tuple:
    """Split db.table:col,col into its parts; missing parts are empty."""
    chunk = (raw or "").split(";")[0].strip()
    columns = ""
    if ":" in chunk:
        chunk, _, columns = chunk.partition(":")
    database = ""
    table = chunk
    if "." in chunk:
        database, _, table = chunk.partition(".")
    return database.strip(), table.strip(), columns.strip()


def _choices(value) -> list:
    """Split a comma, semicolon or whitespace separated choice list."""
    if isinstance(value, (list, tuple, set)):
        items = [str(item) for item in value]
    else:
        items = re.split(r"[\s,;]+", str(value or ""))
    out = []
    for item in items:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def _url_base(url: str) -> str:
    try:
        parts = urlsplit(str(url or ""))
    except Exception:
        return str(url or "").lower()
    path = parts.path.rstrip("/") or "/"
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}"


def _query_params(url: str) -> list:
    try:
        pairs = parse_qsl(urlsplit(str(url or "")).query,
                          keep_blank_values=True)
    except Exception:
        return []
    out = []
    for key, _value in pairs:
        if key and key not in out:
            out.append(key)
    return out


def sqli_hints(findings) -> list:
    """(url, param) pairs from SQLi findings of the other PoC modules."""
    hints = []
    for finding in findings or []:
        plugin = str(getattr(finding, "plugin_id", "") or "")
        if plugin not in SQLI_HINT_PLUGINS:
            continue
        param = str(getattr(finding, "param", "") or "").strip()
        url = str(getattr(finding, "url", "") or "")
        if not param or not url.startswith(("http://", "https://")):
            continue
        pair = (url, param)
        if pair not in hints:
            hints.append(pair)
    return hints


def rank_targets(endpoints, own="", findings=None, chosen_endpoints="",
                 chosen_params="", limit: int = MAX_ENDPOINTS) -> list:
    """Rank sqlmap targets and the parameters to pass with ``-p``.

    Endpoints with a parameter named by an earlier SQLi finding come first,
    then endpoints with user chosen parameters, then endpoints with a risky
    parameter name, then the rest in discovery order. ``chosen_endpoints``
    holds comma separated URLs or path parts; ``chosen_params`` holds comma
    separated parameter names. Each result is ``{"url", "params"}`` and
    ``params`` is empty when sqlmap should test every parameter.
    """
    tokens = [token.lower() for token in _choices(chosen_endpoints)]
    wanted = [name.lower() for name in _choices(chosen_params)]
    risky = {name.lower() for name in SQLMAP_PARAM_HINTS}

    entries = []
    seen = set()
    for item in endpoints or []:
        url = str(getattr(item, "url", "") or "")
        params = [str(name) for name in (getattr(item, "params", None) or [])
                  if str(name)]
        if not url or not params or url in seen:
            continue
        seen.add(url)
        entries.append({"url": url, "params": params})

    own_url = str(own or "")
    if own_url:
        existing = next((entry for entry in entries
                         if entry["url"] == own_url), None)
        if existing is not None:
            entries.remove(existing)
            entries.insert(0, existing)
        elif own_url not in seen:
            entries.insert(0, {"url": own_url,
                               "params": _query_params(own_url)})

    if tokens:
        matched = [entry for entry in entries
                   if any(token == entry["url"].lower()
                          or token in entry["url"].lower()
                          or token in _url_base(entry["url"])
                          for token in tokens)]
        if matched:
            entries = matched

    hint_by_base = {}
    for hint_url, param in sqli_hints(findings):
        names = hint_by_base.setdefault(_url_base(hint_url), [])
        if param not in names:
            names.append(param)

    ranked = []
    for index, entry in enumerate(entries):
        params = entry["params"]
        low = {name.lower() for name in params}
        hints = [name for name in hint_by_base.get(_url_base(entry["url"]), [])
                 if name.lower() in low]
        expected = [name for name in params if name.lower() in wanted]
        selected = expected + [name for name in hints if name not in expected]
        if hints:
            score = 0
        elif expected:
            score = 1
        elif any(name.lower() in risky for name in params):
            score = 2
        else:
            score = 3
        ranked.append((score, index, entry["url"], selected))
    ranked.sort(key=lambda row: (row[0], row[1]))
    cap = max(0, int(limit))
    return [{"url": url, "params": selected}
            for _score, _index, url, selected in ranked[:cap]]


def _vulnerable_params(output: str, given=None) -> list:
    """Parameter names sqlmap reported as vulnerable, else the chosen ones."""
    found = []
    text = output or ""
    for pattern in (r"Parameter:\s*([A-Za-z0-9_.\-\[\]]+)\s*\(",
                    r"parameter\s+'([^']+)'\s+is vulnerable"):
        for name in re.findall(pattern, text, flags=re.I):
            name = str(name).strip()
            if name and name not in found:
                found.append(name)
    if found:
        return found
    return [str(name) for name in (given or []) if str(name)]


# --------------------------------------------------------------------------- #
# Merge duplicate SQLi findings
# --------------------------------------------------------------------------- #
SQLI_MERGE_PLUGINS = SQLI_HINT_PLUGINS + ("poc.sqlmap",)


def sqli_merge_key(finding):
    """(url base, lowercase param) when two SQLi findings describe one input."""
    if finding is None:
        return None
    extra = getattr(finding, "extra", None)
    if isinstance(extra, dict) and extra.get("follow_of"):
        return None
    plugin = str(getattr(finding, "plugin_id", "") or "")
    if plugin not in SQLI_MERGE_PLUGINS:
        return None
    param = str(getattr(finding, "param", "") or "").strip()
    url = str(getattr(finding, "url", "") or "")
    if not param or not url.startswith(("http://", "https://")):
        return None
    if plugin == "poc.sqlmap":
        title = str(getattr(finding, "title", "") or "").lower()
        if any(part in title for part in NOT_FOLLOWABLE):
            return None
        if not any(part in title for part in ("confirmed", "extracted")):
            return None
    return (_url_base(url), param.lower())


def _merge_score(finding) -> tuple:
    try:
        status = finding.status.rank
    except Exception:
        status = 0
    try:
        severity = finding.severity.rank
    except Exception:
        severity = 0
    plugin = str(getattr(finding, "plugin_id", "") or "")
    return (status, 1 if plugin == "poc.sqlmap" else 0, severity)


def _merge_finding(primary, other) -> None:
    """Fold one SQLi finding into the primary finding of the same input."""
    p_extra = primary.extra if isinstance(primary.extra, dict) else {}
    o_extra = other.extra if isinstance(other.extra, dict) else {}
    out_extra = dict(o_extra)
    out_extra.update(p_extra)
    other_plugin = str(getattr(other, "plugin_id", "") or "")
    sources = [str(item) for item in (p_extra.get("merged_from") or [])
               if item]
    if other_plugin and other_plugin != primary.plugin_id \
            and other_plugin not in sources:
        sources.append(other_plugin)
    for item in o_extra.get("merged_from") or []:
        if item and str(item) not in sources:
            sources.append(str(item))
    if sources:
        out_extra["merged_from"] = sources
    prints = [str(item) for item in (p_extra.get("merged_fingerprints") or [])
              if item]
    try:
        old_prints = list(finding_fingerprints(other))
    except Exception:
        old_prints = []
    key = primary.fingerprint()
    for item in old_prints + list(o_extra.get("merged_fingerprints") or []):
        text = str(item or "")
        if text and text != key and text not in prints:
            prints.append(text)
    if prints:
        out_extra["merged_fingerprints"] = prints
    primary.extra = out_extra

    p_ev = (primary.evidence or "").strip()
    o_ev = (other.evidence or "").strip()
    if o_ev and o_ev not in p_ev:
        label = other_plugin or "other module"
        if p_ev:
            primary.evidence = (p_ev + "\n\n=== also reported by " + label
                                + " ===\n" + o_ev)[:MAX_EVIDENCE]
        else:
            primary.evidence = o_ev[:MAX_EVIDENCE]
    primary.artifacts = list(dict.fromkeys(
        list(primary.artifacts or []) + list(other.artifacts or [])))
    primary.tags = list(dict.fromkeys(
        list(primary.tags or []) + list(other.tags or [])))
    if other_plugin != "poc.sqlmap":
        for field in ("curl", "request", "response"):
            value = getattr(other, field, "") or ""
            if value:
                setattr(primary, field, value)
    try:
        if other.severity.rank > primary.severity.rank:
            primary.severity = other.severity
    except Exception:
        pass
    for field in ("impact", "remediation"):
        if not (getattr(primary, field, "") or "") \
                and getattr(other, field, ""):
            setattr(primary, field, getattr(other, field, ""))
    label = other_plugin or "other module"
    note = ("Merged with " + label + " finding for the same URL and "
            "parameter (" + str(getattr(other, "title", "") or "") + ").")
    if note not in (primary.description or ""):
        primary.description = ((primary.description or "").rstrip()
                               + (" " if primary.description else "")
                               + note).strip()


def merge_sqli_findings(report) -> int:
    """Merge sqli_* and sqlmap findings that share a URL base and parameter.

    The strongest finding is kept (confirmed sqlmap first), enriched with the
    evidence, artifacts, tags and fingerprints of the others. Removed findings
    disappear from their plugin result; returns the number removed.
    """
    groups = {}
    for result in getattr(report, "results", []) or []:
        for finding in list(getattr(result, "findings", []) or []):
            key = sqli_merge_key(finding)
            if key:
                groups.setdefault(key, []).append((result, finding))
    removed = 0
    for group in groups.values():
        if len(group) < 2:
            continue
        _best_result, best = max(
            group, key=lambda pair: _merge_score(pair[1]))
        for result, finding in group:
            if finding is best:
                continue
            _merge_finding(best, finding)
            try:
                result.findings.remove(finding)
            except ValueError:
                pass
            removed += 1
    return removed


def _base_args(url: str, outdir: Path, cookie: str = "",
               headers=None) -> list:
    """Arguments shared by the first run and by follow-up actions."""
    command = [
        "-u", url,
        "--batch",
        "--technique=" + _technique(),
        "--level", str(_bounded_env("XHG_SQLMAP_LEVEL", DEFAULT_LEVEL, 1, 5)),
        "--risk", str(_bounded_env("XHG_SQLMAP_RISK", DEFAULT_RISK, 1, 3)),
        "--threads", "1",
        "--retries", "1",
        "--timeout", "20",
        "--output-dir", str(outdir),
    ]
    tampers = _tamper_scripts()
    if tampers:
        command += ["--tamper", ",".join(tampers)]
    dbms = _dbms_name()
    if dbms:
        command += ["--dbms", dbms]
    random_agent = _flag_on("XHG_SQLMAP_RANDOM_AGENT")
    if random_agent:
        command.append("--random-agent")
    if cookie:
        command += ["--cookie", str(cookie)]
    for key, value in (headers or {}).items():
        if str(key).lower() == "user-agent" and not random_agent:
            command += ["--user-agent", str(value)]
    if urlsplit(url).scheme == "https":
        command += ["--force-ssl"]
    return command


def follow_command(base: list, url: str, action: str, value: str = "",
                   outdir: Path = None, cookie: str = "",
                   headers=None, where: str = "", rows: int = 0,
                   start: int = 0) -> list:
    """Build the sqlmap command for one follow-up action on a finding."""
    if action not in FOLLOW_ACTIONS:
        raise ValueError("aksi tidak dikenal: " + str(action))
    folder = Path(outdir) if outdir else Path("poc_out") / "sqlmap"
    command = list(base) + _base_args(url, folder, cookie, headers)
    database, table, columns = _parse_target(value)
    if action == "dbs":
        command += ["--dbs"]
    elif action == "tables":
        wanted = (value.strip().split(";")[0].split(":")[0]
                  .split(".")[0].strip())
        if wanted:
            command += ["-D", wanted]
        command += ["--tables"]
    elif action == "columns":
        if database:
            command += ["-D", database]
        if table:
            command += ["-T", table]
        command += ["--columns"]
    elif action == "dump":
        if database:
            command += ["-D", database]
        if table:
            command += ["-T", table]
        if columns:
            command += ["-C", columns]
        try:
            start_n = max(0, int(start or 0))
            rows_n = max(0, int(rows or 0))
        except (TypeError, ValueError):
            start_n, rows_n = 0, 0
        if start_n:
            command += ["--start", str(start_n)]
        if rows_n:
            stop = start_n + rows_n - 1 if start_n else rows_n
            command += ["--stop", str(stop)]
        condition = (where or "").strip()
        if condition:
            command += ["--where", condition]
        command += ["--dump"]
    else:
        if not value.strip():
            raise ValueError("SQL query kosong")
        command += ["--sql-query", value.strip()]
    return command


def _stream(log, command: list, limit: int, want_code: bool = False,
            cancel=None) -> tuple:
    """Run sqlmap, forward its progress to the log, and keep all output."""
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
        errors="replace", bufsize=1)
    lines = []
    box: "queue.Queue" = queue.Queue()

    def reader() -> None:
        try:
            for raw in process.stdout:
                box.put(raw)
        except Exception:
            pass
        finally:
            box.put(None)

    reader_thread = threading.Thread(target=reader, name="sqlmap-reader",
                                     daemon=True)
    reader_thread.start()
    deadline = time.monotonic() + limit
    started = False
    shown = 0
    hidden = 0
    timed_out = False
    cancelled = False
    while True:
        if cancel is not None and cancel.is_set():
            cancelled = True
            break
        left = deadline - time.monotonic()
        if left <= 0:
            timed_out = True
            break
        wait = left if cancel is None else min(left, 0.2)
        try:
            raw = box.get(timeout=wait)
        except queue.Empty:
            continue
        if raw is None:
            break
        lines.append(raw)
        cleaned = ANSI_RE.sub("", raw).strip()
        if not cleaned:
            continue
        if not started:
            if not STAMP_RE.match(cleaned):
                continue
            started = True
        if shown >= MAX_LOG_LINES:
            hidden += 1
            continue
        shown += 1
        log("sqlmap: " + cleaned[:220])
    if timed_out or cancelled:
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except Exception:
        pass
    reader_thread.join(timeout=1.0)
    if not reader_thread.is_alive():
        try:
            process.stdout.close()
        except Exception:
            pass
    if cancelled:
        log("sqlmap: dibatalkan, proses dihentikan")
    elif timed_out:
        log(f"sqlmap: timeout setelah {limit} detik, proses dihentikan")
    if hidden:
        log(f"sqlmap: {hidden} baris lain tidak ditampilkan, lihat sqlmap.txt")
    text = "".join(lines)
    if want_code:
        return text, timed_out, cancelled, process.returncode
    return text, timed_out, cancelled


def _pipe_cells(line: str):
    """Cells of a sqlmap table row, or None when the line is not one."""
    text = ANSI_RE.sub("", line or "").strip()
    if len(text) < 2 or not (text.startswith("|") and text.endswith("|")):
        return None
    inner = text[1:-1]
    cells = [cell.strip() for cell in inner.split("|")]
    if not any(cells):
        return None
    return cells


def _parse_list(action: str, output: str) -> list:
    """Names listed by --dbs, --tables or --columns, in output order."""
    text = ANSI_RE.sub("", output or "")
    names = []

    def add(name: str) -> None:
        name = str(name or "").strip().strip("`\"'")
        if not name or name.lower() in ("column", "type", "null", "default"):
            return
        if name not in names:
            names.append(name)

    if action == "dbs":
        for line in text.splitlines():
            match = STAR_RE.match(line)
            if match:
                add(match.group(1))
    elif action == "tables":
        for line in text.splitlines():
            cells = _pipe_cells(line)
            if cells is not None and len(cells) == 1:
                add(cells[0])
        if not names:
            for line in text.splitlines():
                match = STAR_RE.match(line)
                if match:
                    add(match.group(1))
    elif action == "columns":
        for line in text.splitlines():
            cells = _pipe_cells(line)
            if cells is not None and len(cells) >= 2:
                add(cells[0])
    return names[:MAX_ROWS]


def _query_rows(output: str) -> list:
    """Rows of a --sql-query result table read back from stdout."""
    rows = []
    for line in ANSI_RE.sub("", output or "").splitlines():
        cells = _pipe_cells(line)
        if cells is None:
            continue
        rows.append("sqlmap :: " + " | ".join(cells))
        if len(rows) >= MAX_ROWS:
            break
    return rows


def _stream_follow(say, command: list, limit: int, cancel=None) -> tuple:
    return _stream(say, command, limit, True, cancel)


def follow_up(url: str, action: str, value: str = "", *, cookie: str = "",
              headers=None, outdir=None, limit: int = None,
              log=None, where: str = "", rows: int = 0, start: int = 0,
              cancel=None, budget=None) -> dict:
    """Run one follow-up action on a known URL, reusing sqlmap's session.

    When ``budget`` is given (an object with ``take() -> bool``), one
    invocation consumes one unit and the step is refused when the budget is
    exhausted, so a follow-up run stays inside the guard request limit.
    """
    say = log or (lambda _message: None)
    base = _tool()
    label = FOLLOW_ACTIONS.get(action, action)
    empty = {"ok": False, "error": "", "command": [], "output": "",
             "rows": [], "lists": [], "file": "", "timed_out": False,
             "cancelled": False, "label": label, "value": value or "",
             "limit_reached": False}
    if not base:
        return dict(empty, error="sqlmap tidak ditemukan; isi Path sqlmap di "
                                  "tab PoC")
    if cancel is not None and cancel.is_set():
        return dict(empty, error="dibatalkan", cancelled=True)
    folder = Path(outdir) if outdir else Path("poc_out") / "sqlmap"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    try:
        command = follow_command(base, url, action, value, folder, cookie,
                                 headers, where=where, rows=rows, start=start)
    except ValueError as exc:
        return dict(empty, error=str(exc))
    if budget is not None and not budget.take():
        say("sqlmap: request limit reached; follow-up stopped")
        return dict(empty, error=LIMIT_REACHED, command=command,
                    limit_reached=True)
    before = _csv_snapshot(folder)
    say("sqlmap: tindak lanjut " + label.lower() + " di " + url)
    try:
        output, timed_out, cancelled, code = _stream_follow(
            say, command, limit or _timeout_limit(), cancel)
    except OSError as exc:
        say("sqlmap: gagal dijalankan: " + str(exc))
        return dict(empty, error=str(exc), command=command)
    rows_found = _rows_from(folder, before)
    if action == "query" and not rows_found:
        rows_found = _query_rows(output)
    lists = _parse_list(action, output)
    target = folder / ("follow-" + action + ".txt")
    try:
        target.write_text(" ".join(redact_command(command)) + "\n\n" + output,
                          "utf-8")
    except OSError:
        target = None
    failed = (not timed_out and not cancelled
              and code not in (0, None))
    if cancelled:
        error = "dibatalkan"
    elif timed_out:
        error = "timeout"
    elif failed:
        error = f"sqlmap keluar dengan kode {code}"
    else:
        error = ""
    if cancelled:
        say("sqlmap: tindak lanjut dibatalkan")
    elif timed_out:
        say(f"sqlmap: timeout {limit or _timeout_limit()} detik saat tindak lanjut")
    elif failed:
        say("sqlmap: " + error)
    return {"ok": not timed_out and not cancelled and not failed,
            "error": error,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "command": command,
            "output": output,
            "rows": rows_found,
            "lists": lists,
            "file": str(target) if target else "",
            "label": label,
            "value": value or ""}


def auto_follow(url: str, *, cookie: str = "", headers=None, outdir=None,
                limit: int = None, log=None, where: str = "", rows: int = 0,
                start: int = 0, cancel=None, max_dbs: int = AUTO_MAX_DBS,
                max_tables: int = AUTO_MAX_TABLES,
                max_rows: int = AUTO_MAX_ROWS,
                max_columns: int = AUTO_MAX_COLUMNS, budget=None) -> dict:
    """Chain dbs, tables, columns and a bounded dump on one finding.

    System databases are skipped. At most ``max_dbs`` databases and
    ``max_tables`` tables are visited; each dump stops after ``rows`` rows
    (``max_rows`` when zero). The chain stops on cancel, timeout or error,
    but ``steps`` keeps every attempt made so far. When ``budget`` is given,
    every step consumes one unit and the chain stops at the request limit.
    """
    steps = []

    def finish(ok: bool, error: str = "", cancelled: bool = False,
               timed_out: bool = False) -> dict:
        limit_reached = any(
            bool((step.get("result") or {}).get("limit_reached"))
            for step in steps)
        return {"ok": ok, "error": error, "cancelled": cancelled,
                "timed_out": timed_out, "steps": steps, "url": url,
                "limit_reached": limit_reached}

    if cancel is not None and cancel.is_set():
        return finish(False, "dibatalkan", cancelled=True)

    def run(action: str, value: str, dump_rows: int = 0) -> dict:
        result = follow_up(url, action, value, cookie=cookie, headers=headers,
                           outdir=outdir, limit=limit, log=log, where=where,
                           rows=dump_rows, start=start, cancel=cancel,
                           budget=budget)
        steps.append({"action": action, "value": value, "result": result})
        return result

    def stop(result: dict) -> dict:
        return finish(False, str(result.get("error") or "gagal"),
                      bool(result.get("cancelled")),
                      bool(result.get("timed_out")))

    first = run("dbs", "")
    if not first.get("ok"):
        return stop(first)
    try:
        db_cap = max(1, int(max_dbs))
        table_cap = max(1, int(max_tables))
        col_cap = max(1, int(max_columns))
        row_cap = int(rows or 0) or int(max_rows or 0) or AUTO_MAX_ROWS
        row_cap = max(1, row_cap)
    except (TypeError, ValueError):
        db_cap, table_cap, col_cap = (AUTO_MAX_DBS, AUTO_MAX_TABLES,
                                      AUTO_MAX_COLUMNS)
        row_cap = AUTO_MAX_ROWS

    databases = [name for name in (first.get("lists") or [])
                 if str(name).lower() not in AUTO_SKIP_DBS][:db_cap]
    tables_left = table_cap
    for database in databases:
        if tables_left <= 0:
            break
        table_result = run("tables", str(database))
        if not table_result.get("ok"):
            return stop(table_result)
        names = [name for name in (table_result.get("lists") or [])
                 if name][:tables_left]
        for table in names:
            if tables_left <= 0:
                break
            target = str(database) + "." + str(table)
            column_result = run("columns", target)
            if not column_result.get("ok"):
                return stop(column_result)
            columns = [name for name in (column_result.get("lists") or [])
                       if name][:col_cap]
            dump_value = target + (":" + ",".join(columns) if columns else "")
            dump_result = run("dump", dump_value, row_cap)
            if not dump_result.get("ok"):
                return stop(dump_result)
            tables_left -= 1
    return finish(True)


def _rows_from(folder: Path, before: dict = None) -> list:
    lines = []
    for path in sorted(folder.rglob("*.csv")):
        if before is not None:
            try:
                info = path.stat()
            except OSError:
                continue
            if before.get(path) == (info.st_mtime_ns, info.st_size):
                continue
        try:
            with path.open("r", encoding="utf-8", errors="replace",
                           newline="") as handle:
                for row in csv.reader(handle):
                    if row:
                        lines.append(path.name + " :: " + " | ".join(row))
        except OSError:
            continue
        if len(lines) >= MAX_ROWS:
            break
    return lines


# --------------------------------------------------------------------------- #
# Follow-up history
# --------------------------------------------------------------------------- #
def _history_path(folder) -> Path:
    return Path(folder) / HISTORY_FILE


def load_history(folder) -> dict:
    try:
        data = json.loads(_history_path(folder).read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def history_for(folder, key: str) -> list:
    entries = load_history(folder).get(str(key or ""))
    return list(entries) if isinstance(entries, list) else []


def append_history(folder, key: str, action: str, value: str,
                   result: dict) -> dict:
    """Add one follow-up attempt to follow-history.json, cookie redacted."""
    folder = Path(folder)
    entry = {
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "label": FOLLOW_ACTIONS.get(action, action),
        "value": str(value or ""),
        "command": " ".join(redact_command(result.get("command") or [])),
        "ok": bool(result.get("ok")),
        "error": str(result.get("error") or ""),
        "rows": len(result.get("rows") or []),
        "file": str(result.get("file") or ""),
    }
    data = load_history(folder)
    name = str(key or "")
    items = data.get(name)
    if not isinstance(items, list):
        items = []
    items.append(entry)
    data[name] = items[-50:]
    try:
        folder.mkdir(parents=True, exist_ok=True)
        _history_path(folder).write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n", "utf-8")
    except OSError:
        pass
    return entry


# --------------------------------------------------------------------------- #
# Follow-up findings (shared by the UI and the CLI)
# --------------------------------------------------------------------------- #
def _artifact_rel(path, outdir) -> list:
    if not path:
        return []
    try:
        target = Path(path).resolve()
        base = Path(outdir).resolve().parent.parent
        return [target.relative_to(base).as_posix()]
    except Exception:
        return [str(path).replace("\\", "/")]


def make_follow_finding(finding, action: str, result: dict):
    """Build the PocFinding for a successful follow-up, or None."""
    from core.poc_api import PocFinding, Status

    label = result.get("label") or FOLLOW_ACTIONS.get(action, action)
    rows = result.get("rows") or []
    lists = result.get("lists") or []
    output = result.get("output") or ""
    extra = dict(getattr(finding, "extra", None) or {})
    extra["follow_of"] = finding.fingerprint()
    extra["follow_of_title"] = finding.title
    extra["follow_action"] = action
    extra["follow_value"] = str(result.get("value") or "")
    url = str(extra.get("sqlmap_url") or finding.url)
    outdir = str(extra.get("sqlmap_out") or Path("poc_out") / "sqlmap")
    path = result.get("file") or ""
    artifacts = _artifact_rel(path, outdir)
    common = dict(
        status=Status.CONFIRMED, confidence="high", category="poc.sqli",
        url=url, param=finding.param, method=finding.method or "GET",
        description="Follow-up from the selected sqlmap finding; sqlmap "
                    "reused its saved session instead of a new scan.",
        remediation="Prepared statements for every parameter.",
        cwe="CWE-89", owasp="A03:2021", plugin_id="poc.sqlmap",
        artifacts=artifacts, extra=extra)
    if rows:
        return PocFinding(
            title="sqlmap follow-up: dumped rows (" + label.lower() + ")",
            severity=Severity.CRITICAL,
            evidence="\n".join(rows[:120])[:4000],
            impact="Data behind the endpoint is readable.",
            tags=["sqli", "sqlmap", "dump", "follow-up"], **common)
    if lists:
        return PocFinding(
            title="sqlmap follow-up: " + label.lower(),
            severity=Severity.HIGH,
            evidence="\n".join(lists[:120])[:4000],
            impact="The schema behind the endpoint is readable.",
            tags=["sqli", "sqlmap", "follow-up"], **common)
    tail = output.strip()[-2000:]
    if not tail:
        return None
    return PocFinding(
        title="sqlmap follow-up: " + label.lower(),
        severity=Severity.HIGH, evidence=tail,
        impact="The parameter reaches the query.",
        tags=["sqli", "sqlmap", "follow-up"], **common)


def _follow_key(finding):
    """Identifies one follow-up step independent of the result title."""
    extra = getattr(finding, "extra", None)
    if not isinstance(extra, dict) or not extra.get("follow_of"):
        return None
    return (str(extra.get("follow_of") or ""),
            str(extra.get("follow_action") or ""),
            str(extra.get("follow_value") or ""),
            str(getattr(finding, "url", "") or ""),
            str(getattr(finding, "param", "") or "").lower())


def _carry_fingerprints(new_finding, old_finding) -> None:
    extra = new_finding.extra if isinstance(new_finding.extra, dict) else {}
    prints = [str(item) for item in (extra.get("merged_fingerprints") or [])
              if item]
    try:
        old_prints = list(finding_fingerprints(old_finding))
    except Exception:
        old_prints = []
    key = new_finding.fingerprint()
    for item in old_prints:
        if item and item != key and item not in prints:
            prints.append(item)
    if prints:
        extra["merged_fingerprints"] = prints
        new_finding.extra = extra


def add_follow_finding(report, new_finding) -> None:
    """Attach a follow-up finding, replacing earlier entries for the same step.

    A rerun with the same action and target value replaces the old finding in
    place instead of adding a duplicate, even when the result shape changed
    the title (rows vs lists vs plain output) or the old entry used the
    earlier title-based fingerprint.
    """
    from core.poc_api import PocResult

    key = new_finding.fingerprint()
    new_step = _follow_key(new_finding)
    target = None
    replaced = False
    for result in report.results:
        kept = []
        for finding in result.findings:
            same = finding.fingerprint() == key
            if not same and new_step is not None:
                same = _follow_key(finding) == new_step
            if same:
                if not replaced:
                    _carry_fingerprints(new_finding, finding)
                    kept.append(new_finding)
                    replaced = True
                    if target is None:
                        target = result
                continue
            kept.append(finding)
        result.findings = kept
    if replaced:
        return
    target = None
    for item in report.results:
        if item.plugin_id == "poc.sqlmap":
            target = item
            break
    if target is None:
        target = PocResult(plugin_id="poc.sqlmap",
                           plugin_name="sqlmap (delegated)")
        report.results.append(target)
    target.findings.append(new_finding)


def record_follow(report, finding, action: str, result: dict):
    """Build and attach the follow-up finding; returns it or None."""
    new_finding = make_follow_finding(finding, action, result)
    if new_finding is None:
        return None
    add_follow_finding(report, new_finding)
    return new_finding


class SqlmapRun(PocPlugin):
    id = "poc.sqlmap"
    name = "sqlmap (delegated)"
    description = "Runs sqlmap on the crawled endpoints and reads its output back."
    version = "1.0.0"
    order = 52
    needs = ("crawl",)

    @property
    def timeout_seconds(self) -> float:
        """The engine must wait for every endpoint sqlmap may try."""
        return _timeout_limit() * MAX_ENDPOINTS + 60.0

    def run(self, ctx: PocContext) -> None:
        base = _tool()
        own = ctx.config.get("url") or ctx.target
        if not base:
            ctx.log("sqlmap: path kosong atau tidak valid; mencari di PATH "
                    "dan folder kerja")
            ctx.emit(
                title="sqlmap not found",
                severity=Severity.INFO, status=Status.OBSERVED, confidence="high",
                category="poc.sqli", url=str(own or ""),
                method="GET",
                description="Neither sqlmap on PATH nor sqlmap.py in the working "
                            "directory could be found.",
                impact="No delegated run.",
                remediation="Install sqlmap or set XHG_SQLMAP to its path.",
                cwe="CWE-89", owasp="A03:2021", tags=["sqli", "sqlmap"])
            return

        ctx.log("sqlmap: memakai " + " ".join(base))
        targets = rank_targets(
            ctx.endpoints(), own if isinstance(own, str) else "",
            findings=ctx.config.get("_findings"),
            chosen_endpoints=_env("XHG_SQLMAP_ENDPOINTS"),
            chosen_params=_env("XHG_SQLMAP_PARAMS"))
        if targets:
            ctx.log("sqlmap: target " + "; ".join(
                target["url"] + (" -p " + ",".join(target["params"])
                                 if target["params"] else "")
                for target in targets))

        outdir = _artifact_dir(ctx)
        tested = []
        found = 0
        stopped = False
        for target in targets:
            url = target["url"]
            outcome = self._run_one(ctx, base, url, tested,
                                    target.get("params") or [])
            if outcome == "injectable":
                found += 1
            elif outcome == "error":
                stopped = True
                break

        rel = self._write_tested(ctx, outdir, tested)
        test_lines = [f"{outcome:<10} {url}" for url, outcome in tested]
        tested_summary = "; ".join(f"{url} [{outcome}]"
                                   for url, outcome in tested)

        if found == 0 and not stopped:
            finding = ctx.emit(
                title="sqlmap found no injection on the crawled endpoints",
                severity=Severity.INFO, status=Status.OBSERVED,
                confidence="medium", category="poc.sqli", url=str(own or ""),
                method="GET",
                evidence="\n".join(test_lines) or "no endpoint was tested",
                description=f"sqlmap was run against {len(tested)} candidate "
                            "endpoint(s) and reported nothing injectable.",
                impact="Nothing to extract.",
                remediation="Raise --level or --risk, or supply a login.",
                cwe="CWE-89", owasp="A03:2021",
                tags=["sqli", "sqlmap", "tested"],
                extra={"sqlmap_out": str(outdir),
                       "sqlmap_tested": tested_summary})

        self._decorate(ctx, tested_summary, rel)

    def _write_tested(self, ctx: PocContext, outdir: Path, tested: list) -> str:
        lines = [f"{outcome:<10} {url}" for url, outcome in tested]
        path = Path(outdir) / "targets.txt"
        try:
            path.write_text("\n".join(lines) + ("\n" if lines else ""),
                            "utf-8")
        except OSError:
            return ""
        base = ctx.artifacts_dir
        if not base:
            raw = ctx.config.get("artifacts_dir")
            base = Path(raw) if raw else None
        if base:
            try:
                return path.resolve().relative_to(
                    Path(base).resolve().parent).as_posix()
            except Exception:
                pass
        return str(path).replace("\\", "/")

    def _decorate(self, ctx: PocContext, tested_summary: str, rel: str) -> None:
        for finding in ctx.findings():
            extra = finding.extra if isinstance(finding.extra, dict) else {}
            extra["sqlmap_tested"] = tested_summary
            if rel:
                extra["sqlmap_tested_file"] = rel
                if rel not in finding.artifacts:
                    finding.artifacts.append(rel)
            finding.extra = extra

    def _command(self, ctx: PocContext, base: list, url: str,
                 outdir: Path, params=None) -> list:
        cookie = ctx.config.get("cookie") or ""
        headers = ctx.config.get("headers") or {}
        command = list(base) + ["--flush-session"] + _base_args(
            url, outdir, cookie, headers)
        if params:
            command += ["-p", ",".join(params)]

        query = _env("XHG_SQLMAP_QUERY")
        wanted = _env("XHG_SQLI_TABLE")
        if query:
            command += ["--sql-query", query]
        elif wanted:
            database, table, columns = _parse_target(wanted)
            if database:
                command += ["-D", database]
            if table:
                command += ["-T", table]
            if columns:
                command += ["-C", columns]
            limit = _env("XHG_SQLI_ROWS")
            if limit.isdigit() and int(limit) > 0:
                command += ["--stop", str(int(limit))]
            condition = _env("XHG_SQLI_WHERE")
            if condition:
                command += ["--where", condition]
            command += ["--dump"]

        extra = _env("XHG_SQLMAP_EXTRA")
        if extra:
            command += extra.split()
        return command

    def _run_stream(self, ctx: PocContext, command: list, limit: int) -> tuple:
        """Run sqlmap, forward its progress to the log, and keep all output."""
        return _stream(ctx.log, command, limit)

    def _run_one(self, ctx: PocContext, base: list, url: str,
                 tested: list = None, params=None) -> str:
        """Run one endpoint and return clean, injectable, timeout or error."""
        def mark(outcome: str) -> str:
            if tested is not None:
                tested.append((url, outcome))
            return outcome

        outdir = _artifact_dir(ctx)
        limit = _timeout_limit()
        command = self._command(ctx, base, url, outdir, params)
        before = _csv_snapshot(outdir)
        ctx.log("sqlmap: menjalankan " + url)

        try:
            output, timed_out, _cancelled = self._run_stream(ctx, command, limit)
        except OSError as exc:
            ctx.log("sqlmap: gagal dijalankan: " + str(exc))
            ctx.emit(
                title="sqlmap could not be started",
                severity=Severity.INFO, status=Status.OBSERVED, confidence="high",
                category="poc.sqli", url=url, method="GET",
                evidence=" ".join(redact_command(command)) + "\n\n" + str(exc),
                description="The command was built but the process failed.",
                impact="No delegated run.",
                remediation="Check XHG_SQLMAP.",
                cwe="CWE-89", owasp="A03:2021", tags=["sqli", "sqlmap"])
            return mark("error")

        text = " ".join(redact_command(command)) + "\n\n" + output
        try:
            (outdir / "sqlmap.txt").write_text(text, "utf-8")
        except OSError:
            pass

        if timed_out:
            ctx.log(f"sqlmap: timeout {limit} detik di {url}; "
                    f"{len(output.splitlines())} baris output tersimpan")
            ctx.emit(
                title="sqlmap run timed out",
                severity=Severity.INFO, status=Status.OBSERVED, confidence="low",
                category="poc.sqli", url=url, method="GET",
                evidence=output[-2000:],
                description=f"sqlmap did not finish within {limit} seconds.",
                impact="Partial or no result.",
                remediation="Raise the sqlmap timeout field (XHG_SQLMAP_TIMEOUT), "
                            "or narrow with -p.",
                cwe="CWE-89", owasp="A03:2021", tags=["sqli", "sqlmap"])
            return mark("timeout")

        if not _injectable(output):
            ctx.log("sqlmap: tidak ada injeksi di " + url)
            return mark("clean")

        payloads = [line.strip() for line in output.splitlines()
                    if "Payload:" in line][:6]
        rows = _rows_from(outdir, before)
        body = "\n".join(rows[:120])
        vulnerable = _vulnerable_params(output, params)
        param = vulnerable[0] if len(vulnerable) == 1 else ""
        if not param and params and len(params) == 1:
            param = str(params[0])

        ctx.log("sqlmap: injeksi ditemukan di " + url)
        follow_hint = (" Select this finding and use Tindak lanjut sqlmap "
                       "(Daftar database, Daftar tabel, Daftar kolom, Dump data, "
                       "SQL query) to continue without scanning again.")
        extra = {"sqlmap_url": url, "sqlmap_out": str(outdir)}
        if rows:
            ctx.emit(
                title="sqlmap extracted rows",
                severity=Severity.CRITICAL, status=Status.CONFIRMED,
                confidence="high", category="poc.sqli", url=url,
                param=param, method="GET",
                evidence="\n".join(payloads) + "\n\n=== rows ===\n" + body,
                description="sqlmap confirmed the injection and dumped rows "
                            "through it." + follow_hint,
                impact="Data behind the endpoint is readable.",
                remediation="Prepared statements for every parameter.",
                cwe="CWE-89", owasp="A03:2021",
                tags=["sqli", "sqlmap", "dump"], extra=extra)
            return mark("injectable")

        ctx.emit(
            title="sqlmap confirmed an injection",
            severity=Severity.HIGH, status=Status.CONFIRMED, confidence="high",
            category="poc.sqli", url=url, param=param, method="GET",
            evidence="\n".join(payloads) or output[-2000:],
            description="sqlmap reported the parameter vulnerable; no dump was "
                        "requested for this run." + follow_hint,
            impact="The parameter reaches the query.",
            remediation="Prepared statements for every parameter.",
            cwe="CWE-89", owasp="A03:2021", tags=["sqli", "sqlmap"],
            extra=extra)
        return mark("injectable")
