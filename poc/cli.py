"""CLI surface for PoC mode (wired from main.py).

Only profiles is imported at module level, because argument registration needs
the profile names. Everything heavier is imported inside cmd_poc so a broken
engine can never stop --poc from being recognised.

Target and credentials
----------------------
--poc may be a bare host; the scheme is resolved before anything else runs.
--creds fills login URL, fields, account A and cookie from a store keyed by
host, but never overrides a flag you passed yourself.

Login
-----
Either name the form with --login-url or let --auto-login look for it on the
target, bounded to three pages. A manual URL always wins over discovery. The
form is never submitted without an account, so --auto-login insists on --as-a
(or a store entry that carries one).

The gate settings go to auth.configure rather than into the options dataclass,
so the engine stays untouched. A PIN is validated before it is sent and sent
once; a captcha is fetched, written into the artifact folder and asked for on
the terminal. --pin-b carries a separate code for account B.

Baseline discipline
-------------------
--baseline suppresses findings already accepted, so the gate only fires on
something new. --write-baseline merges the current run into a baseline file,
which is meant to be committed and reviewed.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import signal
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import profiles


def add_arguments(parser) -> None:
    group = parser.add_argument_group("PoC mode (active)")
    group.add_argument("--poc", metavar="URL", help="target URL or bare host")
    group.add_argument("--poc-dry-run", action="store_true",
                       help="plan only: list the requests that would be sent "
                            "and send nothing")
    group.add_argument("--poc-confirm-owned", action="store_true",
                       help="confirm you own or have permission to test the "
                            "target; required for active runs")
    group.add_argument("--creds", metavar="FILE",
                       help="credential store; fills login URL, user and cookie")
    group.add_argument("--poc-only", help="comma separated module ids to run")
    group.add_argument("--poc-out", metavar="DIR", help="artifact folder")
    group.add_argument("--poc-json", metavar="FILE", help="write JSON results")
    group.add_argument("--poc-md", metavar="FILE", help="write Markdown results")
    group.add_argument("--poc-follow", metavar="FINDING",
                       help="run a sqlmap follow-up on a finding from poc-report.json "
                            "(fingerprint, number, URL, or 'list'); 'list' is "
                            "read-only, active follow-ups need the safety guard")
    group.add_argument("--follow-action",
                       choices=["dbs", "tables", "columns", "dump", "query"],
                       default="dbs",
                       help="sqlmap follow-up action (default: dbs)")
    group.add_argument("--follow-value", default="", metavar="VALUE",
                       help="DB[.table[:col,col]] or SQL for the follow-up")
    group.add_argument("--follow-where", default="", metavar="SQL",
                       help="WHERE condition for a dump follow-up")
    group.add_argument("--follow-rows", type=int, default=0, metavar="N",
                       help="maximum dump rows (sqlmap --stop; auto/pick default 25)")
    group.add_argument("--follow-start", type=int, default=0, metavar="N",
                       help="first dump row (sqlmap --start)")
    group.add_argument("--follow-auto", action="store_true",
                       help="with --poc-follow: run dbs, tables, columns and a "
                            "bounded dump automatically")
    group.add_argument("--follow-pick", action="store_true",
                       help="with --poc-follow: pick database, table and "
                            "columns interactively, then dump (bounded)")
    group.add_argument("--follow-session", action="store_true",
                       help="with --poc-follow: run several actions in one "
                            "interactive session on the same finding")
    group.add_argument("--follow-all", action="store_true",
                       help="queue every followable sqlmap finding; one Ctrl+C "
                            "stops the whole queue")
    group.add_argument("--sqlmap-technique", default="", metavar="BEU",
                       help="sqlmap techniques (default: BEU)")
    group.add_argument("--sqlmap-level", type=int, default=0,
                       help="sqlmap --level 1-5 (default: 2)")
    group.add_argument("--sqlmap-risk", type=int, default=0,
                       help="sqlmap --risk 1-3 (default: 2)")
    group.add_argument("--sqlmap-tamper", default="", metavar="LIST",
                       help="comma separated tamper scripts for sqlmap "
                            "--tamper (WAF bypass)")
    group.add_argument("--sqlmap-random-agent", action="store_true",
                       help="use sqlmap --random-agent for WAF bypass")
    group.add_argument("--sqlmap-dbms", default="", metavar="DBMS",
                       help="force sqlmap --dbms (mysql, postgresql, mssql, ...)")
    group.add_argument("--sqlmap-endpoints", default="", metavar="LIST",
                       help="comma separated URLs or path parts to give sqlmap "
                            "(default: ranked automatically)")
    group.add_argument("--sqlmap-params", default="", metavar="LIST",
                       help="comma separated parameter names for sqlmap -p "
                            "(default: risky names and earlier SQLi findings)")
    group.add_argument("--poc-html", metavar="FILE", help="write an HTML PoC report")
    group.add_argument("--poc-sarif", metavar="FILE", help="write a SARIF 2.1.0 PoC report")
    group.add_argument("--poc-redact-sensitive", action="store_true",
                       help="mask emails, hashes, cards and tokens in "
                            "Markdown, HTML and SARIF reports")
    group.add_argument("--poc-har", metavar="FILE", help="write the raw traffic as HAR")
    group.add_argument("--baseline", metavar="FILE",
                       help="suppress findings already recorded in this baseline")
    group.add_argument("--write-baseline", metavar="FILE",
                       help="merge this run's findings into a baseline file")
    group.add_argument("--fail-on", choices=["none", "medium", "high", "critical"],
                       default="none",
                       help="exit 3 when a new confirmed finding reaches this severity")
    group.add_argument("--profile", choices=sorted(profiles.PROFILES),
                       default=profiles.DEFAULT_PROFILE,
                       help="pacing/reach preset (default: normal)")
    group.add_argument("--scope", metavar="FILE",
                       help="scope allowlist file; required for active runs "
                            "and active --poc-follow; URLs outside it are "
                            "never requested")
    group.add_argument("--resume", metavar="FILE",
                       help="state file; skip completed modules and reuse cache")
    group.add_argument("--no-cache", action="store_true",
                       help="ignore the response cache from the state file")
    group.add_argument("--cache-ttl", type=float, default=300.0,
                       help="cache lifetime in seconds (default 300)")
    group.add_argument("--force", action="store_true",
                       help="reuse a state file recorded for another target")
    group.add_argument("--from-spec", metavar="FILE",
                       help="map routes from an OpenAPI/Swagger JSON document")
    group.add_argument("--spec-limit", type=int, default=200,
                       help="maximum routes taken from the spec (default 200)")
    group.add_argument("--from-har", metavar="FILE",
                       help="map routes from a HAR capture")
    group.add_argument("--har-limit", type=int, default=200,
                       help="maximum routes taken from the capture (default 200)")
    group.add_argument("--from-scan", metavar="FILE",
                       help="map static findings from a JSON scan report to URLs")
    group.add_argument("--map-root", metavar="DIR",
                       help="source root for --from-scan if the report target is gone")
    group.add_argument("--map-limit", type=int, default=200,
                       help="maximum mapped URLs (default 200)")
    group.add_argument("--rate", type=float, default=None, help="requests per second")
    group.add_argument("--max-requests", type=int, default=None,
                       help="request cap for the whole run (active default "
                            "200, safety maximum 500; also caps follow-up steps)")
    group.add_argument("--max-pages", type=int, default=None)
    group.add_argument("--module-budget", type=int, default=None,
                       help="request cap per module (default: a share of the budget)")
    group.add_argument("--workers", type=int, default=1,
                       help="modules run in parallel (default 1)")
    group.add_argument("--retries", type=int, default=2,
                       help="retries on 429/503 or network failure (default 2)")
    group.add_argument("--no-soft404", action="store_true",
                       help="skip the missing-path reference probe")
    group.add_argument("--http-timeout", type=float, default=None,
                       help="per-request timeout in seconds")
    group.add_argument("--insecure", action="store_true", help="skip TLS verification")
    group.add_argument("--follow-redirects", action="store_true", default=None)
    group.add_argument("--state-changing", action="store_true", default=None,
                       help="allow POST/PUT/DELETE probes")
    group.add_argument("--allow-external", action="store_true",
                       help="let the crawler leave the origin (scope still applies)")
    group.add_argument("--no-crawl", action="store_true")
    group.add_argument("--show-coverage", action="store_true",
                       help="print every URL that was used or skipped, with the reason")
    group.add_argument("--shell-dir", default="", metavar="DIR",
                       help="write the shell here first (comma separated)")
    group.add_argument("--shell-url", default="", metavar="URL",
                       help="URL prefix for fetching the shell written to --shell-dir")
    group.add_argument("--header", action="append", default=[],
                       metavar="K: V", help="extra header (repeatable)")
    group.add_argument("--cookie", default="", help="raw Cookie header")
    group.add_argument("--collab", default="",
                       help="external collector base URL (also enables OOB)")
    group.add_argument("--jwt", default="", help="JWT to replay with alg:none")
    group.add_argument("--oob", action="store_true",
                       help="start a local out-of-band listener")
    group.add_argument("--oob-host", default="0.0.0.0",
                       help="bind address for the listener (default 0.0.0.0)")
    group.add_argument("--oob-port", type=int, default=0,
                       help="fixed listener port (default: random)")
    group.add_argument("--oob-advertise", default="",
                       help="address the target should use to reach the listener")
    group.add_argument("--oob-timeout", type=float, default=15.0,
                       help="seconds to wait for a callback (default 15)")
    group.add_argument("--login-url", metavar="URL", help="login form to submit first")
    group.add_argument("--login-field", action="append", default=[],
                       metavar="NAME=VALUE",
                       help="form field, {user}/{pass} placeholders (repeatable)")
    group.add_argument("--login-ok", default="", help="text proving a successful login")
    group.add_argument("--login-fail", default="", help="text proving a failed login")
    group.add_argument("--login-json", action="store_true", help="send the login as JSON")
    group.add_argument("--auto-login", action="store_true",
                       help="find the login form on the target instead of --login-url")
    group.add_argument("--as-a", metavar="USER:PASS", help="account A")
    group.add_argument("--as-b", metavar="USER:PASS", help="second account for IDOR")
    group.add_argument("--pin", metavar="PIN",
                       help="PIN or verification code asked after account A logs in; "
                            "remembered per host once it works")
    group.add_argument("--pin-b", metavar="PIN",
                       help="same for account B, so A's attempts are not spent")
    group.add_argument("--headed", action="store_true",
                       help="show the browser window (needed for a captcha widget)")
    group.add_argument("--no-require-login", action="store_true",
                       help="continue even if account A cannot log in")
    group.add_argument("--idor-limit", type=int, default=30,
                       help="maximum resources compared for IDOR (default 30)")
    group.add_argument("--list-poc", action="store_true")


def _headers(values) -> dict:
    out = {}
    for raw in values:
        if ":" in raw:
            key, value = raw.split(":", 1)
            out[key.strip()] = value.strip()
    return out


def _validate_login(args) -> str:
    if args.login_field and not (args.login_url or args.auto_login):
        return "--login-field needs --login-url or --auto-login"
    if (args.as_a or args.as_b) and not (args.login_url or args.auto_login):
        return "--as-a/--as-b need --login-url or --auto-login"
    if args.auto_login and not args.as_a:
        return "--auto-login needs --as-a (or a credential store with a user)"
    if args.auto_login and args.login_json:
        return "--login-json is ignored with --auto-login (a discovered form is urlencoded)"
    if args.as_b and not args.as_a:
        return "--as-b needs --as-a"
    if args.pin and not (args.login_url or args.auto_login):
        return "--pin needs --login-url or --auto-login"
    if args.pin_b and not args.as_b:
        return "--pin-b needs --as-b"
    for raw in (args.as_a, args.as_b):
        if raw and ":" not in raw:
            return f"'{raw}' must be user:password"
    for raw in args.login_field:
        if "=" not in raw:
            return f"login field without '=': {raw}"
    return ""


def _apply_creds(args, store) -> None:
    """Fill empty login settings from a matched entry."""
    entry = store
    if not args.login_url and entry.get("login_url"):
        args.login_url = entry["login_url"]
    if not args.login_field and entry.get("login_fields"):
        args.login_field = list(entry["login_fields"])
    if not args.as_a and entry.get("user"):
        args.as_a = f"{entry['user']}:{entry.get('password', '')}"
    if not args.cookie and entry.get("cookie"):
        args.cookie = entry["cookie"]


def _captcha_asker(folder: Path):
    """Write the captcha image out and read the answer from the terminal."""
    def ask(image_url: str, blob: bytes) -> str:
        target = folder / "captcha.png"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
        except OSError:
            pass
        print(f"  captcha: {image_url}")
        if target.is_file():
            print(f"  gambar : {target}")
        try:
            return input("  jawaban captcha: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return ""
    return ask


def _build_options(PocOptions, values: dict):
    """Keep only the fields the engine actually declares."""
    try:
        known = {item.name for item in dataclasses.fields(PocOptions)}
    except TypeError:
        return PocOptions(**values), []
    unknown = sorted(set(values) - known)
    return PocOptions(**{k: v for k, v in values.items() if k in known}), unknown


def _pick_follow(candidates, arg: str):
    """Find the follow-up target by number, fingerprint or URL."""
    text = str(arg or "").strip()
    if not text:
        return None
    if text.isdigit():
        index = int(text)
        if 1 <= index <= len(candidates):
            return candidates[index - 1]
    for finding in candidates:
        if finding.fingerprint() == text:
            return finding
    for finding in candidates:
        if finding.fingerprint().startswith(text):
            return finding
    for finding in candidates:
        if finding.url == text:
            return finding
    for finding in candidates:
        if text in finding.url:
            return finding
    return None


def _follow_folder(args):
    """Artifact folder holding poc-report.json for a CLI follow-up."""
    if args.poc_out:
        return Path(args.poc_out)
    if args.poc:
        host = urlsplit(args.poc).netloc.replace(":", "_") or "target"
        plain = Path("poc_out") / host
        if (plain / "poc-report.json").is_file():
            return plain
        matches = []
        root = Path("poc_out")
        if root.is_dir():
            for folder in root.glob(host + "-*"):
                report_path = folder / "poc-report.json"
                if report_path.is_file():
                    try:
                        stamp = report_path.stat().st_mtime
                    except OSError:
                        stamp = 0.0
                    matches.append((stamp, str(folder), folder))
        if matches:
            matches.sort(key=lambda item: item[0], reverse=True)
            return matches[0][2]
    return None


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def _pick_choice(names, raw):
    """Resolve one picker answer: number, name (any case) or None."""
    text = str(raw or "").strip()
    if not text:
        return None
    if text.isdigit():
        index = int(text)
        if 1 <= index <= len(names):
            return str(names[index - 1])
        return None
    low = text.lower()
    for name in names:
        if str(name).lower() == low:
            return str(name)
    return None


def _pick_columns(names, raw) -> list:
    """Resolve comma separated column answers; empty means every column."""
    text = str(raw or "").strip()
    if not text:
        return [str(name) for name in names]
    chosen = []
    for token in text.replace(";", ",").split(","):
        name = _pick_choice(names, token.strip())
        if name and name not in chosen:
            chosen.append(name)
    return chosen


def _follow_picker(sqlmap_plugin, url, outdir, cookie, headers, args, say,
                   ask=None, cancel=None, budget=None) -> dict:
    """Interactive dbs -> tables -> columns -> dump picker for the CLI."""
    ask = ask or _ask
    steps = []

    def result_dict(ok, error="", cancelled=False, timed_out=False,
                    limit_reached=False):
        return {"ok": ok, "error": error, "cancelled": cancelled,
                "timed_out": timed_out, "steps": steps, "url": url,
                "limit_reached": limit_reached}

    def stop(result):
        return result_dict(False, str(result.get("error") or "gagal"),
                           bool(result.get("cancelled")),
                           bool(result.get("timed_out")),
                           bool(result.get("limit_reached")))

    def run(action, value, dump_rows=0):
        result = sqlmap_plugin.follow_up(
            url, action, value, cookie=cookie, headers=headers, outdir=outdir,
            where=args.follow_where or "", rows=dump_rows,
            start=args.follow_start or 0, log=say, cancel=cancel,
            budget=budget)
        steps.append({"action": action, "value": value, "result": result})
        return result

    def show(label, result):
        names = result.get("lists") or []
        print(f"\n{label} ({len(names)}):")
        for index, name in enumerate(names, 1):
            print(f"  {index:>3}  {name}")

    first = run("dbs", "")
    if not first.get("ok"):
        return stop(first)
    show("Daftar database", first)
    databases = first.get("lists") or []
    if not databases:
        return result_dict(True)
    database = _pick_choice(
        databases, ask("pilih database (nomor/nama, kosong=batal): "))
    if not database:
        return result_dict(False, "dibatalkan", cancelled=True)
    table_result = run("tables", database)
    if not table_result.get("ok"):
        return stop(table_result)
    show("Daftar tabel " + database, table_result)
    tables = table_result.get("lists") or []
    if not tables:
        return result_dict(True)
    table = _pick_choice(
        tables, ask("pilih tabel (nomor/nama, kosong=batal): "))
    if not table:
        return result_dict(False, "dibatalkan", cancelled=True)
    target = database + "." + table
    column_result = run("columns", target)
    if not column_result.get("ok"):
        return stop(column_result)
    show("Daftar kolom " + target, column_result)
    columns = column_result.get("lists") or []
    raw = ask("pilih kolom (nomor/nama dipisah koma, kosong=semua): ")
    chosen = _pick_columns(columns, raw)
    value = target + (":" + ",".join(chosen) if chosen else "")
    rows = args.follow_rows or 0
    if rows <= 0:
        rows = int(getattr(sqlmap_plugin, "AUTO_MAX_ROWS", 25) or 25)
    dump_result = run("dump", value, rows)
    if not dump_result.get("ok"):
        return stop(dump_result)
    return result_dict(True)


def _make_stop_handler(cancel):
    """SIGINT handler that signals one shared cancel event."""
    def handle(_signum, _frame):
        if not cancel.is_set():
            cancel.set()
            print("\nfollow-up: menghentikan proses...", file=sys.stderr,
                  flush=True)
    return handle


@contextlib.contextmanager
def _stop_on_sigint(cancel):
    """Turn Ctrl+C into a shared cancel event until the block exits."""
    previous = None
    try:
        if threading.current_thread() is threading.main_thread():
            previous = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, _make_stop_handler(cancel))
    except (ValueError, OSError, AttributeError):
        previous = None
    try:
        yield cancel
    finally:
        if previous is not None:
            try:
                signal.signal(signal.SIGINT, previous)
            except (ValueError, OSError):
                pass


def _follow_target_context(target, folder, args, session) -> dict:
    """URL, sqlmap folder, cookie and headers for one follow-up target."""
    extra = target.extra if isinstance(target.extra, dict) else {}
    url = str(extra.get("sqlmap_url") or target.url)
    outdir = str(extra.get("sqlmap_out") or (folder / "sqlmap"))
    cookie = args.cookie or session.get("cookie", "")
    headers = _headers(args.header)
    session_ua = session.get("user_agent", "")
    if session_ua and not any(str(key).lower() == "user-agent"
                              for key in headers):
        headers["User-Agent"] = session_ua
    return {"url": url, "outdir": outdir, "cookie": cookie,
            "headers": headers}


def _print_chain_status(chain, title) -> None:
    if chain.get("cancelled"):
        print(f"\n{title}: dibatalkan")
    elif chain.get("timed_out"):
        print(f"\n{title}: timeout")
    elif not chain.get("ok"):
        print(f"\n{title}: gagal: "
              + str(chain.get("error") or "tidak diketahui"))
    else:
        print(f"\n{title}: selesai")


def _print_chain(chain, title, sqlmap_plugin) -> None:
    _print_chain_status(chain, title)
    for step in chain.get("steps") or []:
        step_result = step.get("result") or {}
        step_label = (step_result.get("label")
                      or sqlmap_plugin.FOLLOW_ACTIONS.get(
                          step.get("action", ""), step.get("action", "")))
        count = len(step_result.get("rows") or step_result.get("lists") or [])
        state = ("selesai" if step_result.get("ok")
                 else str(step_result.get("error") or "gagal"))
        print(f"  {step_label}: {state} ({count})")
        if step_result.get("file"):
            print("    file -> " + str(step_result["file"]))
        if step.get("action") == "dump" and step_result.get("ok"):
            for row in (step_result.get("rows") or [])[:20]:
                print("    " + row)


def _print_session_step(action, result) -> None:
    label = result.get("label") or action
    rows = result.get("rows") or []
    lists = result.get("lists") or []
    if result.get("cancelled"):
        print(f"  {label}: dibatalkan")
    elif result.get("timed_out"):
        print(f"  {label}: timeout")
    elif not result.get("ok"):
        print(f"  {label}: gagal: {result.get('error') or 'tidak diketahui'}")
    else:
        print(f"  {label}: selesai")
    if rows:
        print(f"  rows ({len(rows)}):")
        for row in rows[:20]:
            print("    " + row)
    elif lists:
        print(f"  daftar ({len(lists)}):")
        for name in lists[:40]:
            print("    " + name)
    elif not result.get("ok") and (result.get("output") or "").strip():
        for line in (result.get("output") or "").strip().splitlines()[-10:]:
            print("    " + line)
    if result.get("file"):
        print("    file -> " + str(result["file"]))


def _follow_session(sqlmap_plugin, url, outdir, cookie, headers, args, say,
                    ask=None, cancel=None, budget=None) -> dict:
    """Run several sqlmap follow-up actions interactively on one finding."""
    ask = ask or _ask
    steps = []

    def finish(ok, error="", cancelled=False, timed_out=False):
        limit_reached = any(
            bool((step.get("result") or {}).get("limit_reached"))
            for step in steps)
        return {"ok": ok, "error": error, "cancelled": cancelled,
                "timed_out": timed_out, "steps": steps, "url": url,
                "limit_reached": limit_reached}

    if cancel is not None and cancel.is_set():
        return finish(False, "dibatalkan", cancelled=True)
    print(f"\nSesi follow-up: {url}")
    print("Aksi: dbs, tables, columns, dump, query, auto, pick. "
          "Kosong = selesai.")

    def save_chain(chain):
        for step in chain.get("steps") or []:
            entry = {"action": step.get("action", ""),
                     "value": step.get("value", ""),
                     "result": step.get("result") or {}}
            steps.append(entry)
            _print_session_step(entry["action"], entry["result"])
        if not chain.get("ok"):
            return finish(False, str(chain.get("error") or "gagal"),
                          bool(chain.get("cancelled")),
                          bool(chain.get("timed_out")))
        return None

    while True:
        if cancel is not None and cancel.is_set():
            return finish(False, "dibatalkan", cancelled=True)
        raw = ask("aksi> ")
        name = str(raw or "").strip().lower()
        if not name or name in ("q", "quit", "exit", "selesai"):
            return finish(True)
        if name in ("db", "database", "daftar database"):
            name = "dbs"
        elif name in ("table", "tabel", "daftar tabel"):
            name = "tables"
        elif name in ("column", "kolom", "daftar kolom"):
            name = "columns"
        elif name == "sql":
            name = "query"
        elif name == "otomatis":
            name = "auto"
        if name == "auto":
            chain = sqlmap_plugin.auto_follow(
                url, cookie=cookie, headers=headers, outdir=outdir,
                where=args.follow_where or "", rows=args.follow_rows or 0,
                start=args.follow_start or 0, cancel=cancel, log=say,
                budget=budget)
            stopped = save_chain(chain)
            if stopped is not None:
                return stopped
            continue
        if name in ("pick", "picker", "pilih"):
            chain = _follow_picker(sqlmap_plugin, url, outdir, cookie,
                                   headers, args, say, ask=ask, cancel=cancel,
                                   budget=budget)
            stopped = save_chain(chain)
            if stopped is not None:
                return stopped
            continue
        if name not in sqlmap_plugin.FOLLOW_ACTIONS:
            print("aksi tidak dikenal: " + str(raw)
                  + " (coba: dbs, tables, columns, dump, query, auto, pick)")
            continue
        value = ""
        if name == "tables":
            value = ask("database (kosong=semua)> ")
        elif name == "columns":
            value = ask("database.tabel> ")
            if not value:
                print("database.tabel wajib diisi")
                continue
        elif name == "dump":
            value = ask("db.tabel[:kolom] (kosong=semua)> ")
        elif name == "query":
            value = ask("SQL> ")
            if not value:
                print("SQL wajib diisi")
                continue
        result = sqlmap_plugin.follow_up(
            url, name, value, cookie=cookie, headers=headers, outdir=outdir,
            where=args.follow_where or "", rows=args.follow_rows or 0,
            start=args.follow_start or 0, log=say, cancel=cancel,
            budget=budget)
        steps.append({"action": name, "value": value, "result": result})
        _print_session_step(name, result)
        if not result.get("ok"):
            return finish(False, str(result.get("error") or "gagal"),
                          bool(result.get("cancelled")),
                          bool(result.get("timed_out")))


def _poc_follow(args) -> int:
    """Run one sqlmap follow-up from the CLI and sync the report files."""
    _apply_report_env(args)
    try:
        from core import baseline
        from core.poc_api import finding_fingerprints
        from . import report as report_writer
        from . import retest as retest_mod
        from . import safety as guard_mod
        from . import session_store
        from .plugins import sqlmap as sqlmap_plugin
    except Exception as exc:
        print(f"poc import failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    wanted = str(getattr(args, "poc_follow", "") or "").strip()
    read_only_list = wanted.lower() in ("list", "ls")
    guard = None
    if not read_only_list:
        try:
            guard = guard_mod.load_guard(
                confirmed=bool(getattr(args, "poc_confirm_owned", False)),
                scope_path=getattr(args, "scope", "") or "",
                max_requests=getattr(args, "max_requests", None),
                target="")
        except guard_mod.GuardError as exc:
            print(f"guard error: {exc}", file=sys.stderr)
            return 2

    folder = _follow_folder(args)
    if folder is None:
        print("follow-up needs --poc-out DIR, or --poc URL with an existing "
              "report", file=sys.stderr)
        return 2
    report_path = folder / "poc-report.json"
    if not report_path.is_file():
        print(f"report not found: {report_path}", file=sys.stderr)
        return 2
    try:
        report = report_writer.load_json(report_path)
    except Exception as exc:
        print(f"report error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        sqlmap_plugin.merge_sqli_findings(report)
    except Exception as exc:
        print(f"SQLi merge failed: {type(exc).__name__}: {exc}",
              file=sys.stderr)

    candidates = [finding for finding in report.findings
                  if sqlmap_plugin.is_followable(finding)]
    if read_only_list:
        for index, finding in enumerate(candidates, 1):
            print(f"{index:>3}  {finding.fingerprint()}  "
                  f"{finding.title}  {finding.url}")
        if not candidates:
            print("no followable sqlmap finding in " + str(report_path))
        return 0

    auto = bool(getattr(args, "follow_auto", False))
    pick = bool(getattr(args, "follow_pick", False))
    session_mode = bool(getattr(args, "follow_session", False))
    follow_all = bool(getattr(args, "follow_all", False))
    if auto and pick:
        print("follow-up error: --follow-auto and --follow-pick cannot be "
              "combined", file=sys.stderr)
        return 2
    if session_mode and (auto or pick):
        print("follow-up error: --follow-session cannot be combined with "
              "--follow-auto or --follow-pick", file=sys.stderr)
        return 2
    if session_mode and follow_all:
        print("follow-up error: --follow-session cannot be combined with "
              "--follow-all", file=sys.stderr)
        return 2
    action = args.follow_action or "dbs"
    value = args.follow_value or ""
    if not auto and not pick and not session_mode and action == "query" \
            and not value.strip():
        print("follow-up error: --follow-value SQL is needed for action query",
              file=sys.stderr)
        return 2

    if follow_all:
        targets = list(candidates)
        if not targets:
            print("antrean kosong: tidak ada temuan sqlmap di "
                  + str(report_path))
            return 0
    else:
        if not wanted:
            print("follow-up error: --poc-follow FINDING or --follow-all "
                  "is required", file=sys.stderr)
            return 2
        target = _pick_follow(candidates, wanted)
        if target is None:
            print(f"finding not found: {wanted}", file=sys.stderr)
            if candidates:
                print("use --poc-follow list to see the followable findings",
                      file=sys.stderr)
            return 2
        targets = [target]

    session = session_store.load(folder)
    contexts = []
    for item in targets:
        ctx = _follow_target_context(item, folder, args, session)
        try:
            guard.check_target(ctx["url"])
        except guard_mod.GuardError as exc:
            print(f"guard error: {exc}", file=sys.stderr)
            return 2
        contexts.append((item, ctx))

    plan_steps = []
    for _item, ctx in contexts:
        if auto:
            step_action, step_value = "auto", ""
        elif pick:
            step_action, step_value = "pick", ""
        elif session_mode:
            step_action, step_value = "session", ""
        else:
            step_action, step_value = action, value
        plan_steps.append({"action": step_action, "value": step_value,
                           "url": ctx["url"]})
    if auto:
        action_label = "auto chain (dbs -> tables -> columns -> dump)"
    elif pick:
        action_label = "picker (dbs -> tables -> columns -> dump)"
    elif session_mode:
        action_label = "interactive session"
    else:
        action_label = (f"{action} "
                        f"({sqlmap_plugin.FOLLOW_ACTIONS.get(action, action)})")
    print(guard_mod.follow_plan_summary(guard, plan_steps, action_label),
          flush=True)
    print("Guard ok: starting active follow-up.", flush=True)
    budget = guard_mod.RequestBudget(guard.max_requests)

    new_findings = []

    def save_step(target_finding, target_outdir, step_action, step_value,
                  step_result):
        try:
            sqlmap_plugin.append_history(target_outdir,
                                         target_finding.fingerprint(),
                                         step_action, step_value, step_result)
        except Exception as exc:
            print(f"history write failed: {exc}", file=sys.stderr)
        if not step_result.get("ok"):
            return
        fresh = sqlmap_plugin.record_follow(report, target_finding,
                                            step_action, step_result)
        if fresh is not None:
            new_findings.append(fresh)

    say = lambda message: print("  " + message, flush=True)
    cancel = threading.Event()
    touched = False

    with _stop_on_sigint(cancel):
        if follow_all:
            done = 0
            failed = 0
            stopped = ""
            total = len(contexts)
            for index, (item, ctx) in enumerate(contexts, 1):
                if cancel.is_set():
                    stopped = "cancelled"
                    break
                if budget.exhausted:
                    stopped = "limit"
                    break
                print(f"\n=== antrean {index}/{total}: {item.fingerprint()} "
                      f"{ctx['url']} ===")
                item_steps = []

                def save_item_step(step_action, step_value, step_result,
                                   item=item, outdir=ctx["outdir"],
                                   item_steps=item_steps):
                    save_step(item, outdir, step_action, step_value,
                              step_result)
                    item_steps.append(step_result)

                if auto:
                    chain = sqlmap_plugin.auto_follow(
                        ctx["url"], cookie=ctx["cookie"],
                        headers=ctx["headers"], outdir=ctx["outdir"],
                        where=args.follow_where or "",
                        rows=args.follow_rows or 0,
                        start=args.follow_start or 0, cancel=cancel, log=say,
                        budget=budget)
                    for step in chain.get("steps") or []:
                        save_item_step(step.get("action", ""),
                                       step.get("value", ""),
                                       step.get("result") or {})
                    _print_chain(chain, "tindak lanjut otomatis",
                                 sqlmap_plugin)
                    item_ok = bool(chain.get("ok"))
                    item_cancelled = bool(chain.get("cancelled"))
                    item_timed_out = bool(chain.get("timed_out"))
                    item_limit = bool(chain.get("limit_reached"))
                elif pick:
                    chain = _follow_picker(
                        sqlmap_plugin, ctx["url"], ctx["outdir"],
                        ctx["cookie"], ctx["headers"], args, say,
                        cancel=cancel, budget=budget)
                    for step in chain.get("steps") or []:
                        save_item_step(step.get("action", ""),
                                       step.get("value", ""),
                                       step.get("result") or {})
                    _print_chain(chain, "picker tindak lanjut", sqlmap_plugin)
                    item_ok = bool(chain.get("ok"))
                    item_cancelled = bool(chain.get("cancelled"))
                    item_timed_out = bool(chain.get("timed_out"))
                    item_limit = bool(chain.get("limit_reached"))
                else:
                    result = sqlmap_plugin.follow_up(
                        ctx["url"], action, value, cookie=ctx["cookie"],
                        headers=ctx["headers"], outdir=ctx["outdir"],
                        where=args.follow_where or "",
                        rows=args.follow_rows or 0,
                        start=args.follow_start or 0, cancel=cancel, log=say,
                        budget=budget)
                    save_item_step(action, value, result)
                    _print_session_step(action, result)
                    item_ok = bool(result.get("ok"))
                    item_cancelled = bool(result.get("cancelled"))
                    item_timed_out = bool(result.get("timed_out"))
                    item_limit = bool(result.get("limit_reached"))
                if item_cancelled or item_timed_out:
                    stopped = "cancelled" if item_cancelled else "timeout"
                    break
                done += 1
                if item_limit:
                    stopped = "limit"
                    break
                if not item_ok:
                    failed += 1
            if cancel.is_set() and not stopped:
                stopped = "cancelled"
            skipped = total - done
            if stopped == "cancelled":
                print(f"\nantrean: dibatalkan ({done}/{total} endpoint)")
            elif stopped == "timeout":
                print(f"\nantrean: timeout ({done}/{total} endpoint)")
            elif stopped == "limit":
                print(f"\nantrean: batas request tercapai "
                      f"({done}/{total} endpoint)")
                print(f"  request limit reached: {budget.used}/"
                      f"{budget.limit} step(s) run")
            elif failed:
                print(f"\nantrean: selesai, {failed} gagal "
                      f"({done}/{total} endpoint)")
            else:
                print(f"\nantrean: selesai ({done}/{total} endpoint)")
            if skipped > 0:
                print(f"  {skipped} endpoint tidak dijalankan")
            ok = not stopped and failed == 0
            touched = True
        else:
            target = targets[0]
            ctx = contexts[0][1]
            url = ctx["url"]
            outdir = ctx["outdir"]
            cookie = ctx["cookie"]
            headers = ctx["headers"]
            if session_mode:
                chain = _follow_session(
                    sqlmap_plugin, url, outdir, cookie, headers, args, say,
                    cancel=cancel, budget=budget)
                for step in chain.get("steps") or []:
                    save_step(target, outdir, step.get("action", ""),
                              step.get("value", ""),
                              step.get("result") or {})
                _print_chain_status(chain, "sesi tindak lanjut")
                ok = bool(chain.get("ok"))
                touched = True
            elif auto or pick:
                if auto:
                    chain = sqlmap_plugin.auto_follow(
                        url, cookie=cookie, headers=headers, outdir=outdir,
                        where=args.follow_where or "",
                        rows=args.follow_rows or 0,
                        start=args.follow_start or 0, cancel=cancel, log=say,
                        budget=budget)
                    chain_title = "tindak lanjut otomatis"
                else:
                    chain = _follow_picker(
                        sqlmap_plugin, url, outdir, cookie, headers, args, say,
                        cancel=cancel, budget=budget)
                    chain_title = "picker tindak lanjut"
                for step in chain.get("steps") or []:
                    save_step(target, outdir, step.get("action", ""),
                              step.get("value", ""),
                              step.get("result") or {})
                _print_chain(chain, chain_title, sqlmap_plugin)
                ok = bool(chain.get("ok"))
                touched = True
            else:
                result = sqlmap_plugin.follow_up(
                    url, action, value, cookie=cookie, headers=headers,
                    outdir=outdir, where=args.follow_where or "",
                    rows=args.follow_rows or 0, start=args.follow_start or 0,
                    cancel=cancel, log=say, budget=budget)
                save_step(target, outdir, action, value, result)
                label = result.get("label") or action
                rows = result.get("rows") or []
                lists = result.get("lists") or []
                if result.get("cancelled"):
                    print(f"\n{label}: dibatalkan")
                elif result.get("timed_out"):
                    print(f"\n{label}: timeout")
                elif not result.get("ok"):
                    print(f"\n{label}: gagal: "
                          f"{result.get('error') or 'tidak diketahui'}")
                else:
                    print(f"\n{label}: selesai")
                if rows:
                    print(f"rows ({len(rows)}):")
                    for row in rows[:40]:
                        print("  " + row)
                    if len(rows) > 40:
                        print(f"  ... {len(rows) - 40} more in "
                              f"{result.get('file') or 'the artifact file'}")
                elif lists:
                    print(f"daftar ({len(lists)}):")
                    for name in lists[:120]:
                        print("  " + name)
                elif not result.get("ok") and (result.get("output") or "").strip():
                    for line in (result.get("output") or "").strip().splitlines()[-20:]:
                        print("  " + line)
                if result.get("file"):
                    print("file      -> " + str(result["file"]))
                ok = bool(result.get("ok"))

    touched = touched or bool(new_findings)
    snapshot = folder / "poc-retest.json"
    if touched and snapshot.is_file():
        try:
            known = baseline.load(snapshot)
            items = baseline.load_items(snapshot)
            retest_mod.apply(report, known, items)
            fresh = {}
            for finding in report.findings:
                item = baseline.item_from_finding(finding)
                for fp in finding_fingerprints(finding):
                    fresh[fp] = dict(item, fingerprint=fp)
            baseline.save(snapshot, set(fresh), report.target, details=fresh)
        except Exception as exc:
            print(f"retest sync failed: {exc}", file=sys.stderr)
    elif touched:
        for fresh in new_findings:
            if not fresh.retest:
                fresh.retest = retest_mod.RETEST_NEW
    if touched:
        try:
            report_writer.sync_reports(report, folder)
        except Exception as exc:
            print(f"report sync failed: {exc}", file=sys.stderr)
    for fresh in new_findings:
        print(f"finding   -> {fresh.fingerprint()} {fresh.title}")
    if touched:
        print(f"reports   -> {folder}")
    return 0 if ok else 1


def _apply_report_env(args) -> None:
    """Turn the redaction flag into the environment report writers read."""
    if getattr(args, "poc_redact_sensitive", False):
        os.environ["XHG_REPORT_REDACT"] = "1"


def _apply_sqlmap_env(args) -> None:
    """Move sqlmap tuning flags into the environment the plugin reads."""
    if getattr(args, "sqlmap_technique", ""):
        os.environ["XHG_SQLMAP_TECHNIQUE"] = args.sqlmap_technique
    if getattr(args, "sqlmap_level", 0):
        os.environ["XHG_SQLMAP_LEVEL"] = str(args.sqlmap_level)
    if getattr(args, "sqlmap_risk", 0):
        os.environ["XHG_SQLMAP_RISK"] = str(args.sqlmap_risk)
    if getattr(args, "sqlmap_tamper", ""):
        os.environ["XHG_SQLMAP_TAMPER"] = args.sqlmap_tamper
    if getattr(args, "sqlmap_random_agent", False):
        os.environ["XHG_SQLMAP_RANDOM_AGENT"] = "1"
    if getattr(args, "sqlmap_dbms", ""):
        os.environ["XHG_SQLMAP_DBMS"] = args.sqlmap_dbms
    if getattr(args, "sqlmap_endpoints", ""):
        os.environ["XHG_SQLMAP_ENDPOINTS"] = args.sqlmap_endpoints
    if getattr(args, "sqlmap_params", ""):
        os.environ["XHG_SQLMAP_PARAMS"] = args.sqlmap_params


def cmd_poc(args) -> int:
    try:
        from core import baseline
        from core.baseline import BaselineError
        from core.scope import Scope, ScopeError
        from . import auth, crawler
        from . import creds as cred_store
        from . import safety as guard_mod
        from . import exporters, report as report_writer
        from . import target as target_mod
        from .engine import PocEngine, PocOptions
        from .registry import PocRegistry
        from .state import RunState, StateError
    except Exception as exc:
        print(f"poc import failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    registry = PocRegistry()
    plugins = registry.discover()
    for error in registry.errors:
        print(f"load warning: {error.splitlines()[0]}", file=sys.stderr)
    if args.list_poc:
        for plugin in plugins:
            print(f"{plugin.id:<28} {plugin.version:<8} {plugin.name}")
        return 0
    if not plugins:
        print("no PoC modules loaded", file=sys.stderr)
        return 2

    dry_run = bool(getattr(args, "poc_dry_run", False))
    if dry_run and not args.poc:
        print("poc error: --poc URL is required for --poc-dry-run",
              file=sys.stderr)
        return 2

    if getattr(args, "poc_follow", None) or getattr(args, "follow_all", False):
        if dry_run:
            print("dry-run error: --poc-dry-run cannot be combined with "
                  "--poc-follow", file=sys.stderr)
            return 2
        wanted = str(getattr(args, "poc_follow", "") or "").strip().lower()
        if wanted not in ("list", "ls") and not getattr(
                args, "poc_confirm_owned", False):
            print("guard error: " + guard_mod.CONFIRM_ERROR, file=sys.stderr)
            return 2
        return _poc_follow(args)

    guard = None
    if not dry_run:
        if not args.poc:
            print("poc error: --poc URL is required for active mode",
                  file=sys.stderr)
            return 2
        try:
            guard = guard_mod.load_guard(
                confirmed=bool(getattr(args, "poc_confirm_owned", False)),
                scope_path=args.scope or "",
                max_requests=args.max_requests,
                target="" if target_mod.looks_bare(args.poc) else args.poc,
            )
        except guard_mod.GuardError as exc:
            print(f"guard error: {exc}", file=sys.stderr)
            return 2

    if args.poc and target_mod.looks_bare(args.poc):
        if dry_run:
            print("dry-run error: --poc needs an absolute http(s) URL; "
                  "no request was sent", file=sys.stderr)
            return 2
        if guard is not None:
            try:
                guard.check_bare(args.poc)
            except guard_mod.GuardError as exc:
                print(f"guard error: {exc}", file=sys.stderr)
                return 2
        try:
            args.poc, how = target_mod.normalize(
                args.poc, timeout=args.http_timeout or 8.0,
                verify_tls=not args.insecure)
        except target_mod.TargetError as exc:
            print(f"target error: {exc}", file=sys.stderr)
            return 2
        print(f"target resolved: {args.poc} ({how} answered)")

    try:
        if guard is not None:
            try:
                guard = guard.with_target(args.poc)
            except guard_mod.GuardError as exc:
                print(f"guard error: {exc}", file=sys.stderr)
                return 2
            scope = guard.scope
        else:
            scope = Scope.from_file(args.scope, args.poc) if args.scope else None
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 2

    if args.from_spec and not Path(args.from_spec).is_file():
        print(f"spec not found: {args.from_spec}", file=sys.stderr)
        return 2
    if args.from_har and not Path(args.from_har).is_file():
        print(f"capture not found: {args.from_har}", file=sys.stderr)
        return 2

    if args.creds:
        try:
            entries = cred_store.load(args.creds)
        except cred_store.CredsError as exc:
            print(f"credentials error: {exc}", file=sys.stderr)
            return 2
        entry = cred_store.match(entries, args.poc)
        if entry:
            _apply_creds(args, entry)
            args.login_url = cred_store.absolute(args.login_url, args.poc)
            print("credentials: " + cred_store.describe(entry, "matched entry"))
        else:
            print("credentials: no entry for this host")

    problem = _validate_login(args)
    if problem:
        print(f"login error: {problem}", file=sys.stderr)
        return 2

    from core.poc_api import finding_fingerprints

    known = set()
    details = {}
    if args.baseline:
        try:
            known = baseline.load(args.baseline)
            details = baseline.load_items(args.baseline)
        except BaselineError as exc:
            print(f"baseline error: {exc}", file=sys.stderr)
            return 2

    state = None
    if args.resume:
        try:
            state = RunState.load(args.resume, args.poc, force=args.force)
        except StateError as exc:
            print(f"state error: {exc}", file=sys.stderr)
            return 2
        if args.no_cache:
            state.cache.clear()
            args.cache_ttl = 0.0

    host = urlsplit(args.poc).netloc.replace(":", "_") or "target"
    folder = (Path(args.poc_out) if args.poc_out
              else Path("poc_out") / f"{host}-{int(time.time())}")

    asker = _captcha_asker(folder)
    auth.configure(pin=args.pin, pin_b=args.pin_b, ask=asker, headed=args.headed)
    crawler.LEDGER.clear()

    os.environ["XHG_SHELL_DIR"] = args.shell_dir or ""
    os.environ["XHG_SHELL_URL"] = args.shell_url or ""
    _apply_sqlmap_env(args)
    _apply_report_env(args)

    values = dict(
        url=args.poc,
        profile=args.profile,
        scope=scope,
        state=state,
        force=args.force,
        cache_ttl=args.cache_ttl,
        from_spec=args.from_spec,
        spec_limit=args.spec_limit,
        from_har=args.from_har,
        har_limit=args.har_limit,
        har_out=args.poc_har,
        from_scan=args.from_scan,
        map_root=args.map_root,
        map_limit=args.map_limit,
        timeout=args.http_timeout,
        rate=args.rate,
        max_requests=(guard.max_requests if guard is not None
                      else args.max_requests),
        max_pages=args.max_pages,
        module_budget=args.module_budget,
        workers=max(1, args.workers),
        retries=max(0, args.retries),
        soft404=not args.no_soft404,
        verify_tls=not args.insecure,
        follow_redirects=args.follow_redirects,
        allow_state_changing=args.state_changing,
        allow_external=args.allow_external,
        crawl=False if args.no_crawl else None,
        headers=_headers(args.header),
        cookie=args.cookie,
        collab=args.collab,
        jwt=args.jwt,
        oob_enabled=args.oob,
        oob_host=args.oob_host,
        oob_port=args.oob_port,
        oob_advertise=args.oob_advertise,
        oob_timeout=args.oob_timeout,
        oob_poll=args.collab,
        login_url=args.login_url,
        login_fields=args.login_field,
        login_ok=args.login_ok,
        login_fail=args.login_fail,
        login_json=args.login_json,
        auto_login=args.auto_login,
        account_a=args.as_a or "",
        account_b=args.as_b or "",
        require_login=not args.no_require_login,
        idor_limit=args.idor_limit,
        artifacts_dir=folder,
        plugin_ids=args.poc_only.split(",") if args.poc_only else None,
        dry_run=dry_run,
    )

    options, unknown = _build_options(PocOptions, values)
    if unknown:
        print("engine belum mengenal: " + ", ".join(unknown), file=sys.stderr)

    if guard is not None:
        try:
            _plan_report, summary = guard_mod.plan_active(
                registry, options, guard, options.plugin_ids, len(plugins))
        except Exception as exc:
            print(f"plan error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        crawler.LEDGER.clear()
        print(summary, flush=True)
        print("Guard ok: starting active run.", flush=True)

    engine = PocEngine(registry)
    try:
        report = engine.run(options, on_log=lambda m: print("  " + m, flush=True))
    except StateError as exc:
        print(f"state error: {exc}", file=sys.stderr)
        return 2

    if report.dry_run:
        print(f"\nDry run: {len(report.planned_requests)} request(s) planned, "
              "0 sent")
        if report.blocked:
            print(f"Blocked by scope: {report.blocked} (not planned)")
        if not report.planned_requests:
            print("No requests planned.")
        print("Dry run wrote no artifacts and sent no requests.")
        errors = [r for r in report.results if not r.ok]
        for result in errors:
            first = (result.error or "?").splitlines()[0]
            print(f"dry-run error {result.plugin_id}: {first}",
                  file=sys.stderr)
        return 1 if errors else 0

    from . import retest as retest_mod
    retest_mod.apply(report, known, details)

    counts = report.counts()
    print(f"\nProfile: {report.profile}  Requests: {report.requests}  "
          f"Endpoints: {report.endpoints}")
    if report.retried:
        print(f"Retries: {report.retried}")
    if report.mapped:
        print(f"Mapped: {report.mapped}")
    if report.cached:
        print(f"Cached responses reused: {report.cached}")
    if report.blocked:
        print(f"Blocked by scope: {report.blocked}")
    if report.login_source:
        print(f"Login source: {report.login_source}")
    if report.login:
        print(f"Login A: {report.login}")
    if report.login_b:
        print(f"Login B: {report.login_b}")
    if report.skipped:
        print(f"Skipped (already done): {', '.join(report.skipped)}")
    print("Severity: " + "  ".join(f"{k}={v}" for k, v in counts.items() if v))
    retest_counts = report.retest_counts()
    print(f"Retest: baru={retest_counts['baru']}  "
          f"masih ada={retest_counts['masih ada']}  "
          f"hilang={retest_counts['hilang']}")

    coverage = list(crawler.LEDGER)
    if coverage:
        used = sum(1 for row in coverage if row.get("status") == "pakai")
        hosts = [row for row in coverage if row.get("status") == "host"]
        print(f"\nCoverage: {used} used, {len(coverage) - used - len(hosts)} skipped")
        for row in hosts:
            print(f"  + host {row.get('url', '')}")
        if args.show_coverage:
            for row in coverage:
                if row.get("status") == "host":
                    continue
                mark = "+" if row.get("status") == "pakai" else "-"
                reason = row.get("reason") or ""
                print(f"  {mark} {row.get('url', '')}"
                      + (f"  [{reason}]" if reason else ""))
        else:
            print("  (--show-coverage untuk daftarnya)")

    for finding in report.sorted_findings():
        head = (f"\n[{finding.status.value.upper():<9}] "
                f"[{finding.severity.value.upper():<8}] {finding.title}")
        if finding.retest:
            head += f"  [{finding.retest}]"
        print(head)
        print(f"            {finding.location()}")
        if finding.evidence:
            print("            " + finding.evidence.splitlines()[0][:160])
        for art in finding.artifacts:
            print(f"            artifact: {art}")
    for finding in report.resolved:
        print(f"\n[HILANG   ] "
              f"[{finding.severity.value.upper():<8}] {finding.title}")
        print(f"            {finding.location()}")

    folder.mkdir(parents=True, exist_ok=True)
    report_writer.write_markdown(report, folder / "poc-report.md")
    try:
        report_writer.write_json(report, folder / "poc-report.json")
        report_writer.write_index(report, folder)
    except OSError as exc:
        print(f"report write failed: {exc}", file=sys.stderr)
    if args.poc_json:
        report_writer.write_json(report, Path(args.poc_json))
        print(f"JSON      -> {args.poc_json}")
    if args.poc_html:
        exporters.export_poc_html(report, args.poc_html)
        print(f"HTML      -> {args.poc_html}")
    if args.poc_sarif:
        exporters.export_poc_sarif(report, args.poc_sarif)
        print(f"SARIF     -> {args.poc_sarif}")
    if args.poc_har:
        print(f"HAR       -> {args.poc_har}")
    print(f"\nArtifacts -> {folder}")
    if args.resume:
        print(f"State     -> {args.resume}")

    errors = [r for r in report.results if not r.ok]
    for result in errors:
        first = (result.error or "?").splitlines()[0]
        print(f"module error {result.plugin_id}: {first}")

    if args.write_baseline:
        merged_details = dict(details)
        for finding in report.findings:
            merged_details[finding.fingerprint()] = baseline.item_from_finding(finding)
        try:
            baseline.save(args.write_baseline,
                          baseline.merge(known, report.findings), args.poc,
                          details=merged_details)
        except OSError as exc:
            print(f"baseline write failed: {exc}", file=sys.stderr)
        else:
            print(f"Baseline  -> {args.write_baseline} "
                  f"({len(known)} known, {len(report.findings)} live)")

    gating = exporters.gating_findings(report, args.fail_on)
    if known:
        fresh = [f for f in gating
                 if not (finding_fingerprints(f) & known)]
        if len(fresh) < len(gating):
            print(f"Suppressed by baseline: {len(gating) - len(fresh)}")
        gating = fresh
    if gating:
        print(f"\nGate tripped: {len(gating)} new confirmed finding(s) at or above "
              f"{args.fail_on}")
        for finding in gating:
            print(f"  [{finding.severity.value}] {finding.title} - {finding.location()}")
        return 3
    return 0 if not errors else 1
