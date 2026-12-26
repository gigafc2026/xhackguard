"""sqlmap follow-up, result parsing, history, redaction and report sync."""

from __future__ import annotations

import json
import os
import signal
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.poc_api import (PocContext, PocFinding, PocPlugin,  # noqa: E402
                          PocReport, PocResult, Status,
                          finding_fingerprints)
from core.plugin_api import Severity  # noqa: E402
from core.poc_util import Endpoint  # noqa: E402
from poc import report as report_writer  # noqa: E402
from poc import session_store  # noqa: E402
from poc.engine import PocEngine, PocOptions  # noqa: E402
from poc.exporters import export_poc_html, export_poc_sarif  # noqa: E402
from poc.plugins import sqlmap  # noqa: E402

FAKE_SQLMAP = '''\
import os
import sys
import time
from pathlib import Path

args = sys.argv[1:]
mode = os.environ.get("FAKE_SQLMAP_MODE", "dbs")
log_path = os.environ.get("FAKE_SQLMAP_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args) + "\\n")
if mode == "sleep":
    print("[12:00:00] [INFO] start", flush=True)
    time.sleep(30)
if mode == "fail":
    print("[12:00:00] [ERROR] failed", flush=True)
    sys.exit(2)
if mode == "dbs":
    print("[12:00:00] [INFO] fetching database names", flush=True)
    print("available databases [2]:", flush=True)
    print("[*] app", flush=True)
    print("[*] mysql", flush=True)
elif mode == "tables":
    print("Database: app", flush=True)
    print("| users |", flush=True)
    print("| posts |", flush=True)
elif mode == "columns":
    print("Database: app", flush=True)
    print("Table: users", flush=True)
    print("| Column | Type |", flush=True)
    print("| id | int |", flush=True)
    print("| name | varchar(50) |", flush=True)
elif mode == "dump":
    outdir = Path(args[args.index("--output-dir") + 1])
    target = outdir / "app"
    target.mkdir(parents=True, exist_ok=True)
    (target / "users.csv").write_text("id,name\\n1,admin\\n", encoding="utf-8")
    print("[12:00:00] [INFO] dumped", flush=True)
elif mode == "query":
    print("| id | name |", flush=True)
    print("| 1 | admin |", flush=True)
elif mode == "injectable":
    print("[12:00:00] [INFO] GET parameter 'id' is vulnerable", flush=True)
elif mode == "clean":
    print("[12:00:00] [INFO] no injection found", flush=True)
if mode in ("auto", "auto_system", "auto_fail_dump", "auto_sleep_tables"):
    is_dbs = "--dbs" in args
    is_tables = "--tables" in args
    is_columns = "--columns" in args
    is_dump = "--dump" in args
    is_query = "--sql-query" in args
    if mode == "auto_system":
        if is_dbs:
            print("[12:00:00] [INFO] fetching database names", flush=True)
            print("available databases [2]:", flush=True)
            print("[*] information_schema", flush=True)
            print("[*] mysql", flush=True)
    elif mode == "auto_sleep_tables":
        if is_dbs:
            print("[12:00:00] [INFO] fetching database names", flush=True)
            print("available databases [1]:", flush=True)
            print("[*] app", flush=True)
        elif is_tables:
            print("[12:00:00] [INFO] start tables", flush=True)
            time.sleep(30)
    else:
        if is_dbs:
            print("[12:00:00] [INFO] fetching database names", flush=True)
            print("available databases [2]:", flush=True)
            print("[*] app", flush=True)
            print("[*] mysql", flush=True)
        elif is_tables:
            db = args[args.index("-D") + 1] if "-D" in args else ""
            print("Database: " + db, flush=True)
            if db == "app":
                for name in ("users", "posts", "audit"):
                    print("| %s |" % name, flush=True)
            else:
                print("| logs |", flush=True)
        elif is_columns:
            table = args[args.index("-T") + 1] if "-T" in args else ""
            names = {"users": ("id", "name"), "posts": ("id", "title"),
                     "audit": ("id", "msg"),
                     "logs": ("id", "msg")}.get(table, ("id",))
            print("Table: " + table, flush=True)
            print("| Column | Type |", flush=True)
            for name in names:
                print("| %s | text |" % name, flush=True)
        elif is_dump:
            if mode == "auto_fail_dump":
                print("[12:00:00] [ERROR] dump failed", flush=True)
                sys.exit(2)
            outdir = Path(args[args.index("--output-dir") + 1])
            table = args[args.index("-T") + 1] if "-T" in args else "tbl"
            target = outdir / "app"
            target.mkdir(parents=True, exist_ok=True)
            (target / (table + ".csv")).write_text(
                "id,name\\n1," + table + "\\n", encoding="utf-8")
            stop = args[args.index("--stop") + 1] if "--stop" in args else "0"
            print("[12:00:00] [INFO] dumped " + table + " stop=" + stop,
                  flush=True)
        elif is_query:
            print("| id | name |", flush=True)
            print("| 1 | admin |", flush=True)
'''


def make_finding(title="sqlmap confirmed an injection",
                 url="http://target/item?id=1", plugin="poc.sqlmap",
                 severity=Severity.HIGH, extra=None):
    return PocFinding(title=title, url=url, param="id", method="GET",
                      plugin_id=plugin, severity=severity,
                      status=Status.CONFIRMED, extra=dict(extra or {}))


class FollowCommandTests(unittest.TestCase):
    def _command(self, action, value="", **kw):
        return sqlmap.follow_command(
            ["python", "sqlmap.py"], "http://target/item?id=1", action,
            value, Path("out"), cookie="sid=abc", **kw)

    def _pair(self, command, flag):
        index = command.index(flag)
        return command[index + 1]

    def test_dbs_adds_flag_and_base_options(self):
        command = self._command("dbs")
        self.assertIn("--dbs", command)
        self.assertEqual(self._pair(command, "-u"), "http://target/item?id=1")
        self.assertEqual(self._pair(command, "--cookie"), "sid=abc")
        self.assertIn("--batch", command)
        self.assertNotIn("--flush-session", command)

    def test_tables_accepts_database_or_database_table(self):
        self.assertEqual(self._pair(self._command("tables", "app"), "-D"), "app")
        self.assertNotIn("-T", self._command("tables", "app"))
        command = self._command("tables", "app.users;ignored")
        self.assertEqual(self._pair(command, "-D"), "app")
        self.assertIn("--tables", command)

    def test_columns_uses_database_and_table(self):
        command = self._command("columns", "app.users")
        self.assertEqual(self._pair(command, "-D"), "app")
        self.assertEqual(self._pair(command, "-T"), "users")
        self.assertIn("--columns", command)
        bare = self._command("columns", "users")
        self.assertEqual(self._pair(bare, "-T"), "users")
        self.assertNotIn("-D", bare)

    def test_dump_builds_filters_and_limits(self):
        command = self._command("dump", "app.users:id,name", where="id > 5",
                                rows=10, start=21)
        self.assertEqual(self._pair(command, "-D"), "app")
        self.assertEqual(self._pair(command, "-T"), "users")
        self.assertEqual(self._pair(command, "-C"), "id,name")
        self.assertEqual(self._pair(command, "--where"), "id > 5")
        self.assertEqual(self._pair(command, "--start"), "21")
        self.assertEqual(self._pair(command, "--stop"), "30")
        self.assertIn("--dump", command)

    def test_dump_without_start_uses_rows_as_stop(self):
        command = self._command("dump", "users", rows=5)
        self.assertEqual(self._pair(command, "--stop"), "5")
        self.assertNotIn("--start", command)

    def test_dump_ignores_bad_numbers(self):
        command = self._command("dump", "users", rows="x", start=-3)
        self.assertNotIn("--stop", command)
        self.assertNotIn("--start", command)

    def test_query_requires_sql(self):
        command = self._command("query", "SELECT 1")
        self.assertEqual(self._pair(command, "--sql-query"), "SELECT 1")
        with self.assertRaises(ValueError):
            self._command("query", "   ")

    def test_unknown_action_raises(self):
        with self.assertRaises(ValueError):
            self._command("bogus")

    def test_parse_target_splits_parts(self):
        self.assertEqual(sqlmap._parse_target("app.users:id,name;x"),
                         ("app", "users", "id,name"))
        self.assertEqual(sqlmap._parse_target("users"), ("", "users", ""))
        self.assertEqual(sqlmap._parse_target(""), ("", "", ""))


class RedactionTests(unittest.TestCase):
    def test_redact_cookie_forms_without_mutating_input(self):
        command = ["sqlmap.py", "--cookie", "sid=secret", "-u", "http://x/",
                   "--cookie=token=other", "--Cookie", "a=b"]
        redacted = sqlmap.redact_command(command)
        self.assertEqual(command[2], "sid=secret")
        self.assertEqual(redacted[2], "***")
        self.assertEqual(redacted[5], "--cookie=***")
        self.assertEqual(redacted[7], "***")
        self.assertNotIn("secret", " ".join(redacted))
        self.assertNotIn("token=other", " ".join(redacted))

    def test_redact_leaves_other_flags(self):
        command = ["sqlmap.py", "-u", "http://x/", "--cookie"]
        self.assertEqual(sqlmap.redact_command(command), command)

    def test_redact_handles_none(self):
        self.assertEqual(sqlmap.redact_command(None), [])


class PickerParseTests(unittest.TestCase):
    def test_parse_dbs_from_star_lines(self):
        output = ("[12:00:00] [INFO] fetching database names\n"
                  "available databases [3]:\n[*] app\n[*] `mysql`\n"
                  "\x1b[32m[*] shop\x1b[0m\n[*] app\n")
        self.assertEqual(sqlmap._parse_list("dbs", output),
                         ["app", "mysql", "shop"])

    def test_parse_tables_from_pipe_table(self):
        output = ("Database: app\n"
                  "+--------+\n| users  |\n| posts  |\n+--------+\n")
        self.assertEqual(sqlmap._parse_list("tables", output),
                         ["users", "posts"])

    def test_parse_tables_falls_back_to_star_lines(self):
        output = "[12:00:00] [INFO] fetching tables\n[*] users\n[*] logs\n"
        self.assertEqual(sqlmap._parse_list("tables", output),
                         ["users", "logs"])

    def test_parse_columns_skips_header(self):
        output = ("Database: app\nTable: users\n"
                  "+-------+-------------+\n"
                  "| Column | Type       |\n"
                  "| id     | int        |\n"
                  "| name   | varchar(50) |\n"
                  "+-------+-------------+\n")
        self.assertEqual(sqlmap._parse_list("columns", output), ["id", "name"])

    def test_parse_ignores_other_actions_and_garbage(self):
        output = "[*] app\n| id | int |\n"
        self.assertEqual(sqlmap._parse_list("query", output), [])
        self.assertEqual(sqlmap._parse_list("dbs", "no tables here"), [])

    def test_query_rows_from_pipe_table(self):
        output = "| id | name |\n| 1 | admin |\nnot a row\n|   |   |\n"
        self.assertEqual(sqlmap._query_rows(output),
                         ["sqlmap :: id | name", "sqlmap :: 1 | admin"])


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "sqlmap"

    def test_missing_or_broken_file_loads_empty(self):
        self.assertEqual(sqlmap.load_history(self.folder), {})
        self.assertEqual(sqlmap.history_for(self.folder, "fp"), [])
        self.folder.mkdir(parents=True)
        (self.folder / sqlmap.HISTORY_FILE).write_text("{bad", "utf-8")
        self.assertEqual(sqlmap.history_for(self.folder, "fp"), [])

    def test_append_and_read_redacts_cookie(self):
        result = {"ok": True, "error": "", "command": [
            "python", "sqlmap.py", "--cookie", "sid=topsecret", "-u",
            "http://target/item?id=1", "--dbs"],
            "rows": ["a", "b"], "file": "follow-dbs.txt"}
        entry = sqlmap.append_history(self.folder, "fp1", "dbs", "", result)
        stored = sqlmap.history_for(self.folder, "fp1")
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["action"], "dbs")
        self.assertEqual(stored[0]["label"], "Daftar database")
        self.assertEqual(stored[0]["rows"], 2)
        self.assertTrue(stored[0]["ok"])
        self.assertEqual(entry["command"], stored[0]["command"])
        self.assertIn("--cookie ***", stored[0]["command"])
        raw = (self.folder / sqlmap.HISTORY_FILE).read_text("utf-8")
        self.assertNotIn("topsecret", raw)

    def test_keys_are_separate_and_trimmed_to_fifty(self):
        for index in range(55):
            sqlmap.append_history(self.folder, "fp1", "query",
                                  "SELECT %d" % index, {"ok": True})
        sqlmap.append_history(self.folder, "fp2", "dbs", "", {"ok": False,
                                                               "error": "x"})
        items = sqlmap.history_for(self.folder, "fp1")
        self.assertEqual(len(items), 50)
        self.assertEqual(items[0]["value"], "SELECT 5")
        self.assertEqual(items[-1]["value"], "SELECT 54")
        other = sqlmap.history_for(self.folder, "fp2")
        self.assertEqual(len(other), 1)
        self.assertFalse(other[0]["ok"])
        self.assertEqual(other[0]["command"], "")

    def test_history_never_contains_session_cookie(self):
        self.assertTrue(session_store.save(self.folder, "sid=topsecret",
                                           "TestAgent"))
        self.assertEqual(session_store.load(self.folder)["cookie"],
                         "sid=topsecret")
        mode = (self.folder / session_store.FILE_NAME).stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)
        sqlmap.append_history(self.folder, "fp1", "dbs", "",
                              {"command": ["sqlmap.py", "--cookie",
                                           "sid=topsecret", "--dbs"]})
        report = PocReport(target="http://target/")
        report.results.append(PocResult(plugin_id="poc.sqlmap",
                                        plugin_name="sqlmap",
                                        findings=[make_finding()]))
        data = json.dumps(report.to_dict())
        self.assertNotIn("topsecret", data)
        self.assertNotIn("topsecret",
                         (self.folder / sqlmap.HISTORY_FILE).read_text("utf-8"))


class FakeSqlmapCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fake = self.root / "fake_sqlmap.py"
        self.fake.write_text(FAKE_SQLMAP, "utf-8")
        self.outdir = self.root / "artifacts" / "sqlmap"

    def env(self, mode, **extra):
        values = {"XHG_SQLMAP": str(self.fake), "FAKE_SQLMAP_MODE": mode}
        values.update(extra)
        return mock.patch.dict(os.environ, values)


class FollowUpRunTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def test_dbs_returns_lists_and_redacted_file(self):
        with self.env("dbs"):
            result = sqlmap.follow_up(self.URL, "dbs", cookie="sid=topsecret",
                                      outdir=self.outdir)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["lists"], ["app", "mysql"])
        self.assertEqual(result["label"], "Daftar database")
        self.assertEqual(result["rows"], [])
        self.assertFalse(result["timed_out"])
        self.assertFalse(result["cancelled"])
        saved = (self.outdir / "follow-dbs.txt").read_text("utf-8")
        self.assertIn("--cookie ***", saved)
        self.assertNotIn("topsecret", saved)
        self.assertEqual(result["file"], str(self.outdir / "follow-dbs.txt"))

    def test_tables_and_columns_pickers(self):
        with self.env("tables"):
            tables = sqlmap.follow_up(self.URL, "tables", "app",
                                      outdir=self.outdir)
        self.assertEqual(tables["lists"], ["users", "posts"])
        self.assertIn("app", tables["command"])
        with self.env("columns"):
            columns = sqlmap.follow_up(self.URL, "columns", "app.users",
                                       outdir=self.outdir)
        self.assertEqual(columns["lists"], ["id", "name"])
        self.assertEqual(columns["command"][columns["command"].index("-D") + 1],
                         "app")
        self.assertEqual(columns["command"][columns["command"].index("-T") + 1],
                         "users")

    def test_dump_reads_new_csv_rows(self):
        with self.env("dump"):
            result = sqlmap.follow_up(self.URL, "dump",
                                      "app.users:id,name", outdir=self.outdir)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["lists"], [])
        self.assertTrue(any("users.csv :: 1 | admin" in row
                            for row in result["rows"]), result["rows"])
        self.assertIn("-C", result["command"])

    def test_query_falls_back_to_stdout_rows(self):
        with self.env("query"):
            result = sqlmap.follow_up(self.URL, "query", "SELECT id FROM users",
                                      outdir=self.outdir)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["lists"], [])
        self.assertEqual(result["rows"],
                         ["sqlmap :: id | name", "sqlmap :: 1 | admin"])

    def test_failed_exit_code_is_reported(self):
        with self.env("fail"):
            result = sqlmap.follow_up(self.URL, "dbs", outdir=self.outdir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "sqlmap keluar dengan kode 2")
        self.assertFalse(result["cancelled"])

    def test_timeout_kills_process(self):
        started = time.monotonic()
        with self.env("sleep"):
            result = sqlmap.follow_up(self.URL, "dbs", outdir=self.outdir,
                                      limit=1)
        self.assertFalse(result["ok"])
        self.assertTrue(result["timed_out"])
        self.assertEqual(result["error"], "timeout")
        self.assertLess(time.monotonic() - started, 10)

    def test_cancel_event_stops_running_process(self):
        cancel = threading.Event()
        timer = threading.Timer(0.3, cancel.set)
        timer.start()
        started = time.monotonic()
        try:
            with self.env("sleep"):
                result = sqlmap.follow_up(self.URL, "dbs", outdir=self.outdir,
                                          limit=20, cancel=cancel)
        finally:
            timer.cancel()
        self.assertFalse(result["ok"])
        self.assertTrue(result["cancelled"])
        self.assertFalse(result["timed_out"])
        self.assertEqual(result["error"], "dibatalkan")
        self.assertLess(time.monotonic() - started, 10)

    def test_cancel_event_set_before_start_skips_command(self):
        cancel = threading.Event()
        cancel.set()
        with self.env("dbs"):
            result = sqlmap.follow_up(self.URL, "dbs", outdir=self.outdir,
                                      cancel=cancel)
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["error"], "dibatalkan")
        self.assertFalse((self.outdir / "follow-dbs.txt").exists())

    def test_missing_tool_and_bad_values(self):
        with mock.patch.dict(os.environ, {
                "XHG_SQLMAP": "/nonexistent/fake_sqlmap.py", "PATH": ""}):
            missing = sqlmap.follow_up(self.URL, "dbs", outdir=self.outdir)
        self.assertFalse(missing["ok"])
        self.assertIn("tidak ditemukan", missing["error"])
        with self.env("dbs"):
            bad = sqlmap.follow_up(self.URL, "bogus", outdir=self.outdir)
            empty = sqlmap.follow_up(self.URL, "query", "  ",
                                     outdir=self.outdir)
        self.assertFalse(bad["ok"])
        self.assertIn("aksi tidak dikenal", bad["error"])
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["error"], "SQL query kosong")


class FollowableTests(unittest.TestCase):
    def test_confirmed_and_follow_findings_are_followable(self):
        self.assertTrue(sqlmap.is_followable(make_finding()))
        self.assertTrue(sqlmap.is_followable(
            make_finding("sqlmap extracted rows")))
        self.assertTrue(sqlmap.is_followable(
            make_finding("sqlmap follow-up: dumped rows (dump data)")))
        self.assertTrue(sqlmap.is_followable(
            make_finding("sqlmap follow-up: daftar database")))

    def test_non_sqlmap_and_negative_titles_are_not_followable(self):
        self.assertFalse(sqlmap.is_followable(
            make_finding(plugin="poc.sqli")))
        self.assertFalse(sqlmap.is_followable(None))
        self.assertFalse(sqlmap.is_followable(
            make_finding("sqlmap confirmed an injection",
                         url="ftp://target/item")))
        for title in ("sqlmap not found", "sqlmap found no injection on the "
                      "crawled endpoints", "sqlmap run timed out",
                      "sqlmap could not be started",
                      "sqlmap follow-up: dibatalkan"):
            self.assertFalse(sqlmap.is_followable(make_finding(title)), title)


class FollowFindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.parent = make_finding(extra={
            "sqlmap_url": "http://target/item?id=1",
            "sqlmap_out": str(self.outdir)})
        self.report = PocReport(target="http://target/")
        self.report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))

    def _result(self, **kw):
        base = {"ok": True, "error": "", "output": "", "rows": [], "lists": [],
                "file": str(self.outdir / "follow-dbs.txt"), "label":
                "Daftar database", "value": "", "command": ["sqlmap.py"]}
        base.update(kw)
        return base

    def test_rows_result_builds_critical_follow_up(self):
        child = sqlmap.make_follow_finding(
            self.parent, "dump", self._result(
                rows=["users.csv :: 1 | admin"], label="Dump data",
                value="app.users"))
        self.assertIsNotNone(child)
        self.assertEqual(child.severity, Severity.CRITICAL)
        self.assertEqual(child.title,
                         "sqlmap follow-up: dumped rows (dump data)")
        self.assertEqual(child.status, Status.CONFIRMED)
        self.assertEqual(child.plugin_id, "poc.sqlmap")
        self.assertEqual(child.extra["follow_of"], self.parent.fingerprint())
        self.assertEqual(child.extra["follow_of_title"], self.parent.title)
        self.assertEqual(child.extra["follow_action"], "dump")
        self.assertEqual(child.extra["follow_value"], "app.users")
        self.assertIn("follow-up", child.tags)
        self.assertTrue(any(art.endswith("sqlmap/follow-dbs.txt")
                            for art in child.artifacts), child.artifacts)
        self.assertIn("admin", child.evidence)

    def test_lists_result_builds_high_follow_up(self):
        child = sqlmap.make_follow_finding(
            self.parent, "dbs", self._result(lists=["app", "mysql"]))
        self.assertIsNotNone(child)
        self.assertEqual(child.severity, Severity.HIGH)
        self.assertEqual(child.title, "sqlmap follow-up: daftar database")
        self.assertIn("mysql", child.evidence)

    def test_empty_result_returns_none(self):
        self.assertIsNone(sqlmap.make_follow_finding(
            self.parent, "dbs", self._result(output="  ")))

    def test_follow_up_fingerprint_includes_action_and_value(self):
        users = sqlmap.make_follow_finding(
            self.parent, "dump", self._result(
                rows=["users.csv :: 1 | admin"], label="Dump data",
                value="app.users"))
        posts = sqlmap.make_follow_finding(
            self.parent, "dump", self._result(
                rows=["posts.csv :: 1 | hello"], label="Dump data",
                value="app.posts"))
        columns = sqlmap.make_follow_finding(
            self.parent, "columns", self._result(
                lists=["id", "name"], label="Daftar kolom",
                value="app.users"))
        dbs = sqlmap.make_follow_finding(
            self.parent, "dbs", self._result(lists=["app"], value=""))
        tables = sqlmap.make_follow_finding(
            self.parent, "tables", self._result(
                lists=["users", "posts"], label="Daftar tabel", value="app"))
        rows = [users, posts, columns, dbs, tables]
        prints = [item.fingerprint() for item in rows]
        self.assertEqual(len(set(prints)), len(rows), prints)
        self.assertNotIn(self.parent.fingerprint(), prints)
        again = sqlmap.make_follow_finding(
            self.parent, "dump", self._result(
                rows=["users.csv :: 1 | admin"], label="Dump data",
                value="app.users"))
        self.assertEqual(users.fingerprint(), again.fingerprint())

    def test_record_follow_adds_to_existing_sqlmap_result(self):
        child = sqlmap.record_follow(self.report, self.parent, "dbs",
                                     self._result(lists=["app"]))
        self.assertIsNotNone(child)
        self.assertEqual(len(self.report.results), 1)
        self.assertEqual(len(self.report.results[0].findings), 2)
        self.assertIsNone(sqlmap.record_follow(
            self.report, self.parent, "dbs", self._result(output="")))
        self.assertEqual(len(self.report.results[0].findings), 2)

    def test_record_follow_creates_result_when_missing(self):
        report = PocReport(target="http://target/")
        child = sqlmap.record_follow(report, self.parent, "dbs",
                                     self._result(lists=["app"]))
        self.assertIsNotNone(child)
        self.assertEqual([r.plugin_id for r in report.results], ["poc.sqlmap"])
        self.assertEqual(report.results[0].findings, [child])

    def test_record_follow_replaces_same_fingerprint(self):
        first = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(rows=["users.csv :: 1 | admin"], label="Dump data",
                         value="app.users"))
        posts = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(rows=["posts.csv :: 1 | hello"], label="Dump data",
                         value="app.posts"))
        again = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(rows=["users.csv :: 1 | fresh"], label="Dump data",
                         value="app.users"))
        findings = self.report.results[0].findings
        self.assertEqual(len(findings), 3)
        self.assertIs(findings[0], self.parent)
        self.assertIs(findings[1], again)
        self.assertIs(findings[2], posts)
        self.assertIsNot(findings[1], first)
        self.assertNotIn("admin", findings[1].evidence)
        self.assertIn("fresh", findings[1].evidence)
        self.assertEqual(len({f.fingerprint() for f in findings}), 3)
        columns = sqlmap.record_follow(
            self.report, self.parent, "columns",
            self._result(lists=["id", "name"], label="Daftar kolom",
                         value="app.users"))
        self.assertEqual(len(self.report.results[0].findings), 4)
        self.assertIs(self.report.results[0].findings[3], columns)

    def test_rerun_replaces_old_entry_when_result_shape_changes(self):
        first = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(output="dump started", label="Dump data",
                         value="app.users"))
        second = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(rows=["users.csv :: 1 | admin"], label="Dump data",
                         value="app.users"))
        self.assertEqual(first.fingerprint(), second.fingerprint())
        self.assertNotEqual(first.title, second.title)
        findings = self.report.results[0].findings
        self.assertEqual(len(findings), 2)
        self.assertIs(findings[1], second)
        self.assertIn("admin", findings[1].evidence)

    def test_rerun_replaces_legacy_title_based_entry(self):
        class LegacyFinding(PocFinding):
            def fingerprint(self):
                return "legacy0000000000"

        old = LegacyFinding(
            title="sqlmap follow-up: dump data",
            url=self.parent.url, param="id", plugin_id="poc.sqlmap",
            severity=Severity.HIGH, status=Status.CONFIRMED,
            evidence="old", extra={
                "follow_of": self.parent.fingerprint(),
                "follow_action": "dump", "follow_value": "app.users",
                "sqlmap_url": self.parent.url})
        self.report.results[0].findings.append(old)
        new = sqlmap.record_follow(
            self.report, self.parent, "dump",
            self._result(rows=["users.csv :: 1 | admin"], label="Dump data",
                         value="app.users"))
        findings = self.report.results[0].findings
        self.assertEqual(len(findings), 2)
        self.assertNotIn(old, findings)
        self.assertIs(findings[1], new)
        self.assertIn("legacy0000000000", new.extra["merged_fingerprints"])
        self.assertIn("legacy0000000000", finding_fingerprints(new))


class MainRunTests(FakeSqlmapCase):
    def _context(self, cookie="sid=topsecret"):
        logs = []
        artifacts = self.root / "poc_out" / "target"
        ctx = PocContext(
            target="http://target/item?id=1", http=None,
            config={"url": "http://target/item?id=1", "cookie": cookie,
                    "headers": {"User-Agent": "TestAgent"},
                    "artifacts_dir": str(artifacts)},
            artifacts_dir=artifacts, on_log=logs.append,
            plugin_id="poc.sqlmap")
        return ctx, logs, artifacts

    def test_confirmed_run_redacts_cookie_and_records_targets(self):
        ctx, logs, artifacts = self._context()
        with self.env("injectable"):
            sqlmap.SqlmapRun().run(ctx)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        found = findings[0]
        self.assertEqual(found.title, "sqlmap confirmed an injection")
        self.assertEqual(found.status, Status.CONFIRMED)
        self.assertTrue(sqlmap.is_followable(found))
        self.assertIn("sqlmap_tested", found.extra)
        self.assertIn("http://target/item?id=1 [injectable]",
                      found.extra["sqlmap_tested"])
        targets = artifacts / "sqlmap" / "targets.txt"
        self.assertTrue(targets.is_file())
        self.assertIn("injectable", targets.read_text("utf-8"))
        self.assertEqual(found.extra["sqlmap_tested_file"],
                         "target/sqlmap/targets.txt")
        self.assertIn("target/sqlmap/targets.txt", found.artifacts)
        saved = (artifacts / "sqlmap" / "sqlmap.txt").read_text("utf-8")
        self.assertIn("--cookie ***", saved)
        self.assertNotIn("topsecret", saved)
        self.assertIn("--user-agent TestAgent", saved)

    def test_clean_run_is_not_followable(self):
        ctx, _logs, artifacts = self._context()
        with self.env("clean"):
            sqlmap.SqlmapRun().run(ctx)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertFalse(sqlmap.is_followable(findings[0]))
        self.assertIn("tested", findings[0].tags)
        self.assertIn("clean", (artifacts / "sqlmap" / "targets.txt")
                      .read_text("utf-8"))

    def test_missing_tool_emits_not_followable(self):
        ctx, _logs, _artifacts = self._context()
        with mock.patch.dict(os.environ, {
                "XHG_SQLMAP": "/nonexistent/fake_sqlmap.py", "PATH": ""}):
            sqlmap.SqlmapRun().run(ctx)
        findings = ctx.findings()
        self.assertEqual(findings[0].title, "sqlmap not found")
        self.assertFalse(sqlmap.is_followable(findings[0]))

    def test_confirmed_run_records_vulnerable_param(self):
        ctx, _logs, _artifacts = self._context()
        with self.env("injectable"):
            sqlmap.SqlmapRun().run(ctx)
        self.assertEqual(ctx.findings()[0].param, "id")


class ReportSyncTests(unittest.TestCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.parent = make_finding(extra={
            "sqlmap_url": self.URL, "sqlmap_out": str(self.outdir)})
        self.report = PocReport(target="http://target/",
                                artifacts_dir=str(self.folder))
        self.report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))

    def _result(self, **kw):
        base = {"ok": True, "error": "", "output": "", "rows": [],
                "lists": ["app", "mysql"],
                "file": str(self.outdir / "follow-dbs.txt"),
                "label": "Daftar database", "value": "",
                "command": ["sqlmap.py", "--cookie", "sid=topsecret"]}
        base.update(kw)
        return base

    def test_always_writes_json_markdown_index(self):
        report_writer.sync_reports(self.report, self.folder)
        for name in ("poc-report.json", "poc-report.md", "index.md"):
            self.assertTrue((self.folder / name).is_file(), name)
        for name in ("poc-report.html", "poc-report.sarif"):
            self.assertFalse((self.folder / name).exists(), name)

    def test_exports_flag_writes_html_and_sarif(self):
        report_writer.sync_reports(self.report, self.folder, exports=True)
        self.assertTrue((self.folder / "poc-report.html").is_file())
        self.assertTrue((self.folder / "poc-report.sarif").is_file())

    def test_follow_up_is_synced_grouped_and_marked(self):
        child = sqlmap.record_follow(self.report, self.parent, "dbs",
                                     self._result())
        self.assertIsNotNone(child)
        order = self.report.sorted_findings()
        self.assertEqual(order[0], self.parent)
        self.assertEqual(order[1], child)
        report_writer.sync_reports(self.report, self.folder, exports=True)

        data = json.loads((self.folder / "poc-report.json")
                          .read_text("utf-8"))
        self.assertNotIn("topsecret",
                         (self.folder / "poc-report.json").read_text("utf-8"))
        saved = report_writer.report_from_dict(data)
        self.assertEqual(len(saved.findings), 2)
        saved_child = [f for f in saved.findings
                       if f.extra.get("follow_of")][0]
        self.assertEqual(saved_child.extra["follow_of"],
                         self.parent.fingerprint())
        self.assertEqual(saved_child.extra["follow_of_title"],
                         self.parent.title)
        self.assertEqual(saved_child.extra["follow_action"], "dbs")
        self.assertEqual(saved_child.fingerprint(), child.fingerprint())
        self.assertTrue(saved_child.artifacts)
        self.assertEqual(saved.findings[0].extra.get("sqlmap_url"), self.URL)

        markdown = (self.folder / "poc-report.md").read_text("utf-8")
        self.assertIn("## [CONFIRMED] [follow-up] sqlmap follow-up: "
                      "daftar database", markdown)
        self.assertIn("Follow-up dari: sqlmap confirmed an injection",
                      markdown)
        self.assertLess(markdown.index("sqlmap confirmed an injection"),
                        markdown.index("[follow-up] sqlmap follow-up"))

        html = (self.folder / "poc-report.html").read_text("utf-8")
        self.assertIn('class="followup"', html)
        self.assertIn("<b>Follow-up dari</b>", html)

        sarif = json.loads((self.folder / "poc-report.sarif")
                           .read_text("utf-8"))
        props = sarif["runs"][0]["results"][1]["properties"]
        self.assertTrue(props["followUp"])
        self.assertEqual(props["followUpOf"], self.parent.fingerprint())
        self.assertEqual(props["followUpOfTitle"], self.parent.title)
        self.assertEqual(props["followAction"], "dbs")
        self.assertNotIn("followUp", sarif["runs"][0]["results"][0]
                         ["properties"])

        index = (self.folder / "index.md").read_text("utf-8")
        self.assertIn("Follow-up dari", index)

    def test_existing_exports_are_refreshed_without_flag(self):
        report_writer.sync_reports(self.report, self.folder, exports=True)
        child = sqlmap.record_follow(
            self.report, self.parent, "tables",
            self._result(lists=["users"], label="Daftar tabel"))
        report_writer.sync_reports(self.report, self.folder, exports=False)
        html = (self.folder / "poc-report.html").read_text("utf-8")
        self.assertIn(child.title, html)
        sarif = json.loads((self.folder / "poc-report.sarif")
                           .read_text("utf-8"))
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        markdown = (self.folder / "poc-report.md").read_text("utf-8")
        self.assertIn(child.title, markdown)

    def test_exports_helpers_match_sync_output(self):
        sqlmap.record_follow(self.report, self.parent, "dbs", self._result())
        report_writer.sync_reports(self.report, self.folder, exports=True)
        self.assertEqual(export_poc_html(self.report),
                         (self.folder / "poc-report.html").read_text("utf-8"))
        self.assertEqual(export_poc_sarif(self.report),
                         (self.folder / "poc-report.sarif")
                         .read_text("utf-8"))

    def test_load_json_round_trip(self):
        sqlmap.record_follow(self.report, self.parent, "dbs", self._result())
        report_writer.sync_reports(self.report, self.folder)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        self.assertEqual(loaded.target, "http://target/")
        self.assertEqual(len(loaded.findings), 2)
        child = loaded.sorted_findings()[1]
        self.assertTrue(child.title.startswith("sqlmap follow-up:"))


class ReportRedactTests(unittest.TestCase):
    EMAIL = "admin@example.com"
    BCRYPT = "$2b$12$abcdefghijklmnopqrstuvwx"
    MD5 = "5d41402abc4b2a76b9719d911017c592"
    CARD = "4111 1111 1111 1111"
    JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdef123456"
    SECRET = "hunter2"
    SENSITIVE = (EMAIL, "$2b$12$", MD5, "4111", "eyJ", SECRET)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "poc_out" / "target"
        self.folder.mkdir(parents=True)
        evidence = (f"users.csv :: 1 | admin | {self.EMAIL} | {self.BCRYPT} | "
                    f"{self.CARD} | {self.MD5}\npassword={self.SECRET}")
        self.finding = PocFinding(
            title="sqlmap follow-up: dumped rows (dump data)",
            url=f"http://target/item?id=1&email={self.EMAIL}",
            param="id", plugin_id="poc.sqlmap",
            severity=Severity.CRITICAL, status=Status.CONFIRMED,
            evidence=evidence,
            description=f"Data for {self.EMAIL} was dumped.",
            impact=f"Email {self.EMAIL} is readable.",
            remediation=f"Rotate the hash {self.BCRYPT}.",
            curl=("curl 'http://target/item?id=1' -H 'Authorization: Bearer "
                  + self.JWT + "'"),
            request=f"GET /item?id=1 HTTP/1.1\nCookie: sid={self.SECRET}",
            response=f"HTTP/1.1 200 OK\n\n{self.EMAIL}",
            tags=["sqli", "sqlmap"],
            extra={"follow_of": "parent1234567890",
                   "follow_action": "dump", "follow_value": "app.users",
                   "follow_of_title": f"Dump for {self.EMAIL}",
                   "sqlmap_url":
                       f"http://target/item?id=1&email={self.EMAIL}"})
        self.report = PocReport(target="http://target/",
                                artifacts_dir=str(self.folder))
        self.report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap",
            findings=[self.finding]))

    def _assert_masked(self, text, label):
        for value in self.SENSITIVE:
            self.assertNotIn(value, text, label + " leaked " + value)
        self.assertIn("***", text, label + " has no mask")

    def test_redact_text_masks_sensitive_values(self):
        text = (f"{self.EMAIL} {self.BCRYPT} {self.CARD} {self.MD5} "
                f"Authorization: Bearer {self.JWT} password={self.SECRET} "
                "$argon2id$v=19$m=65536$abc$def {SSHA}YWJjZA==")
        out = report_writer.redact_text(text, True)
        self._assert_masked(out, "text")
        self.assertNotIn("argon2id", out)
        self.assertNotIn("SSHA", out)
        self.assertEqual(
            report_writer.redact_text("hello | admin | 1", True),
            "hello | admin | 1")
        self.assertEqual(report_writer.redact_text(self.EMAIL, False),
                         self.EMAIL)

    def test_redact_env_switch(self):
        with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": "1"}):
            self.assertTrue(report_writer.redact_enabled())
            self._assert_masked(report_writer.redact_text(self.EMAIL),
                                "env on")
        for value in ("0", "", "false", "no"):
            with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": value}):
                self.assertFalse(report_writer.redact_enabled())
                self.assertEqual(report_writer.redact_text(self.EMAIL),
                                 self.EMAIL)

    def test_sync_reports_masks_shared_formats_and_keeps_json_raw(self):
        with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": "1"}):
            report_writer.sync_reports(self.report, self.folder, exports=True)
        md = (self.folder / "poc-report.md").read_text("utf-8")
        html = (self.folder / "poc-report.html").read_text("utf-8")
        index = (self.folder / "index.md").read_text("utf-8")
        sarif = (self.folder / "poc-report.sarif").read_text("utf-8")
        for label, text in (("markdown", md), ("html", html),
                            ("index", index), ("sarif", sarif)):
            self._assert_masked(text, label)
        raw = json.loads((self.folder / "poc-report.json")
                         .read_text("utf-8"))
        evidence = raw["results"][0]["findings"][0]["evidence"]
        self.assertIn(self.EMAIL, evidence)
        self.assertIn(self.BCRYPT, evidence)
        self.assertIn(self.SECRET, evidence)
        self.assertIn(self.EMAIL, self.finding.evidence)
        parsed = json.loads(sarif)
        result = parsed["runs"][0]["results"][0]
        self.assertEqual(result["partialFingerprints"]["xhackguard-poc/v1"],
                         self.finding.fingerprint())
        self.assertNotIn(self.EMAIL, result["locations"][0]
                         ["physicalLocation"]["artifactLocation"]["uri"])

    def test_sync_reports_without_redaction_keeps_values(self):
        with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": ""}):
            report_writer.sync_reports(self.report, self.folder, exports=True)
        md = (self.folder / "poc-report.md").read_text("utf-8")
        html = (self.folder / "poc-report.html").read_text("utf-8")
        self.assertIn(self.EMAIL, md)
        self.assertIn(self.BCRYPT, md)
        self.assertIn(self.EMAIL, html)

    def test_explicit_redact_argument_overrides_env(self):
        with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": "1"}):
            report_writer.write_markdown(
                self.report, self.folder / "raw.md", redact=False)
            report_writer.write_markdown(
                self.report, self.folder / "safe.md", redact=True)
        raw = (self.folder / "raw.md").read_text("utf-8")
        safe = (self.folder / "safe.md").read_text("utf-8")
        self.assertIn(self.EMAIL, raw)
        self._assert_masked(safe, "markdown explicit")
        with mock.patch.dict(os.environ, {"XHG_REPORT_REDACT": ""}):
            html = export_poc_html(self.report, redact=True)
            sarif = export_poc_sarif(self.report, redact=True)
        self._assert_masked(html, "html explicit")
        self._assert_masked(sarif, "sarif explicit")

    def test_resolved_findings_are_masked_too(self):
        gone = PocFinding(
            title=f"Old finding {self.EMAIL}",
            url=f"http://target/x?e={self.EMAIL}",
            plugin_id="poc.test", severity=Severity.HIGH,
            status=Status.CONFIRMED, evidence=self.EMAIL, retest="hilang")
        self.report.resolved.append(gone)
        html = export_poc_html(self.report, redact=True)
        self._assert_masked(html, "resolved html")
        self.assertNotIn(self.EMAIL, html)


class AutoFollowTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def test_chain_runs_dbs_tables_columns_and_bounded_dump(self):
        with self.env("auto"):
            result = sqlmap.auto_follow(self.URL, cookie="sid=topsecret",
                                        outdir=self.outdir, rows=5)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertFalse(result["cancelled"])
        actions = [step["action"] for step in result["steps"]]
        self.assertEqual(actions, ["dbs", "tables", "columns", "dump",
                                   "columns", "dump", "columns", "dump"])
        self.assertEqual(result["steps"][0]["result"]["lists"],
                         ["app", "mysql"])
        self.assertEqual(result["steps"][1]["value"], "app")
        self.assertEqual(result["steps"][1]["result"]["lists"],
                         ["users", "posts", "audit"])
        dump_steps = [step for step in result["steps"]
                      if step["action"] == "dump"]
        self.assertEqual([step["value"] for step in dump_steps],
                         ["app.users:id,name", "app.posts:id,title",
                          "app.audit:id,msg"])
        for table, step in zip(("users", "posts", "audit"), dump_steps):
            dump_result = step["result"]
            command = dump_result["command"]
            self.assertEqual(command[command.index("--stop") + 1], "5")
            self.assertTrue(dump_result["rows"], table)
            self.assertTrue(all(row.startswith(table + ".csv")
                                for row in dump_result["rows"]),
                            dump_result["rows"])
        saved = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertIn("--cookie ***", saved)
        self.assertNotIn("topsecret", saved)

    def test_bounds_databases_tables_columns_and_rows(self):
        with self.env("auto"):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir, rows=2,
                                        max_dbs=1, max_tables=1,
                                        max_columns=1)
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs", "tables", "columns", "dump"])
        self.assertEqual([step["value"] for step in result["steps"]],
                         ["", "app", "app.users", "app.users:id"])
        command = result["steps"][3]["result"]["command"]
        self.assertEqual(command[command.index("--stop") + 1], "2")

    def test_default_row_limit_is_twenty_five(self):
        with self.env("auto"):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir,
                                        max_tables=1)
        dump = [step for step in result["steps"]
                if step["action"] == "dump"][0]
        command = dump["result"]["command"]
        self.assertEqual(command[command.index("--stop") + 1], "25")
        self.assertEqual(sqlmap.AUTO_MAX_ROWS, 25)

    def test_system_databases_are_skipped(self):
        with self.env("auto_system"):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir)
        self.assertTrue(result["ok"])
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs"])

    def test_stops_when_a_step_fails(self):
        with self.env("auto_fail_dump"):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "sqlmap keluar dengan kode 2")
        self.assertFalse(result["timed_out"])
        self.assertFalse(result["cancelled"])
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs", "tables", "columns", "dump"])
        self.assertTrue(result["steps"][2]["result"]["ok"])
        self.assertFalse(result["steps"][3]["result"]["ok"])

    def test_cancel_before_start_runs_nothing(self):
        cancel = threading.Event()
        cancel.set()
        with self.env("auto"):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir,
                                        cancel=cancel)
        self.assertFalse(result["ok"])
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["error"], "dibatalkan")
        self.assertEqual(result["steps"], [])

    def test_cancel_mid_chain_keeps_finished_steps(self):
        cancel = threading.Event()
        timer = threading.Timer(0.3, cancel.set)
        timer.start()
        started = time.monotonic()
        try:
            with self.env("auto_sleep_tables"):
                result = sqlmap.auto_follow(self.URL, outdir=self.outdir,
                                            limit=20, cancel=cancel)
        finally:
            timer.cancel()
        self.assertFalse(result["ok"])
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["error"], "dibatalkan")
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs", "tables"])
        self.assertTrue(result["steps"][0]["result"]["ok"])
        self.assertTrue(result["steps"][1]["result"]["cancelled"])
        self.assertLess(time.monotonic() - started, 10)

    def test_missing_tool_reports_one_failed_step(self):
        with mock.patch.dict(os.environ, {
                "XHG_SQLMAP": "/nonexistent/fake_sqlmap.py", "PATH": ""}):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir)
        self.assertFalse(result["ok"])
        self.assertIn("tidak ditemukan", result["error"])
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs"])
        self.assertFalse(result["steps"][0]["result"]["ok"])

    def test_auto_follow_budget_stops_chain_and_counts_calls(self):
        from poc.safety import RequestBudget
        log = self.root / "sqlmap.log"
        with self.env("auto", FAKE_SQLMAP_LOG=str(log)):
            result = sqlmap.auto_follow(self.URL, outdir=self.outdir,
                                        budget=RequestBudget(2))
        self.assertFalse(result["ok"])
        self.assertTrue(result["limit_reached"])
        self.assertEqual(result["error"], sqlmap.LIMIT_REACHED)
        self.assertEqual([step["action"] for step in result["steps"]],
                         ["dbs", "tables", "columns"])
        self.assertTrue(result["steps"][-1]["result"]["limit_reached"])
        calls = [line for line in log.read_text("utf-8").splitlines()
                 if line.strip()]
        self.assertEqual(len(calls), 2)


class AutoFollowCliTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        super().setUp()
        self.folder = self.root / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.scope = self.root / "scope.txt"
        self.scope.write_text("target\n", "utf-8")
        self.parent = make_finding(extra={"sqlmap_url": self.URL,
                                          "sqlmap_out": str(self.outdir)})
        report = PocReport(target="http://target/",
                           artifacts_dir=str(self.folder))
        report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))
        report_writer.sync_reports(report, self.folder, exports=True)

    def _args(self, **kw):
        base = dict(poc=None, poc_out=str(self.folder), poc_follow="1",
                    follow_action="query", follow_value="", follow_where="",
                    follow_rows=4, follow_start=0, cookie="", header=[],
                    follow_auto=True, poc_redact_sensitive=False,
                    poc_confirm_owned=True, scope=str(self.scope),
                    max_requests=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, mode, **kw):
        from poc import cli
        buffer = StringIO()
        with self.env(mode):
            with redirect_stdout(buffer), redirect_stderr(buffer):
                code = cli._poc_follow(self._args(**kw))
        return code, buffer.getvalue()

    def test_follow_auto_records_steps_history_and_reports(self):
        code, output = self._run("auto", cookie="sid=topsecret")
        self.assertEqual(code, 0, output)
        self.assertIn("tindak lanjut otomatis: selesai", output)
        self.assertIn("reports   ->", output)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        follow_ups = [finding for finding in loaded.findings
                      if finding.extra.get("follow_of")]
        self.assertEqual(len(follow_ups), 8)
        self.assertTrue(all(finding.extra["follow_of"]
                            == self.parent.fingerprint()
                            for finding in follow_ups))
        self.assertEqual(len({finding.fingerprint()
                              for finding in follow_ups}), 8)
        dumps = [finding for finding in follow_ups
                 if finding.title == "sqlmap follow-up: dumped rows "
                                      "(dump data)"]
        self.assertEqual(
            sorted(finding.extra["follow_value"] for finding in dumps),
            ["app.audit:id,msg", "app.posts:id,title",
             "app.users:id,name"])
        titles = [finding.title for finding in follow_ups]
        self.assertIn("sqlmap follow-up: daftar database", titles)
        self.assertIn("sqlmap follow-up: daftar tabel", titles)
        self.assertIn("sqlmap follow-up: daftar kolom", titles)
        self.assertEqual(
            titles.count("sqlmap follow-up: dumped rows (dump data)"), 3)
        history = sqlmap.history_for(self.outdir, self.parent.fingerprint())
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables", "columns", "dump",
                          "columns", "dump", "columns", "dump"])
        self.assertTrue(all(item["ok"] for item in history))
        raw_history = (self.outdir / sqlmap.HISTORY_FILE).read_text("utf-8")
        self.assertNotIn("topsecret", raw_history)
        self.assertIn("--cookie ***", raw_history)
        dump_log = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertNotIn("topsecret", dump_log)
        self.assertIn("--stop 4", dump_log)
        html = (self.folder / "poc-report.html").read_text("utf-8")
        self.assertEqual(html.count('class="followup"'), 8)
        self.assertIn("dumped rows", html)
        self.assertIn("[follow-up]",
                      (self.folder / "poc-report.md").read_text("utf-8"))

    def test_follow_auto_keeps_partial_steps_on_failure(self):
        code, output = self._run("auto_fail_dump")
        self.assertEqual(code, 1)
        self.assertIn("tindak lanjut otomatis: gagal: sqlmap keluar dengan "
                      "kode 2", output)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        follow_ups = [finding for finding in loaded.findings
                      if finding.extra.get("follow_of")]
        self.assertEqual(len(follow_ups), 3)
        history = sqlmap.history_for(self.outdir, self.parent.fingerprint())
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables", "columns", "dump"])
        self.assertTrue(history[-1]["error"])
        self.assertFalse(history[-1]["ok"])
        self.assertIn("reports   ->", output)

    def test_single_follow_still_works_without_auto(self):
        code, output = self._run("dbs", follow_auto=False,
                                 follow_action="dbs")
        self.assertEqual(code, 0, output)
        self.assertIn("Daftar database: selesai", output)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        follow_ups = [finding for finding in loaded.findings
                      if finding.extra.get("follow_of")]
        self.assertEqual(len(follow_ups), 1)
        self.assertEqual([item["action"] for item in
                          sqlmap.history_for(self.outdir,
                                             self.parent.fingerprint())],
                         ["dbs"])

    def test_single_follow_query_still_requires_value(self):
        code, _output = self._run("dbs", follow_auto=False)
        self.assertEqual(code, 2)

    def test_follow_auto_rerun_replaces_same_findings(self):
        code, _output = self._run("auto")
        self.assertEqual(code, 0)
        first = report_writer.load_json(self.folder / "poc-report.json")
        self.assertEqual(len(first.findings), 9)
        code, _output = self._run("auto", follow_rows=2)
        self.assertEqual(code, 0)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        self.assertEqual(len(loaded.findings), 9)
        follow_ups = [finding for finding in loaded.findings
                      if finding.extra.get("follow_of")]
        self.assertEqual(len(follow_ups), 8)
        self.assertEqual(len({finding.fingerprint()
                              for finding in follow_ups}), 8)
        self.assertEqual(
            (self.folder / "poc-report.md").read_text("utf-8").count(
                "[follow-up]"), 8)
        html = (self.folder / "poc-report.html").read_text("utf-8")
        self.assertEqual(html.count('class="followup"'), 8)
        self.assertIn("--stop 2",
                      (self.outdir / "follow-dump.txt").read_text("utf-8"))
        history = sqlmap.history_for(self.outdir, self.parent.fingerprint())
        self.assertEqual(len(history), 16)

    def test_single_follow_rerun_replaces_finding(self):
        code, _output = self._run("dbs", follow_auto=False,
                                  follow_action="dbs")
        self.assertEqual(code, 0)
        code, _output = self._run("dbs", follow_auto=False,
                                  follow_action="dbs")
        self.assertEqual(code, 0)
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        follow_ups = [finding for finding in loaded.findings
                      if finding.extra.get("follow_of")]
        self.assertEqual(len(follow_ups), 1)
        history = sqlmap.history_for(self.outdir, self.parent.fingerprint())
        self.assertEqual(len(history), 2)

    def test_follow_up_merges_existing_duplicate_sqli_findings(self):
        boolean = PocFinding(
            title="Boolean SQL injection in 'id'", url=self.URL,
            param="id", plugin_id="poc.sqli",
            severity=Severity.CRITICAL, status=Status.CONFIRMED,
            evidence="boolean evidence")
        old = report_writer.load_json(self.folder / "poc-report.json")
        old.results.append(PocResult(
            plugin_id="poc.sqli", plugin_name="boolean",
            findings=[boolean]))
        report_writer.write_json(old, self.folder / "poc-report.json")
        code, output = self._run("dbs", follow_auto=False,
                                 follow_action="dbs")
        self.assertEqual(code, 0, output)
        fresh = report_writer.load_json(self.folder / "poc-report.json")
        roots = [finding for finding in fresh.findings
                 if not finding.extra.get("follow_of")]
        self.assertEqual(len(roots), 1)
        self.assertEqual(roots[0].plugin_id, "poc.sqlmap")
        self.assertIn("poc.sqli", roots[0].extra.get("merged_from", []))
        self.assertIn(boolean.fingerprint(), finding_fingerprints(roots[0]))
        self.assertIn("boolean evidence", roots[0].evidence)

    def test_follow_up_redacts_shared_reports_with_flag(self):
        before = os.environ.get("XHG_REPORT_REDACT")

        def restore():
            if before is None:
                os.environ.pop("XHG_REPORT_REDACT", None)
            else:
                os.environ["XHG_REPORT_REDACT"] = before

        self.addCleanup(restore)
        email = "admin@example.com"
        old = report_writer.load_json(self.folder / "poc-report.json")
        old.findings[0].evidence = (
            f"users.csv :: 1 | admin | {email} | "
            "$2b$12$abcdefghijklmnopqrstuvwx")
        report_writer.write_json(old, self.folder / "poc-report.json")
        code, output = self._run("dbs", follow_auto=False,
                                 follow_action="dbs",
                                 poc_redact_sensitive=True)
        self.assertEqual(code, 0, output)
        for name in ("poc-report.md", "poc-report.html",
                     "poc-report.sarif"):
            text = (self.folder / name).read_text("utf-8")
            self.assertNotIn(email, text, name)
            self.assertNotIn("$2b$12$", text, name)
            if name != "poc-report.sarif":
                self.assertIn("***", text, name)
        raw = (self.folder / "poc-report.json").read_text("utf-8")
        self.assertIn(email, raw)


class TargetRankTests(unittest.TestCase):
    def _endpoint(self, url, params):
        return Endpoint(url=url, params=list(params))

    def test_risky_param_names_come_first(self):
        endpoints = [
            self._endpoint("http://target/page?foo=1", ["foo"]),
            self._endpoint("http://target/search?q=hello", ["q"]),
            self._endpoint("http://target/item?id=7", ["name", "id"]),
        ]
        ranked = sqlmap.rank_targets(endpoints, limit=3)
        self.assertEqual([row["url"] for row in ranked], [
            "http://target/search?q=hello",
            "http://target/item?id=7",
            "http://target/page?foo=1"])
        self.assertEqual([row["params"] for row in ranked], [[], [], []])
        self.assertEqual(sqlmap.rank_targets(endpoints, limit=2),
                         ranked[:2])
        self.assertEqual(sqlmap.rank_targets(endpoints, limit=0), [])

    def test_prior_sqli_findings_rank_and_select_params(self):
        endpoints = [
            self._endpoint("http://target/page?foo=1", ["foo"]),
            self._endpoint("http://target/search?q=hello", ["q", "page"]),
            self._endpoint("http://target/item?id=7", ["id", "name"]),
            self._endpoint("http://target/other?id=9", ["id"]),
        ]
        findings = [
            PocFinding(title="Boolean SQL injection in 'q'",
                       url="http://target/search?q=hello", param="q",
                       plugin_id="poc.sqli", severity=Severity.CRITICAL,
                       status=Status.CONFIRMED),
            PocFinding(title="SQL error disclosed by parameter 'id'",
                       url="http://target/item?id=7'", param="id",
                       plugin_id="poc.sqli_error", severity=Severity.HIGH,
                       status=Status.CONFIRMED,
                       tags=["sqli", "error", "id"]),
            PocFinding(title="SQL error without param",
                       url="http://target/other?id=9",
                       plugin_id="poc.sqli_error", severity=Severity.HIGH,
                       status=Status.CONFIRMED,
                       tags=["sqli", "error", "id"]),
            PocFinding(title="Reflected XSS", url="http://target/other?id=9",
                       param="id", plugin_id="poc.xss"),
            PocFinding(title="SQLi no url", url="ftp://target/item?id=9",
                       param="id", plugin_id="poc.sqli"),
        ]
        self.assertEqual(sqlmap.sqli_hints(findings), [
            ("http://target/search?q=hello", "q"),
            ("http://target/item?id=7'", "id")])
        ranked = sqlmap.rank_targets(endpoints, findings=findings, limit=3)
        self.assertEqual([row["url"] for row in ranked], [
            "http://target/search?q=hello",
            "http://target/item?id=7",
            "http://target/other?id=9"])
        self.assertEqual(ranked[0]["params"], ["q"])
        self.assertEqual(ranked[1]["params"], ["id"])
        self.assertEqual(ranked[2]["params"], [])

    def test_chosen_endpoints_filter_with_fallback(self):
        endpoints = [
            self._endpoint("http://target/admin?id=1", ["id"]),
            self._endpoint("http://target/item?id=1", ["id"]),
            self._endpoint("http://target/page?foo=1", ["foo"]),
        ]
        ranked = sqlmap.rank_targets(endpoints,
                                     chosen_endpoints="/admin, /page")
        self.assertEqual([row["url"] for row in ranked], [
            "http://target/admin?id=1", "http://target/page?foo=1"])
        fallback = sqlmap.rank_targets(endpoints,
                                       chosen_endpoints="/missing")
        self.assertEqual(len(fallback), 3)

    def test_chosen_params_select_and_rank(self):
        endpoints = [
            self._endpoint("http://target/a?foo=1", ["foo"]),
            self._endpoint("http://target/b?q=1&id=2", ["id", "q"]),
        ]
        findings = [PocFinding(
            title="Boolean SQL injection in 'id'",
            url="http://target/b?q=1", param="id", plugin_id="poc.sqli",
            severity=Severity.CRITICAL, status=Status.CONFIRMED)]
        ranked = sqlmap.rank_targets(endpoints, findings=findings,
                                     chosen_params="q, foo")
        self.assertEqual(ranked[0], {"url": "http://target/b?q=1&id=2",
                                     "params": ["q", "id"]})
        self.assertEqual(ranked[1], {"url": "http://target/a?foo=1",
                                     "params": ["foo"]})

    def test_own_url_is_kept_and_ranked_by_query(self):
        own = "http://target/search?q=1&page=2"
        self.assertEqual(sqlmap.rank_targets([], own=own),
                         [{"url": own, "params": []}])
        endpoints = [self._endpoint("http://target/a?foo=1", ["foo"])]
        ranked = sqlmap.rank_targets(endpoints, own="http://target/own?q=1")
        self.assertEqual([row["url"] for row in ranked],
                         ["http://target/own?q=1",
                          "http://target/a?foo=1"])
        limited = sqlmap.rank_targets(endpoints,
                                      own="http://target/own?q=1", limit=1)
        self.assertEqual(limited, [{"url": "http://target/own?q=1",
                                    "params": []}])


class EngineHintTests(unittest.TestCase):
    def test_engine_publishes_findings_to_later_plugins(self):
        seen = []

        class First(PocPlugin):
            id = "poc.xss"
            name = "first"

            def run(self, ctx):
                ctx.emit(title="Boolean SQL injection in 'q'",
                         url="http://target/search?q=1", param="q",
                         plugin_id="poc.sqli", severity=Severity.CRITICAL,
                         status=Status.CONFIRMED)

        class Second(PocPlugin):
            id = "poc.sqlmap"
            name = "second"

            def run(self, ctx):
                seen.append(list(ctx.config.get("_findings") or []))

        class Registry:
            plugins = {"poc.xss": First(), "poc.sqlmap": Second()}

        engine = PocEngine(Registry())
        options = PocOptions(url="http://target/", rate=0, max_requests=5,
                             soft404=False, crawl=False,
                             plugin_ids=["poc.xss", "poc.sqlmap"])
        report = engine.run(options)
        self.assertEqual([result.plugin_id for result in report.results],
                         ["poc.xss", "poc.sqlmap"])
        self.assertEqual(len(seen), 1)
        self.assertEqual(len(seen[0]), 1)
        self.assertEqual(seen[0][0].plugin_id, "poc.sqli")
        self.assertEqual(seen[0][0].param, "q")

    def test_engine_run_merges_sqli_and_sqlmap_findings(self):
        class Boolean(PocPlugin):
            id = "poc.sqli"
            name = "boolean"

            def run(self, ctx):
                ctx.emit(title="Boolean SQL injection in 'id'",
                         url="http://target/item?id=1", param="id",
                         plugin_id="poc.sqli", severity=Severity.CRITICAL,
                         status=Status.CONFIRMED, evidence="bool",
                         curl="curl bool", request="GET bool",
                         response="200 bool", tags=["sqli"])

        class Delegated(PocPlugin):
            id = "poc.sqlmap"
            name = "sqlmap"

            def run(self, ctx):
                ctx.emit(title="sqlmap confirmed an injection",
                         url="http://target/item?id=1", param="id",
                         plugin_id="poc.sqlmap", severity=Severity.HIGH,
                         status=Status.CONFIRMED, evidence="sqlmap",
                         tags=["sqli", "sqlmap"],
                         extra={"sqlmap_url": "http://target/item?id=1"})

        class Registry:
            plugins = {"poc.sqli": Boolean(), "poc.sqlmap": Delegated()}

        logs = []
        engine = PocEngine(Registry())
        options = PocOptions(url="http://target/", rate=0, max_requests=5,
                             soft404=False, crawl=False,
                             plugin_ids=["poc.sqli", "poc.sqlmap"])
        report = engine.run(options, on_log=logs.append)
        self.assertEqual(len(report.findings), 1)
        kept = report.findings[0]
        self.assertEqual(kept.plugin_id, "poc.sqlmap")
        self.assertTrue(sqlmap.is_followable(kept))
        self.assertEqual(kept.severity, Severity.CRITICAL)
        self.assertEqual(kept.curl, "curl bool")
        self.assertIn("bool", kept.evidence)
        self.assertIn("sqlmap", kept.evidence)
        self.assertIn("poc.sqli", kept.description)
        self.assertTrue(any("merged 1 duplicate SQLi" in line
                            for line in logs), logs)


class TargetSelectionRunTests(FakeSqlmapCase):
    OWN = "http://target/search?q=hello"

    def _context(self, findings=None, endpoints=None):
        logs = []
        artifacts = self.root / "poc_out" / "target"
        config = {
            "url": self.OWN, "cookie": "",
            "headers": {"User-Agent": "TestAgent"},
            "artifacts_dir": str(artifacts),
            "_findings": list(findings or []),
        }
        if endpoints is not None:
            config["_endpoints"] = endpoints
        ctx = PocContext(target="http://target/", http=None, config=config,
                         artifacts_dir=artifacts, on_log=logs.append,
                         plugin_id="poc.sqlmap")
        return ctx, logs, artifacts

    def _run(self, ctx, mode="injectable", extra=None):
        log = self.root / "args.log"
        if log.exists():
            log.unlink()
        env = {"FAKE_SQLMAP_LOG": str(log),
               "XHG_SQLMAP_ENDPOINTS": "", "XHG_SQLMAP_PARAMS": ""}
        env.update(extra or {})
        with self.env(mode, **env):
            sqlmap.SqlmapRun().run(ctx)
        lines = log.read_text("utf-8").splitlines() if log.exists() else []
        return lines

    def test_prior_findings_and_risky_params_choose_targets(self):
        endpoints = [
            Endpoint(url="http://target/page?foo=1", params=["foo"]),
            Endpoint(url="http://target/item?id=7", params=["id", "name"]),
        ]
        prior = [
            make_finding(title="Boolean SQL injection in 'q'",
                         url="http://target/search?q=hello",
                         plugin="poc.sqli"),
            make_finding(title="SQL error disclosed by parameter 'id'",
                         url="http://target/item?id=7'",
                         plugin="poc.sqli_error"),
        ]
        prior[0].param = "q"
        prior[1].param = "id"
        ctx, logs, artifacts = self._context(prior, endpoints)
        lines = self._run(ctx)
        self.assertEqual(len(lines), 3, lines)
        self.assertIn("-u " + self.OWN, lines[0])
        self.assertIn(" -p q", lines[0])
        self.assertIn("-u http://target/item?id=7", lines[1])
        self.assertIn(" -p id", lines[1])
        self.assertIn("-u http://target/page?foo=1", lines[2])
        self.assertNotIn(" -p ", lines[2])
        tested = (artifacts / "sqlmap" / "targets.txt").read_text("utf-8")
        self.assertEqual([line.split()[1] for line in tested.splitlines()], [
            self.OWN, "http://target/item?id=7",
            "http://target/page?foo=1"])
        self.assertTrue(any("sqlmap: target" in line and "-p q" in line
                            for line in logs), logs)
        self.assertEqual(len(ctx.findings()), 3)

    def test_env_endpoint_and_param_choice(self):
        endpoints = [
            Endpoint(url="http://target/page?foo=1&bar=2",
                     params=["foo", "bar"]),
            Endpoint(url="http://target/item?id=7", params=["id", "name"]),
        ]
        ctx, logs, artifacts = self._context(None, endpoints)
        lines = self._run(ctx, extra={
            "XHG_SQLMAP_ENDPOINTS": "/page, /item",
            "XHG_SQLMAP_PARAMS": "bar, name"})
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("-u http://target/page?foo=1&bar=2", lines[0])
        self.assertIn(" -p bar", lines[0])
        self.assertNotIn("name", lines[0])
        self.assertIn("-u http://target/item?id=7", lines[1])
        self.assertIn(" -p name", lines[1])
        tested = (artifacts / "sqlmap" / "targets.txt").read_text("utf-8")
        self.assertNotIn(self.OWN, tested)


class SqliErrorParamTests(unittest.TestCase):
    def test_finding_carries_parameter_name(self):
        from poc.plugins.sqli_error import SqliError

        class Response:
            def __init__(self, url):
                self.url = url
                self.method = "GET"
                self.status = 200
                self.reason = "OK"
                self.headers = {}
                self.body = b""
                self.text = ("You have an error in your SQL syntax"
                             if "%27" in url or "'" in url else "ok")
                self.request_headers = {}
                self.request_body = b""
                self.error = ""
                self.blocked = False
                self.cached = False
                self.elapsed = 0.0

        class Http:
            def get(self, url):
                return Response(url)

        ctx = PocContext(
            target="http://target/item?id=1", http=Http(),
            config={"_soft404": None, "_endpoints": [
                Endpoint(url="http://target/item?id=1", params=["id"])]},
            plugin_id="poc.sqli_error")
        SqliError().run(ctx)
        findings = ctx.findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].param, "id")
        self.assertIn("error", findings[0].tags)


class PickerHelperTests(unittest.TestCase):
    def test_pick_choice(self):
        from poc import cli
        names = ["app", "mysql"]
        self.assertEqual(cli._pick_choice(names, "1"), "app")
        self.assertEqual(cli._pick_choice(names, "MYSQL"), "mysql")
        self.assertIsNone(cli._pick_choice(names, "3"))
        self.assertIsNone(cli._pick_choice(names, "0"))
        self.assertIsNone(cli._pick_choice(names, ""))
        self.assertIsNone(cli._pick_choice(names, "nope"))

    def test_pick_columns(self):
        from poc import cli
        names = ["id", "name", "email"]
        self.assertEqual(cli._pick_columns(names, ""), names)
        self.assertEqual(cli._pick_columns(names, "2, 2; 3"),
                         ["name", "email"])
        self.assertEqual(cli._pick_columns(names, "id, bogus"), ["id"])
        self.assertEqual(cli._pick_columns([], ""), [])


class PickerCliTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        super().setUp()
        self.folder = self.root / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.scope = self.root / "scope.txt"
        self.scope.write_text("target\n", "utf-8")
        self.parent = make_finding(extra={"sqlmap_url": self.URL,
                                          "sqlmap_out": str(self.outdir)})
        report = PocReport(target="http://target/",
                           artifacts_dir=str(self.folder))
        report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))
        report_writer.sync_reports(report, self.folder, exports=True)

    def _args(self, **kw):
        base = dict(poc=None, poc_out=str(self.folder), poc_follow="1",
                    follow_action="dbs", follow_value="", follow_where="",
                    follow_rows=4, follow_start=0, cookie="", header=[],
                    follow_auto=False, follow_pick=True,
                    poc_confirm_owned=True, scope=str(self.scope),
                    max_requests=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, mode, answers, **kw):
        from poc import cli
        side = answers if isinstance(answers, BaseException) else list(answers)
        buffer = StringIO()
        with self.env(mode):
            with mock.patch("builtins.input", side_effect=side):
                with redirect_stdout(buffer), redirect_stderr(buffer):
                    code = cli._poc_follow(self._args(**kw))
        return code, buffer.getvalue()

    def _history(self):
        return sqlmap.history_for(self.outdir, self.parent.fingerprint())

    def _follow_ups(self):
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        return [finding for finding in loaded.findings
                if finding.extra.get("follow_of")]

    def test_picker_chains_db_table_columns_and_dump(self):
        code, output = self._run("auto", ["1", "1", "2"],
                                 cookie="sid=topsecret")
        self.assertEqual(code, 0, output)
        self.assertIn("picker tindak lanjut: selesai", output)
        self.assertIn("Daftar database (2):", output)
        self.assertIn("Daftar tabel app (3):", output)
        self.assertIn("Daftar kolom app.users (2):", output)
        history = self._history()
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables", "columns", "dump"])
        self.assertEqual([item["value"] for item in history],
                         ["", "app", "app.users", "app.users:name"])
        self.assertTrue(all(item["ok"] for item in history))
        dump_log = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertIn("-C name", dump_log)
        self.assertIn("--stop 4", dump_log)
        self.assertNotIn("topsecret", dump_log)
        raw_history = (self.outdir / sqlmap.HISTORY_FILE).read_text("utf-8")
        self.assertNotIn("topsecret", raw_history)
        titles = [finding.title for finding in self._follow_ups()]
        self.assertEqual(titles, [
            "sqlmap follow-up: daftar database",
            "sqlmap follow-up: daftar tabel",
            "sqlmap follow-up: daftar kolom",
            "sqlmap follow-up: dumped rows (dump data)"])
        self.assertIn("reports   ->", output)

    def test_picker_empty_columns_dumps_all_with_default_rows(self):
        code, output = self._run("auto", ["app", "users", ""],
                                 follow_rows=0)
        self.assertEqual(code, 0, output)
        history = self._history()
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables", "columns", "dump"])
        self.assertEqual(history[-1]["value"], "app.users:id,name")
        dump_log = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertIn("-C id,name", dump_log)
        self.assertIn("--stop 25", dump_log)

    def test_picker_columns_by_name_and_number(self):
        code, output = self._run("auto", ["1", "Users", "name, name, 1"])
        self.assertEqual(code, 0, output)
        history = self._history()
        self.assertEqual([item["value"] for item in history],
                         ["", "app", "app.users", "app.users:name,id"])
        dump_log = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertIn("-C name,id", dump_log)

    def test_picker_cancel_at_table_prompt_keeps_finished_steps(self):
        code, output = self._run("auto", ["1", ""])
        self.assertEqual(code, 1)
        self.assertIn("picker tindak lanjut: dibatalkan", output)
        history = self._history()
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables"])
        titles = [finding.title for finding in self._follow_ups()]
        self.assertEqual(titles, ["sqlmap follow-up: daftar database",
                                  "sqlmap follow-up: daftar tabel"])
        self.assertFalse((self.outdir / "follow-dump.txt").exists())

    def test_picker_eof_cancels_after_dbs(self):
        code, output = self._run("auto", EOFError())
        self.assertEqual(code, 1)
        self.assertIn("picker tindak lanjut: dibatalkan", output)
        self.assertEqual([item["action"] for item in self._history()],
                         ["dbs"])

    def test_picker_and_auto_cannot_be_combined(self):
        code, output = self._run("auto", [], follow_auto=True)
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", output)
        self.assertEqual(self._history(), [])
        self.assertEqual(self._follow_ups(), [])


class FollowSessionCliTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        super().setUp()
        self.folder = self.root / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.scope = self.root / "scope.txt"
        self.scope.write_text("target\n", "utf-8")
        self.parent = make_finding(extra={"sqlmap_url": self.URL,
                                          "sqlmap_out": str(self.outdir)})
        report = PocReport(target="http://target/",
                           artifacts_dir=str(self.folder))
        report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))
        report_writer.sync_reports(report, self.folder, exports=True)

    def _args(self, **kw):
        base = dict(poc=None, poc_out=str(self.folder), poc_follow="1",
                    follow_action="dbs", follow_value="", follow_where="",
                    follow_rows=4, follow_start=0, cookie="", header=[],
                    follow_auto=False, follow_pick=False, follow_all=False,
                    follow_session=True, poc_redact_sensitive=False,
                    poc_confirm_owned=True, scope=str(self.scope),
                    max_requests=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, mode, answers, **kw):
        from poc import cli
        buffer = StringIO()
        with self.env(mode):
            with mock.patch("builtins.input", side_effect=list(answers)):
                with redirect_stdout(buffer), redirect_stderr(buffer):
                    code = cli._poc_follow(self._args(**kw))
        return code, buffer.getvalue()

    def _history(self):
        return sqlmap.history_for(self.outdir, self.parent.fingerprint())

    def _follow_ups(self):
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        return [finding for finding in loaded.findings
                if finding.extra.get("follow_of")]

    def test_session_runs_several_actions_and_saves_each_step(self):
        answers = ["dbs", "tables", "app", "columns", "app.users",
                   "dump", "app.users:id,name", "query", "",
                   "bogus", "query", "SELECT 1", ""]
        code, output = self._run("auto", answers, cookie="sid=topsecret")
        self.assertEqual(code, 0, output)
        self.assertIn("Sesi follow-up:", output)
        self.assertIn("SQL wajib diisi", output)
        self.assertIn("aksi tidak dikenal: bogus", output)
        self.assertIn("Daftar database: selesai", output)
        self.assertIn("Daftar tabel: selesai", output)
        self.assertIn("Daftar kolom: selesai", output)
        self.assertIn("Dump data: selesai", output)
        self.assertIn("SQL query: selesai", output)
        self.assertIn("sesi tindak lanjut: selesai", output)
        history = self._history()
        self.assertEqual([item["action"] for item in history],
                         ["dbs", "tables", "columns", "dump", "query"])
        self.assertEqual([item["value"] for item in history],
                         ["", "app", "app.users", "app.users:id,name",
                          "SELECT 1"])
        self.assertTrue(all(item["ok"] for item in history))
        titles = [finding.title for finding in self._follow_ups()]
        self.assertEqual(len(titles), 5)
        self.assertIn("sqlmap follow-up: dumped rows (dump data)", titles)
        self.assertIn("sqlmap follow-up: dumped rows (sql query)", titles)
        history_text = (self.outdir / sqlmap.HISTORY_FILE).read_text("utf-8")
        self.assertNotIn("topsecret", history_text)
        self.assertIn("--cookie ***", history_text)
        dump_log = (self.outdir / "follow-dump.txt").read_text("utf-8")
        self.assertIn("-C id,name", dump_log)

    def test_session_keeps_running_after_empty_required_value(self):
        code, output = self._run(
            "dump", ["query", "", "columns", "", "dump", "", "q"],
            follow_rows=2)
        self.assertEqual(code, 0, output)
        self.assertIn("SQL wajib diisi", output)
        self.assertIn("database.tabel wajib diisi", output)
        self.assertIn("Dump data: selesai", output)
        history = self._history()
        self.assertEqual([item["action"] for item in history], ["dump"])
        self.assertEqual(history[0]["value"], "")

    def test_session_stops_when_stop_event_is_set(self):
        from poc import cli
        cancel = threading.Event()
        cancel.set()
        result = cli._follow_session(
            sqlmap, self.URL, str(self.outdir), "", {}, self._args(),
            lambda message: None, ask=lambda prompt: "dbs", cancel=cancel)
        self.assertFalse(result["ok"])
        self.assertTrue(result["cancelled"])
        self.assertEqual(result["steps"], [])

    def test_session_and_auto_cannot_be_combined(self):
        code, output = self._run("auto", [], follow_auto=True)
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", output)
        self.assertEqual(self._history(), [])

    def test_session_and_pick_cannot_be_combined(self):
        code, output = self._run("auto", [], follow_pick=True)
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", output)


class FollowBatchCliTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def setUp(self):
        super().setUp()
        self.folder = self.root / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.scope = self.root / "scope.txt"
        self.scope.write_text("target\n", "utf-8")
        self.parents = []
        for url in ("http://target/item?id=1",
                    "http://target/search?q=hello",
                    "http://target/user?name=alice"):
            self.parents.append(make_finding(
                url=url,
                extra={"sqlmap_url": url, "sqlmap_out": str(self.outdir)}))
        report = PocReport(target="http://target/",
                           artifacts_dir=str(self.folder))
        report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=list(self.parents)))
        report_writer.sync_reports(report, self.folder, exports=True)

    def _args(self, **kw):
        base = dict(poc=None, poc_out=str(self.folder), poc_follow=None,
                    follow_action="dbs", follow_value="", follow_where="",
                    follow_rows=4, follow_start=0, cookie="", header=[],
                    follow_auto=False, follow_pick=False, follow_all=True,
                    follow_session=False, poc_redact_sensitive=False,
                    poc_confirm_owned=True, scope=str(self.scope),
                    max_requests=None)
        base.update(kw)
        return SimpleNamespace(**base)

    def _run(self, mode, **kw):
        from poc import cli
        buffer = StringIO()
        with self.env(mode):
            with redirect_stdout(buffer), redirect_stderr(buffer):
                code = cli._poc_follow(self._args(**kw))
        return code, buffer.getvalue()

    def _follow_ups(self):
        loaded = report_writer.load_json(self.folder / "poc-report.json")
        return [finding for finding in loaded.findings
                if finding.extra.get("follow_of")]

    def test_follow_all_runs_every_followable_endpoint(self):
        code, output = self._run("dbs")
        self.assertEqual(code, 0, output)
        self.assertIn("antrean: selesai (3/3 endpoint)", output)
        self.assertEqual(output.count("=== antrean "), 3)
        for index, parent in enumerate(self.parents, 1):
            self.assertIn(f"antrean {index}/3: {parent.fingerprint()} "
                          f"{parent.url}", output)
            history = sqlmap.history_for(self.outdir, parent.fingerprint())
            self.assertEqual([item["action"] for item in history], ["dbs"])
        follow_ups = self._follow_ups()
        self.assertEqual(len(follow_ups), 3)
        self.assertEqual({item.extra["follow_of"] for item in follow_ups},
                         {parent.fingerprint() for parent in self.parents})
        self.assertTrue((self.folder / "poc-report.md").is_file())

    def test_follow_all_with_auto_runs_chain_per_endpoint(self):
        code, output = self._run("auto", follow_auto=True, follow_rows=2)
        self.assertEqual(code, 0, output)
        self.assertIn("antrean: selesai (3/3 endpoint)", output)
        follow_ups = self._follow_ups()
        self.assertEqual(len(follow_ups), 24)
        self.assertEqual({item.extra["follow_of"] for item in follow_ups},
                         {parent.fingerprint() for parent in self.parents})
        for parent in self.parents:
            history = sqlmap.history_for(self.outdir, parent.fingerprint())
            self.assertEqual(len(history), 8)
            self.assertEqual(history[0]["action"], "dbs")
            self.assertEqual(history[-1]["action"], "dump")

    def test_follow_all_shared_cancel_stops_queue(self):
        from poc import cli
        calls = []
        events = []

        def fake_follow(url, action, value="", **kw):
            cancel = kw.get("cancel")
            calls.append(url)
            events.append(cancel)
            if len(calls) == 2:
                cancel.set()
                return {"ok": False, "error": "dibatalkan",
                        "cancelled": True, "timed_out": False, "rows": [],
                        "lists": [], "file": "", "command": [],
                        "output": "",
                        "label": sqlmap.FOLLOW_ACTIONS.get(action, action),
                        "value": value}
            return {"ok": True, "error": "", "cancelled": False,
                    "timed_out": False, "rows": [], "lists": ["app"],
                    "file": "", "command": [], "output": "",
                    "label": sqlmap.FOLLOW_ACTIONS.get(action, action),
                    "value": value}

        buffer = StringIO()
        with mock.patch.object(sqlmap, "follow_up", side_effect=fake_follow):
            with redirect_stdout(buffer), redirect_stderr(buffer):
                code = cli._poc_follow(self._args())
        output = buffer.getvalue()
        self.assertEqual(code, 1, output)
        self.assertEqual(calls, [self.parents[0].url, self.parents[1].url])
        self.assertEqual(len({id(event) for event in events}), 1)
        self.assertIn("antrean: dibatalkan (1/3 endpoint)", output)
        self.assertIn("2 endpoint tidak dijalankan", output)
        self.assertEqual(len(self._follow_ups()), 1)

    def test_follow_all_empty_queue_is_ok(self):
        from poc import cli
        empty = self.root / "poc_out" / "empty"
        empty.mkdir(parents=True)
        report_writer.sync_reports(PocReport(target="http://target/"), empty)
        buffer = StringIO()
        with redirect_stdout(buffer), redirect_stderr(buffer):
            code = cli._poc_follow(self._args(poc_out=str(empty)))
        self.assertEqual(code, 0)
        self.assertIn("antrean kosong", buffer.getvalue())

    def test_follow_all_and_session_cannot_be_combined(self):
        code, output = self._run("dbs", follow_session=True)
        self.assertEqual(code, 2)
        self.assertIn("cannot be combined", output)


class FollowStopTests(unittest.TestCase):
    def test_stop_handler_sets_shared_event(self):
        from poc import cli
        cancel = threading.Event()
        handler = cli._make_stop_handler(cancel)
        with redirect_stderr(StringIO()):
            handler(signal.SIGINT, None)
        self.assertTrue(cancel.is_set())

    def test_stop_context_installs_and_restores_sigint(self):
        from poc import cli
        cancel = threading.Event()
        previous = signal.getsignal(signal.SIGINT)
        with cli._stop_on_sigint(cancel):
            current = signal.getsignal(signal.SIGINT)
            self.assertIsNot(current, previous)
            with redirect_stderr(StringIO()):
                current(signal.SIGINT, None)
            self.assertTrue(cancel.is_set())
        self.assertIs(signal.getsignal(signal.SIGINT), previous)


class FollowCliFlagTests(unittest.TestCase):
    def test_parser_recognizes_session_and_all_flags(self):
        import argparse
        from poc import cli
        parser = argparse.ArgumentParser()
        cli.add_arguments(parser)
        parsed = parser.parse_args(["--poc-out", "out", "--follow-all"])
        self.assertTrue(parsed.follow_all)
        self.assertFalse(parsed.follow_session)
        parsed = parser.parse_args(["--poc-follow", "1", "--follow-session"])
        self.assertTrue(parsed.follow_session)
        self.assertFalse(parsed.follow_all)

    def test_follow_all_dispatches_without_poc_follow(self):
        from poc import cli
        args = SimpleNamespace(list_poc=False, poc_follow=None, follow_all=True,
                               poc_confirm_owned=True)
        with mock.patch.object(cli, "_poc_follow", return_value=0) as called:
            code = cli.cmd_poc(args)
        self.assertEqual(code, 0)
        called.assert_called_once_with(args)


class _FakeVar:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


class _FakeWidget:
    def __init__(self):
        self.state = "disabled"

    def cget(self, key):
        return self.state

    def config(self, **kw):
        if "state" in kw:
            self.state = kw["state"]


class _FakeText:
    def __init__(self):
        self.lines = []

    def insert(self, *args):
        self.lines.append(args[-1])

    def see(self, *args):
        pass


class _FakeCombo:
    def __init__(self):
        self.values = []

    def config(self, **kw):
        if "values" in kw:
            self.values = list(kw["values"])


class _FakeTree:
    def __init__(self):
        self.rows = {}
        self._seq = 0

    def selection(self):
        return ()

    def get_children(self):
        return tuple(self.rows.keys())

    def insert(self, parent, index, **kw):
        self._seq += 1
        iid = "row%d" % self._seq
        self.rows[iid] = kw
        return iid

    def delete(self, *iids):
        for iid in iids:
            self.rows.pop(iid, None)


class WafOptionTests(unittest.TestCase):
    BASE_ENV = {
        "XHG_SQLMAP_TECHNIQUE": "BEU",
        "XHG_SQLMAP_LEVEL": "2",
        "XHG_SQLMAP_RISK": "2",
        "XHG_SQLMAP_TAMPER": "",
        "XHG_SQLMAP_RANDOM_AGENT": "",
        "XHG_SQLMAP_DBMS": "",
    }

    def _env(self, **extra):
        values = dict(self.BASE_ENV)
        values.update(extra)
        return mock.patch.dict(os.environ, values)

    def test_base_args_adds_tamper_dbms_and_random_agent(self):
        headers = {"User-Agent": "MyUA", "X-Test": "1"}
        with self._env(
                XHG_SQLMAP_TAMPER="space2comment, between; space2comment",
                XHG_SQLMAP_DBMS="  mysql  ",
                XHG_SQLMAP_RANDOM_AGENT="1"):
            command = sqlmap._base_args("http://target/item?id=1",
                                        Path("out"), cookie="sid=abc",
                                        headers=headers)
            follow = sqlmap.follow_command(
                ["python", "sqlmap.py"], "http://target/item?id=1", "dbs",
                outdir=Path("out"))
        self.assertEqual(command[command.index("--tamper") + 1],
                         "space2comment,between")
        self.assertEqual(command[command.index("--dbms") + 1], "mysql")
        self.assertIn("--random-agent", command)
        self.assertNotIn("--user-agent", command)
        self.assertEqual(command[command.index("--cookie") + 1], "sid=abc")
        self.assertIn("--tamper", follow)
        self.assertIn("--dbms", follow)
        self.assertIn("--random-agent", follow)

    def test_base_args_omits_waf_flags_when_empty(self):
        headers = {"User-Agent": "MyUA"}
        for value in ("0", "false", "no", "off", ""):
            with self._env(XHG_SQLMAP_RANDOM_AGENT=value):
                command = sqlmap._base_args("http://target/item?id=1",
                                            Path("out"), headers=headers)
            self.assertNotIn("--tamper", command)
            self.assertNotIn("--dbms", command)
            self.assertNotIn("--random-agent", command)
            self.assertEqual(command[command.index("--user-agent") + 1],
                             "MyUA")

    def test_random_agent_accepts_truthy_values(self):
        for value in ("1", "true", "YES", "on"):
            with self._env(XHG_SQLMAP_RANDOM_AGENT=value):
                self.assertTrue(sqlmap._flag_on("XHG_SQLMAP_RANDOM_AGENT"))
                command = sqlmap._base_args(
                    "http://target/item?id=1", Path("out"),
                    headers={"User-Agent": "MyUA"})
            self.assertIn("--random-agent", command)
            self.assertNotIn("--user-agent", command)

    def test_tamper_and_dbms_cleanup(self):
        with self._env(XHG_SQLMAP_TAMPER=",, space2hash  ;between,, ",
                       XHG_SQLMAP_DBMS="Microsoft   SQL Server"):
            self.assertEqual(sqlmap._tamper_scripts(),
                             ["space2hash", "between"])
            self.assertEqual(sqlmap._dbms_name(), "Microsoft SQL Server")
        with self._env(XHG_SQLMAP_TAMPER="   ", XHG_SQLMAP_DBMS="  "):
            self.assertEqual(sqlmap._tamper_scripts(), [])
            self.assertEqual(sqlmap._dbms_name(), "")


class WafRunTests(FakeSqlmapCase):
    URL = "http://target/item?id=1"

    def _env(self, mode, **extra):
        values = {"XHG_SQLMAP_TECHNIQUE": "BEU", "XHG_SQLMAP_LEVEL": "2",
                  "XHG_SQLMAP_RISK": "2", "XHG_SQLMAP_TAMPER": "",
                  "XHG_SQLMAP_RANDOM_AGENT": "", "XHG_SQLMAP_DBMS": "",
                  "XHG_SQLMAP_ENDPOINTS": "", "XHG_SQLMAP_PARAMS": ""}
        values.update(extra)
        return self.env(mode, **values)

    def test_main_run_and_saved_command_use_waf_options(self):
        logs = []
        artifacts = self.root / "poc_out" / "target"
        config = {
            "url": self.URL, "cookie": "sid=topsecret",
            "headers": {"User-Agent": "SessionUA"},
            "artifacts_dir": str(artifacts),
            "sqlmap_out": str(artifacts / "sqlmap"),
        }
        ctx = PocContext(target="http://target/", http=None, config=config,
                         artifacts_dir=artifacts, on_log=logs.append,
                         plugin_id="poc.sqlmap")
        log = self.root / "args.log"
        with self._env("injectable", FAKE_SQLMAP_LOG=str(log),
                       XHG_SQLMAP_TAMPER="space2comment,between",
                       XHG_SQLMAP_DBMS="mysql",
                       XHG_SQLMAP_RANDOM_AGENT="1"):
            sqlmap.SqlmapRun().run(ctx)
        line = log.read_text("utf-8").splitlines()[0]
        self.assertIn("--tamper space2comment,between", line)
        self.assertIn("--dbms mysql", line)
        self.assertIn("--random-agent", line)
        self.assertNotIn("--user-agent", line)
        saved = (artifacts / "sqlmap" / "sqlmap.txt").read_text("utf-8")
        self.assertIn("--tamper space2comment,between", saved)
        self.assertIn("--dbms mysql", saved)
        self.assertIn("--random-agent", saved)
        self.assertNotIn("topsecret", saved)

    def test_follow_up_uses_waf_options_and_redacts_cookie(self):
        with self._env("dbs", XHG_SQLMAP_TAMPER="space2comment",
                       XHG_SQLMAP_DBMS="postgresql",
                       XHG_SQLMAP_RANDOM_AGENT="true"):
            result = sqlmap.follow_up(self.URL, "dbs", cookie="sid=topsecret",
                                      headers={"User-Agent": "SessionUA"},
                                      outdir=self.outdir)
        self.assertTrue(result["ok"], result.get("error"))
        command = result["command"]
        self.assertEqual(command[command.index("--tamper") + 1],
                         "space2comment")
        self.assertEqual(command[command.index("--dbms") + 1], "postgresql")
        self.assertIn("--random-agent", command)
        self.assertNotIn("--user-agent", command)
        saved = (self.outdir / "follow-dbs.txt").read_text("utf-8")
        self.assertIn("--tamper space2comment", saved)
        self.assertIn("--dbms postgresql", saved)
        self.assertIn("--random-agent", saved)
        self.assertNotIn("SessionUA", saved)
        self.assertNotIn("topsecret", saved)
        sqlmap.append_history(self.outdir, "fp", "dbs", "", result)
        history = sqlmap.history_for(self.outdir, "fp")[0]["command"]
        self.assertIn("--tamper space2comment", history)
        self.assertIn("--dbms postgresql", history)


class CliWafArgTests(unittest.TestCase):
    NAMES = ("XHG_SQLMAP_TECHNIQUE", "XHG_SQLMAP_LEVEL",
             "XHG_SQLMAP_RISK", "XHG_SQLMAP_TAMPER",
             "XHG_SQLMAP_RANDOM_AGENT", "XHG_SQLMAP_DBMS",
             "XHG_SQLMAP_ENDPOINTS", "XHG_SQLMAP_PARAMS")

    def _save_env(self):
        before = {name: os.environ.get(name) for name in self.NAMES}

        def restore():
            for name, value in before.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

        self.addCleanup(restore)

    def test_parser_recognizes_waf_flags(self):
        import argparse
        from poc import cli
        parser = argparse.ArgumentParser()
        cli.add_arguments(parser)
        parsed = parser.parse_args(["--sqlmap-tamper", "space2comment",
                                    "--sqlmap-random-agent",
                                    "--sqlmap-dbms", "mysql"])
        self.assertEqual(parsed.sqlmap_tamper, "space2comment")
        self.assertTrue(parsed.sqlmap_random_agent)
        self.assertEqual(parsed.sqlmap_dbms, "mysql")

    def test_apply_sqlmap_env_sets_waf_values(self):
        from poc import cli
        self._save_env()
        args = SimpleNamespace(
            sqlmap_technique="BEUQ", sqlmap_level=3, sqlmap_risk=2,
            sqlmap_tamper="space2comment,between",
            sqlmap_random_agent=True, sqlmap_dbms="mysql",
            sqlmap_endpoints="/item", sqlmap_params="id")
        cli._apply_sqlmap_env(args)
        self.assertEqual(os.environ["XHG_SQLMAP_TECHNIQUE"], "BEUQ")
        self.assertEqual(os.environ["XHG_SQLMAP_LEVEL"], "3")
        self.assertEqual(os.environ["XHG_SQLMAP_RISK"], "2")
        self.assertEqual(os.environ["XHG_SQLMAP_TAMPER"],
                         "space2comment,between")
        self.assertEqual(os.environ["XHG_SQLMAP_RANDOM_AGENT"], "1")
        self.assertEqual(os.environ["XHG_SQLMAP_DBMS"], "mysql")
        self.assertEqual(os.environ["XHG_SQLMAP_ENDPOINTS"], "/item")
        self.assertEqual(os.environ["XHG_SQLMAP_PARAMS"], "id")

    def test_apply_sqlmap_env_leaves_empty_flags_alone(self):
        from poc import cli
        self._save_env()
        with mock.patch.dict(os.environ, {
                "XHG_SQLMAP_TAMPER": "between",
                "XHG_SQLMAP_RANDOM_AGENT": "",
                "XHG_SQLMAP_DBMS": ""}):
            cli._apply_sqlmap_env(SimpleNamespace())
            self.assertEqual(os.environ["XHG_SQLMAP_TAMPER"], "between")
            self.assertEqual(os.environ["XHG_SQLMAP_RANDOM_AGENT"], "")
            self.assertEqual(os.environ["XHG_SQLMAP_DBMS"], "")


class CliRedactArgTests(unittest.TestCase):
    def setUp(self):
        self.before = os.environ.get("XHG_REPORT_REDACT")

        def restore():
            if self.before is None:
                os.environ.pop("XHG_REPORT_REDACT", None)
            else:
                os.environ["XHG_REPORT_REDACT"] = self.before

        self.addCleanup(restore)

    def test_parser_recognizes_redact_flag(self):
        import argparse
        from poc import cli
        parser = argparse.ArgumentParser()
        cli.add_arguments(parser)
        self.assertFalse(parser.parse_args([]).poc_redact_sensitive)
        parsed = parser.parse_args(["--poc-redact-sensitive"])
        self.assertTrue(parsed.poc_redact_sensitive)

    def test_apply_report_env_sets_and_leaves_alone(self):
        from poc import cli
        os.environ.pop("XHG_REPORT_REDACT", None)
        cli._apply_report_env(SimpleNamespace())
        self.assertNotIn("XHG_REPORT_REDACT", os.environ)
        cli._apply_report_env(SimpleNamespace(poc_redact_sensitive=True))
        self.assertEqual(os.environ["XHG_REPORT_REDACT"], "1")


class SqliMergeTests(unittest.TestCase):
    URL = "http://target/item?id=1"

    def _boolean(self, **kw):
        base = dict(title="Boolean SQL injection in 'id'", url=self.URL,
                    param="id", plugin_id="poc.sqli",
                    severity=Severity.CRITICAL, status=Status.CONFIRMED,
                    evidence="boolean evidence", curl="curl boolean",
                    request="GET boolean", response="HTTP 200 boolean",
                    description="Boolean differential confirmed.",
                    artifacts=["target/poc.sqli/item-sqli.sh"],
                    tags=["sqli", "differential"])
        base.update(kw)
        return PocFinding(**base)

    def _error(self, **kw):
        base = dict(title="SQL error disclosed by parameter 'id'",
                    url="http://target/item?id=1'", param="id",
                    plugin_id="poc.sqli_error", severity=Severity.HIGH,
                    status=Status.CONFIRMED, evidence="error evidence",
                    tags=["sqli", "error"])
        base.update(kw)
        return PocFinding(**base)

    def _sqlmap(self, **kw):
        base = dict(title="sqlmap confirmed an injection", url=self.URL,
                    param="id", plugin_id="poc.sqlmap",
                    severity=Severity.HIGH, status=Status.CONFIRMED,
                    evidence="sqlmap evidence", curl="curl sqlmap",
                    request="GET sqlmap", response="",
                    description="sqlmap confirmed.",
                    artifacts=["target/sqlmap/targets.txt"],
                    tags=["sqli", "sqlmap"],
                    extra={"sqlmap_url": self.URL,
                           "sqlmap_out": "/tmp/sqlmap"})
        base.update(kw)
        return PocFinding(**base)

    def _report(self, *results):
        report = PocReport(target="http://target/")
        for plugin, findings in results:
            report.results.append(PocResult(
                plugin_id=plugin, plugin_name=plugin, findings=list(findings)))
        return report

    def test_merges_boolean_error_and_sqlmap_into_one_followable_finding(self):
        boolean = self._boolean()
        error = self._error()
        confirmed = self._sqlmap()
        report = self._report(("poc.sqli", [boolean]),
                              ("poc.sqli_error", [error]),
                              ("poc.sqlmap", [confirmed]))
        removed = sqlmap.merge_sqli_findings(report)
        self.assertEqual(removed, 2)
        self.assertEqual(report.findings, [confirmed])
        self.assertEqual(confirmed.plugin_id, "poc.sqlmap")
        self.assertTrue(sqlmap.is_followable(confirmed))
        self.assertEqual(confirmed.severity, Severity.CRITICAL)
        self.assertEqual(confirmed.param, "id")
        self.assertIn("boolean evidence", confirmed.evidence)
        self.assertIn("error evidence", confirmed.evidence)
        self.assertIn("sqlmap evidence", confirmed.evidence)
        self.assertEqual(confirmed.curl, "curl boolean")
        self.assertEqual(confirmed.request, "GET boolean")
        self.assertEqual(confirmed.response, "HTTP 200 boolean")
        self.assertIn("target/poc.sqli/item-sqli.sh", confirmed.artifacts)
        self.assertIn("target/sqlmap/targets.txt", confirmed.artifacts)
        for tag in ("sqli", "differential", "error", "sqlmap"):
            self.assertIn(tag, confirmed.tags)
        self.assertEqual(confirmed.extra["sqlmap_url"], self.URL)
        self.assertEqual(confirmed.extra["sqlmap_out"], "/tmp/sqlmap")
        self.assertEqual(confirmed.extra["merged_from"],
                         ["poc.sqli", "poc.sqli_error"])
        self.assertEqual(finding_fingerprints(confirmed),
                         {confirmed.fingerprint(),
                          boolean.fingerprint(), error.fingerprint()})
        self.assertIn("poc.sqli", confirmed.description)
        self.assertIn("poc.sqli_error", confirmed.description)
        self.assertEqual(report.results[0].findings, [])
        self.assertEqual(report.results[1].findings, [])
        self.assertEqual(report.results[2].findings, [confirmed])

    def test_different_param_or_url_is_not_merged(self):
        boolean = self._boolean()
        other_param = self._sqlmap(param="name")
        other_url = self._sqlmap(url="http://target/other?id=1")
        report = self._report(("poc.sqli", [boolean]),
                              ("poc.sqlmap", [other_param, other_url]))
        self.assertEqual(sqlmap.merge_sqli_findings(report), 0)
        self.assertEqual(len(report.findings), 3)

    def test_sqli_dump_and_oob_findings_merge_with_sqlmap(self):
        dump = PocFinding(
            title="SQL injection in 'id' extracts database content",
            url="http://target/item?id=NULL", param="id",
            plugin_id="poc.sqli_dump", severity=Severity.CRITICAL,
            status=Status.CONFIRMED, evidence="dump evidence",
            tags=["sqli", "union", "extraction"])
        oob = PocFinding(
            title="SQL injection confirmed in 'id' (MySQL LOAD_FILE)",
            url="http://target/item?id=%27%20AND%20LOAD_FILE", param="id",
            plugin_id="poc.sqli_oob", severity=Severity.CRITICAL,
            status=Status.CONFIRMED, evidence="oob evidence",
            tags=["sqli", "oob"])
        confirmed = self._sqlmap()
        report = self._report(("poc.sqli_dump", [dump]),
                              ("poc.sqli_oob", [oob]),
                              ("poc.sqlmap", [confirmed]))
        self.assertEqual(sqlmap.merge_sqli_findings(report), 2)
        self.assertEqual(report.findings, [confirmed])
        self.assertEqual(confirmed.severity, Severity.CRITICAL)
        self.assertEqual(confirmed.extra["merged_from"],
                         ["poc.sqli_dump", "poc.sqli_oob"])

    def test_sqlmap_clean_info_findings_stay_separate(self):
        boolean = self._boolean()
        info = PocFinding(
            title="sqlmap found no injection on the crawled endpoints",
            url=self.URL, param="id", plugin_id="poc.sqlmap",
            severity=Severity.INFO, status=Status.OBSERVED,
            evidence="clean", tags=["sqli", "sqlmap", "tested"])
        report = self._report(("poc.sqli", [boolean]),
                              ("poc.sqlmap", [info]))
        self.assertEqual(sqlmap.merge_sqli_findings(report), 0)
        self.assertEqual(len(report.findings), 2)

    def test_follow_up_children_are_not_merged(self):
        parent = self._sqlmap()
        child_a = sqlmap.make_follow_finding(parent, "dbs", {
            "ok": True, "output": "", "rows": [], "lists": ["app"],
            "label": "Daftar database", "value": "", "file": "",
            "command": []})
        child_b = sqlmap.make_follow_finding(parent, "tables", {
            "ok": True, "output": "", "rows": [], "lists": ["users"],
            "label": "Daftar tabel", "value": "app", "file": "",
            "command": []})
        report = self._report(("poc.sqlmap", [parent, child_a, child_b]),
                              ("poc.sqli", [self._boolean()]))
        self.assertEqual(sqlmap.merge_sqli_findings(report), 1)
        self.assertEqual(len(report.findings), 3)
        self.assertIn(child_a, report.findings)
        self.assertIn(child_b, report.findings)

    def test_merged_aliases_stay_known_for_retest_and_baseline(self):
        from core import baseline
        from poc import retest
        boolean = self._boolean()
        confirmed = self._sqlmap()
        report = self._report(("poc.sqli", [boolean]),
                              ("poc.sqlmap", [confirmed]))
        sqlmap.merge_sqli_findings(report)
        known = {boolean.fingerprint()}
        details = {boolean.fingerprint(): baseline.item_from_finding(boolean)}
        retest.apply(report, known, details,
                     modules=["poc.sqli", "poc.sqlmap"])
        self.assertEqual(confirmed.retest, retest.RETEST_EXISTING)
        self.assertEqual(report.resolved, [])
        self.assertEqual(baseline.new_only([confirmed], known), [])
        merged = baseline.merge(known, [confirmed])
        self.assertIn(confirmed.fingerprint(), merged)
        self.assertIn(boolean.fingerprint(), merged)
        self.assertEqual(baseline.stale({boolean.fingerprint(), "gone"},
                                        [confirmed]), {"gone"})

    def test_vulnerable_params_parsing(self):
        self.assertEqual(sqlmap._vulnerable_params(
            "[INFO] GET parameter 'id' is vulnerable", []), ["id"])
        self.assertEqual(sqlmap._vulnerable_params(
            "Parameter: q (GET)\nParameter: id (GET)", []), ["q", "id"])
        self.assertEqual(sqlmap._vulnerable_params("no hints", ["name"]),
                         ["name"])
        self.assertEqual(sqlmap._vulnerable_params("", None), [])


class UiPickerTests(unittest.TestCase):
    URL = "http://target/item?id=1"

    @classmethod
    def setUpClass(cls):
        import importlib.util
        import types

        tk = types.ModuleType("tkinter")
        tk.StringVar = _FakeVar
        tk.BooleanVar = _FakeVar
        tk.Toplevel = object
        tk.PhotoImage = object
        ttk = types.ModuleType("tkinter.ttk")
        filedialog = types.ModuleType("tkinter.filedialog")
        messagebox = types.ModuleType("tkinter.messagebox")
        messagebox.showinfo = lambda *a, **k: None
        messagebox.showerror = lambda *a, **k: None
        messagebox.askokcancel = lambda *a, **k: True
        tk.ttk = ttk
        tk.filedialog = filedialog
        tk.messagebox = messagebox
        fake = {"tkinter": tk, "tkinter.ttk": ttk,
                "tkinter.filedialog": filedialog,
                "tkinter.messagebox": messagebox}
        with mock.patch.dict(sys.modules, fake):
            spec = importlib.util.spec_from_file_location(
                "poc_ext_under_test", BASE / "ui" / "poc_ext.py")
            cls.module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.module)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name) / "poc_out" / "target"
        self.outdir = self.folder / "sqlmap"
        self.outdir.mkdir(parents=True)
        self.scope = Path(self.tmp.name) / "scope.txt"
        self.scope.write_text("target\n", "utf-8")
        self.parent = make_finding(extra={"sqlmap_url": self.URL,
                                          "sqlmap_out": str(self.outdir)})
        self.report = PocReport(target="http://target/",
                                artifacts_dir=str(self.folder))
        self.report.results.append(PocResult(
            plugin_id="poc.sqlmap", plugin_name="sqlmap (delegated)",
            findings=[self.parent]))
        self.ext = self._ext()

    def _ext(self):
        mod = self.module
        ext = object.__new__(mod.PocExt)
        ext._dbg = lambda text: None
        ext.artifacts_dir = self.folder
        ext.report = self.report
        ext.detail = _FakeText()
        ext.var_status = _FakeVar("")
        ext.var_follow_pick = _FakeVar("")
        ext.var_follow_value = _FakeVar("")
        ext.var_follow = _FakeVar("Dump data")
        ext.var_follow_where = _FakeVar("")
        ext.var_follow_rows = _FakeVar("5")
        ext.var_follow_start = _FakeVar("")
        ext.var_sqlmap = _FakeVar("")
        ext.var_sqlmap_timeout = _FakeVar("600")
        ext.var_sqlmap_technique = _FakeVar("BEU")
        ext.var_sqlmap_level = _FakeVar("2")
        ext.var_sqlmap_risk = _FakeVar("2")
        ext.var_sqlmap_tamper = _FakeVar("")
        ext.var_sqlmap_dbms = _FakeVar("")
        ext.var_sqlmap_random_agent = _FakeVar(False)
        ext.var_redact = _FakeVar(False)
        ext.var_cookie = _FakeVar("")
        ext.var_confirm = _FakeVar(True)
        ext.var_scope = _FakeVar(str(self.scope))
        ext.var_max = _FakeVar("")
        ext.var_pin = _FakeVar("")
        ext.var_pin_b = _FakeVar("")
        ext.var_headed = _FakeVar(False)
        ext._ask_captcha = lambda *a, **k: ""
        ext.cmb_follow_pick = _FakeCombo()
        ext.btn_run = _FakeWidget()
        ext.btn_follow = _FakeWidget()
        ext.btn_follow_stop = _FakeWidget()
        ext.btn_follow_dump = _FakeWidget()
        ext.btn_stop = _FakeWidget()
        ext.tree = _FakeTree()
        ext._items = {}
        ext._follow_busy = False
        ext._follow_cancel = None
        ext._last_options = None
        ext._follow_pick_action = ""
        ext._follow_pick_base = ""
        ext._follow_db = ""
        ext._follow_finding = self.parent
        ext._sqlmap_tuning = lambda: ("BEU", 2, 2)
        ext._follow_folder = lambda finding: self.outdir

        def add_finding(finding):
            iid = ext.tree.insert("", "end", values=(finding.title,))
            ext._items[iid] = finding
            return iid

        ext._add_finding = add_finding
        return ext

    def _capture_threads(self):
        threads = []

        class FakeThread:
            def __init__(self, target=None, args=(), name=None, daemon=None):
                threads.append((target, args))

            def start(self):
                pass

        patcher = mock.patch.object(self.module.threading, "Thread",
                                    FakeThread)
        patcher.start()
        self.addCleanup(patcher.stop)
        return threads

    def test_sqlmap_tuning_sets_waf_env_and_clears_it(self):
        names = ("XHG_SQLMAP_TECHNIQUE", "XHG_SQLMAP_LEVEL",
                 "XHG_SQLMAP_RISK", "XHG_SQLMAP_TAMPER",
                 "XHG_SQLMAP_DBMS", "XHG_SQLMAP_RANDOM_AGENT")
        before = {name: os.environ.get(name) for name in names}

        def restore():
            for name, value in before.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

        self.addCleanup(restore)
        ext = self.ext
        ext._sqlmap_tuning = self.module.PocExt._sqlmap_tuning.__get__(
            ext, self.module.PocExt)
        ext.var_sqlmap_tamper.set("space2comment, between")
        ext.var_sqlmap_dbms.set("mysql")
        ext.var_sqlmap_random_agent.set(True)
        self.assertEqual(ext._sqlmap_tuning(), ("BEU", 2, 2))
        self.assertEqual(os.environ["XHG_SQLMAP_TAMPER"],
                         "space2comment, between")
        self.assertEqual(os.environ["XHG_SQLMAP_DBMS"], "mysql")
        self.assertEqual(os.environ["XHG_SQLMAP_RANDOM_AGENT"], "1")
        ext.var_sqlmap_tamper.set("")
        ext.var_sqlmap_dbms.set("")
        ext.var_sqlmap_random_agent.set(False)
        ext._sqlmap_tuning()
        self.assertEqual(os.environ["XHG_SQLMAP_TAMPER"], "")
        self.assertEqual(os.environ["XHG_SQLMAP_DBMS"], "")
        self.assertEqual(os.environ["XHG_SQLMAP_RANDOM_AGENT"], "")

    def test_report_env_sets_and_clears_redact(self):
        before = os.environ.get("XHG_REPORT_REDACT")

        def restore():
            if before is None:
                os.environ.pop("XHG_REPORT_REDACT", None)
            else:
                os.environ["XHG_REPORT_REDACT"] = before

        self.addCleanup(restore)
        ext = self.ext
        self.assertFalse(ext._report_env())
        self.assertEqual(os.environ["XHG_REPORT_REDACT"], "")
        ext.var_redact.set(True)
        self.assertTrue(ext._report_env())
        self.assertEqual(os.environ["XHG_REPORT_REDACT"], "1")
        ext.var_redact.set(False)
        ext._report_env()
        self.assertEqual(os.environ["XHG_REPORT_REDACT"], "")

    def test_sync_tree_findings_rebuilds_from_report(self):
        ext = self.ext
        stale = make_finding(title="stale")
        ext._add_finding(stale)
        ext._add_finding(stale)
        self.assertEqual(len(ext.tree.rows), 2)
        merged = make_finding(title="sqlmap confirmed an injection")
        self.report.results[0].findings = [merged]
        ext._sync_tree_findings(self.report)
        self.assertEqual(len(ext.tree.rows), 1)
        self.assertEqual(list(ext._items.values()), [merged])

    def test_pick_db_then_table_chains_tables_and_columns(self):
        threads = self._capture_threads()
        ext = self.ext
        ext._set_pick("dbs", "", ["app", "mysql"])
        self.assertEqual(ext.cmb_follow_pick.values, ["app", "mysql"])
        self.assertEqual(ext.btn_follow_dump.state, "disabled")

        ext.var_follow_pick.set("app")
        ext._follow_pick()
        self.assertEqual(ext.var_follow_value.get(), "app")
        self.assertEqual(ext.var_follow.get(), "Daftar tabel")
        self.assertEqual(len(threads), 1)
        target, args = threads[0]
        self.assertEqual(target, ext._follow_work)
        self.assertEqual(args[1], "tables")
        self.assertEqual(args[2], "app")
        self.assertFalse(args[-2])
        self.assertTrue(ext._follow_busy)

        ext._follow_busy = False
        ext._set_pick("tables", "app", ["users", "posts"])
        ext.var_follow_pick.set("users")
        ext._follow_pick()
        self.assertEqual(ext.var_follow_value.get(), "app.users")
        self.assertEqual(ext.var_follow.get(), "Daftar kolom")
        self.assertEqual(len(threads), 2)
        _target, args = threads[1]
        self.assertEqual(args[1], "columns")
        self.assertEqual(args[2], "app.users")
        self.assertFalse(args[-2])

        ext._follow_busy = False
        ext._set_pick("columns", "app.users", ["id", "name"])
        self.assertEqual(ext.cmb_follow_pick.values, ["id", "name"])
        self.assertEqual(ext.btn_follow_dump.state, "normal")
        ext.var_follow_pick.set("name")
        ext._follow_pick()
        self.assertEqual(ext.var_follow_value.get(), "app.users:name")
        self.assertEqual(len(threads), 2)

    def test_picker_selection_does_not_chain_while_busy(self):
        threads = self._capture_threads()
        ext = self.ext
        ext._set_pick("dbs", "", ["app"])
        ext._follow_busy = True
        ext.var_follow_pick.set("app")
        ext._follow_pick()
        self.assertEqual(ext.var_follow_value.get(), "app")
        self.assertEqual(threads, [])

    def test_dump_pick_uses_current_value_or_base(self):
        threads = self._capture_threads()
        ext = self.ext
        ext._set_pick("columns", "app.users", ["id", "name"])
        self.assertEqual(ext.btn_follow_dump.state, "normal")
        ext.var_follow_value.set("app.users:id,name")
        ext.dump_pick()
        self.assertEqual(len(threads), 1)
        target, args = threads[0]
        self.assertEqual(target, ext._follow_work)
        self.assertEqual(args[1], "dump")
        self.assertEqual(args[2], "app.users:id,name")
        self.assertEqual(ext.var_follow.get(), "Dump data")
        self.assertTrue(ext._follow_busy)
        self.assertEqual(ext.btn_follow_dump.state, "disabled")

        ext._follow_busy = False
        ext.var_follow_value.set("")
        ext.dump_pick()
        self.assertEqual(len(threads), 2)
        _target, args = threads[1]
        self.assertEqual(args[1], "dump")
        self.assertEqual(args[2], "app.users")

    def test_dump_button_disabled_for_tables_or_missing_finding(self):
        ext = self.ext
        ext._set_pick("tables", "app", ["users"])
        self.assertEqual(ext.btn_follow_dump.state, "disabled")
        ext._set_pick("columns", "app.users", ["id"])
        self.assertEqual(ext.btn_follow_dump.state, "normal")
        ext._follow_finding = None
        ext._set_follow_state()
        self.assertEqual(ext.btn_follow_dump.state, "disabled")

    def test_changing_finding_resets_picker(self):
        ext = self.ext
        ext._set_pick("columns", "app.users", ["id", "name"])
        ext._call_original = lambda *a: None
        ext._show_finding_ext()
        self.assertIsNone(ext._follow_finding)
        self.assertEqual(ext._follow_pick_action, "")
        self.assertEqual(ext._follow_pick_base, "")
        self.assertEqual(ext.cmb_follow_pick.values, [])
        self.assertEqual(ext.btn_follow_dump.state, "disabled")

    def _boxes(self, confirm=True):
        ask = mock.MagicMock(return_value=confirm)
        err = mock.MagicMock()
        for name, replacement in (("askokcancel", ask), ("showerror", err)):
            patcher = mock.patch.object(self.module.messagebox, name,
                                        replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        return ask, err

    def _guarded_start(self, confirm=True, action="dbs", value="",
                       auto=False, ext=None):
        ext = ext or self.ext
        threads = self._capture_threads()
        ask, err = self._boxes(confirm=confirm)
        started = ext._start_follow(self.parent, action, value, auto=auto)
        return ext, started, threads, ask, err

    def test_follow_guard_requires_ownership_confirmation(self):
        self.ext.var_confirm.set(False)
        ext, started, threads, ask, err = self._guarded_start()
        self.assertFalse(started)
        self.assertEqual(threads, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertEqual(err.call_args[0][0], "PoC safety")
        self.assertIn("ownership confirmation is required",
                      err.call_args[0][1])
        self.assertEqual(ext.var_status.get(), "follow-up refused")
        self.assertFalse(ext._follow_busy)

    def test_follow_guard_requires_scope(self):
        self.ext.var_scope.set("")
        ext, started, threads, ask, err = self._guarded_start()
        self.assertFalse(started)
        self.assertEqual(threads, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertEqual(err.call_args[0][0], "PoC safety")
        self.assertIn("scope allowlist is required", err.call_args[0][1])
        self.assertFalse(ext._follow_busy)

    def test_follow_guard_rejects_out_of_scope_target(self):
        other = Path(self.tmp.name) / "other.txt"
        other.write_text("other.example\n", "utf-8")
        self.ext.var_scope.set(str(other))
        ext, started, threads, ask, err = self._guarded_start()
        self.assertFalse(started)
        self.assertEqual(threads, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertIn("not allowed by scope", err.call_args[0][1])
        self.assertFalse(ext._follow_busy)

    def test_follow_guard_rejects_invalid_request_limit(self):
        for value, expected in (("0", "at least 1"),
                                ("501", "exceeds safety maximum"),
                                ("abc", "whole number")):
            with self.subTest(value=value):
                ext = self._ext()
                ext.var_max.set(value)
                ext, started, threads, ask, err = self._guarded_start(ext=ext)
                self.assertFalse(started)
                self.assertEqual(threads, [])
                ask.assert_not_called()
                err.assert_called_once()
                self.assertEqual(err.call_args[0][0], "PoC safety")
                self.assertIn(expected, err.call_args[0][1])
                self.assertFalse(ext._follow_busy)

    def test_follow_guard_cancel_shows_plan_and_sends_nothing(self):
        self.ext.var_max.set("5")
        ext, started, threads, ask, err = self._guarded_start(confirm=False)
        self.assertFalse(started)
        self.assertEqual(threads, [])
        err.assert_not_called()
        ask.assert_called_once()
        title, text = ask.call_args[0][:2]
        self.assertEqual(title, "Confirm sqlmap follow-up")
        self.assertIn("Active PoC plan (follow-up)", text)
        self.assertIn(f"Target          : {self.URL}", text)
        self.assertIn("Ownership       : confirmed", text)
        self.assertIn(f"Scope           : 1 allow / 0 deny rule(s) from "
                      f"{self.scope}", text)
        self.assertIn("Request limit   : 5 (safety max 500)", text)
        self.assertIn("Action          : dbs (Daftar database)", text)
        self.assertIn("Planned requests: 1", text)
        self.assertIn(f"sqlmap dbs {self.URL}", text)
        self.assertIn("Start sqlmap follow-up?", text)
        self.assertEqual(ext.var_status.get(), "cancelled before follow-up")
        self.assertFalse(ext._follow_busy)
        self.assertIsNone(ext._follow_cancel)

    def test_follow_guard_confirm_starts_thread_with_budget(self):
        from poc.safety import RequestBudget
        self.ext.var_max.set("2")
        ext, started, threads, ask, err = self._guarded_start(
            confirm=True, action="dbs")
        self.assertTrue(started)
        err.assert_not_called()
        ask.assert_called_once()
        self.assertEqual(len(threads), 1)
        target, args = threads[0]
        self.assertEqual(target, ext._follow_work)
        self.assertEqual(args[1], "dbs")
        self.assertEqual(args[2], "")
        self.assertFalse(args[-2])
        budget = args[-1]
        self.assertIsInstance(budget, RequestBudget)
        self.assertEqual(budget.limit, 2)
        self.assertTrue(ext._follow_busy)
        self.assertIsNotNone(ext._follow_cancel)
        self.assertTrue(ext.var_status.get().startswith(
            "sqlmap tindak lanjut:"))

    def test_follow_guard_auto_plan_and_budget_reach_worker(self):
        self.ext.var_max.set("2")
        ext, started, threads, ask, err = self._guarded_start(
            confirm=True, action="auto", auto=True)
        self.assertTrue(started)
        err.assert_not_called()
        text = ask.call_args[0][1]
        self.assertIn("Action          : auto chain", text)
        self.assertIn(f"sqlmap auto {self.URL}", text)
        target, args = threads[0]
        self.assertTrue(args[-2])
        self.assertEqual(args[-1].limit, 2)

    def test_follow_guard_refuses_invalid_mode_before_asking(self):
        self.ext.var_confirm.set(False)
        ext, started, threads, ask, err = self._guarded_start(
            action="auto", auto=True)
        self.assertFalse(started)
        self.assertEqual(threads, [])
        ask.assert_not_called()
        err.assert_called_once()
        self.assertIn("ownership confirmation is required",
                      err.call_args[0][1])

    def test_bootstrap_passes_scope_budget_and_reduces_limit(self):
        import queue
        from core.scope import Scope
        from poc import bootstrap
        ext = self.ext
        ext.queue = queue.Queue()
        scope = Scope.for_target(self.URL)
        options = SimpleNamespace(
            url=self.URL, account_a="alice:secret", max_requests=5,
            scope=scope, headers={}, cookie="", dry_run=False)

        def fake_prepare(url, account="", **kw):
            budget = kw.get("budget")
            self.assertEqual(url, self.URL)
            self.assertEqual(account, "alice:secret")
            self.assertIs(kw.get("scope"), scope)
            self.assertIsNotNone(budget)
            self.assertEqual(budget.limit, 5)
            budget.take()
            budget.take()
            return bootstrap.Session(cookie="sid=1", count=1, requests=2,
                                     note="ok")

        with mock.patch.object(bootstrap, "prepare",
                               side_effect=fake_prepare) as called:
            ext._bootstrap_ext(options)
        called.assert_called_once()
        self.assertEqual(options.max_requests, 3)
        self.assertEqual(options.cookie, "sid=1")
        self.assertFalse(options.require_login)
        logs = []
        while not ext.queue.empty():
            logs.append(ext.queue.get_nowait())
        self.assertTrue(any("bootstrap requests: 2, remaining 3" in str(item)
                            for item in logs), logs)

    def test_bootstrap_logs_scope_block_and_zero_budget(self):
        import queue
        from core.scope import Scope
        from poc import bootstrap
        ext = self.ext
        ext.queue = queue.Queue()
        scope = Scope.for_target(self.URL)
        options = SimpleNamespace(
            url=self.URL, account_a="alice:secret", max_requests=1,
            scope=scope, headers={}, cookie="", dry_run=False)

        def fake_prepare(url, account="", **kw):
            budget = kw.get("budget")
            budget.take()
            return bootstrap.Session(requests=1, blocked=2,
                                     limit_reached=True, note="limit")

        with mock.patch.object(bootstrap, "prepare",
                               side_effect=fake_prepare):
            ext._bootstrap_ext(options)
        self.assertEqual(options.max_requests, 0)
        logs = []
        while not ext.queue.empty():
            _kind, payload = ext.queue.get_nowait()
            logs.append(payload)
        joined = "\n".join(str(item) for item in logs)
        self.assertIn("bootstrap blocked by scope: 2", joined)
        self.assertIn("bootstrap request limit reached", joined)
        self.assertIn("bootstrap requests: 1, remaining 0", joined)

    def test_follow_work_passes_budget_to_sqlmap(self):
        import queue
        self.ext.var_max.set("2")
        ext, started, threads, ask, err = self._guarded_start(
            confirm=True, action="auto", auto=True)
        self.assertTrue(started)
        target, args = threads[0]
        budget = args[-1]
        ext.queue = queue.Queue()
        result = {"ok": False, "error": sqlmap.LIMIT_REACHED,
                  "timed_out": False, "cancelled": False, "steps": [],
                  "url": self.URL, "limit_reached": True}
        with mock.patch.object(sqlmap, "auto_follow",
                               return_value=result) as called:
            target(*args)
        called.assert_called_once()
        self.assertIs(called.call_args.kwargs.get("budget"), budget)
        kind, payload = ext.queue.get_nowait()
        self.assertEqual(kind, "follow_done")
        self.assertEqual(payload[0], self.parent)


if __name__ == "__main__":
    unittest.main()
