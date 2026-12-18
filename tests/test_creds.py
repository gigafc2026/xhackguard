"""Credential matching precedence, parsing and secret-free logging."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import creds  # noqa: E402
from poc.creds import CredsError  # noqa: E402


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "creds.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, payload):
        self.path.write_text(json.dumps(payload), encoding="utf-8")

    def test_entries_are_lowercased_and_filtered(self):
        self.write({"version": 1, "hosts": {
            "App.Example.com": {"user": "a", "password": "b", "junk": 1}}})
        hosts = creds.load(self.path)
        self.assertEqual(list(hosts), ["app.example.com"])
        self.assertEqual(hosts["app.example.com"], {"user": "a", "password": "b"})

    def test_empty_entry_is_dropped(self):
        self.write({"version": 1, "hosts": {"x.test": {}}})
        self.assertEqual(creds.load(self.path), {})

    def test_missing_file_is_reported(self):
        with self.assertRaises(CredsError):
            creds.load(Path(self.tmp.name) / "nope.json")

    def test_non_json_is_reported(self):
        self.path.write_text("nope", encoding="utf-8")
        with self.assertRaises(CredsError):
            creds.load(self.path)

    def test_wrong_version_is_reported(self):
        self.write({"version": 9, "hosts": {}})
        with self.assertRaises(CredsError):
            creds.load(self.path)

    def test_missing_hosts_is_reported(self):
        self.write({"version": 1})
        with self.assertRaises(CredsError):
            creds.load(self.path)


class MatchTests(unittest.TestCase):
    def test_netloc_with_port_wins(self):
        hosts = {"app.test:8080": {"user": "port"}, "app.test": {"user": "host"}}
        entry = creds.match(hosts, "http://app.test:8080/x")
        self.assertEqual(entry["user"], "port")

    def test_host_used_when_port_differs(self):
        hosts = {"app.test": {"user": "host"}}
        self.assertEqual(creds.match(hosts, "http://app.test:9999/")["user"], "host")

    def test_wildcard_is_last_resort(self):
        hosts = {"*.test": {"user": "wild"}}
        self.assertEqual(creds.match(hosts, "http://deep.app.test/")["user"], "wild")

    def test_unknown_host_matches_nothing(self):
        self.assertEqual(creds.match({"a.test": {"user": "x"}}, "http://b.test/"), {})

    def test_exact_beats_wildcard(self):
        hosts = {"*.test": {"user": "wild"}, "app.test": {"user": "exact"}}
        self.assertEqual(creds.match(hosts, "http://app.test/")["user"], "exact")


class HelperTests(unittest.TestCase):
    def test_relative_login_url_becomes_absolute(self):
        self.assertEqual(creds.absolute("/login", "http://a.test/x"),
                         "http://a.test/login")

    def test_absolute_login_url_is_kept(self):
        self.assertEqual(creds.absolute("http://b/login", "http://a.test/"),
                         "http://b/login")

    def test_empty_login_url_stays_empty(self):
        self.assertEqual(creds.absolute("", "http://a.test/"), "")

    def test_fields_are_normalised(self):
        self.assertEqual(creds.fields_of({"login_fields": ["a=1", ""]}), ["a=1"])
        self.assertEqual(creds.fields_of({}), [])

    def test_describe_hides_secrets(self):
        text = creds.describe({"user": "alice", "password": "s3cret"}, "app.test")
        self.assertIn("app.test", text)
        self.assertIn("password", text)
        self.assertNotIn("s3cret", text)


if __name__ == "__main__":
    unittest.main()
