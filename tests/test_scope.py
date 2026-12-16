"""Scope, profile and resume-state tests (no network)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.scope import Scope, ScopeError  # noqa: E402
from poc import profiles  # noqa: E402
from poc.engine import PocOptions  # noqa: E402
from poc.state import RunState, StateError  # noqa: E402


class ScopeTests(unittest.TestCase):
    def test_empty_scope_allows_all(self):
        self.assertTrue(Scope().allows("https://anything.example/x"))

    def test_target_host_allowed_by_default(self):
        scope = Scope.for_target("https://app.example.com/a")
        self.assertTrue(scope.allows("https://app.example.com/b"))
        self.assertFalse(scope.allows("https://other.example.com/b"))

    def test_host_glob(self):
        scope = Scope.parse(["*.example.com"], target="https://a.example.com/")
        self.assertTrue(scope.allows("https://api.example.com/x"))
        self.assertFalse(scope.allows("https://example.org/x"))

    def test_path_glob(self):
        scope = Scope.parse(["example.com/api/*"], target="https://example.com/")
        self.assertTrue(scope.allows("https://example.com/api/users"))
        self.assertFalse(scope.allows("https://example.com/blog"))

    def test_deny_wins(self):
        scope = Scope.parse(["example.com", "!example.com/logout"],
                            target="https://example.com/")
        self.assertTrue(scope.allows("https://example.com/a"))
        self.assertFalse(scope.allows("https://example.com/logout"))

    def test_regex_rule(self):
        scope = Scope.parse([r"re:^api\.example\.com/v[12]/"],
                            target="https://api.example.com/")
        self.assertTrue(scope.allows("https://api.example.com/v2/x"))
        self.assertFalse(scope.allows("https://api.example.com/v9/x"))

    def test_url_rule_is_reduced_to_host_and_path(self):
        scope = Scope.parse(["https://shop.example.com/cart"], target="https://x.example/")
        self.assertTrue(scope.allows("https://shop.example.com/cart/1"))
        self.assertFalse(scope.allows("https://shop.example.com/other"))

    def test_bad_regex_raises(self):
        with self.assertRaises(ScopeError):
            Scope.parse(["re:["], target="https://a.example/")


class ProfileTests(unittest.TestCase):
    def test_unknown_profile(self):
        with self.assertRaises(profiles.ProfileError):
            profiles.resolve("turbo")

    def test_profile_fills_unset_values(self):
        opts = PocOptions(url="https://a.example/", profile="safe")
        filled = profiles.resolve_options(opts)
        self.assertEqual(filled.rate, profiles.PROFILES["safe"].rate)
        self.assertFalse(filled.allow_state_changing)

    def test_explicit_value_wins(self):
        opts = PocOptions(url="https://a.example/", profile="safe", rate=42.0)
        filled = profiles.resolve_options(opts)
        self.assertEqual(filled.rate, 42.0)

    def test_aggressive_enables_state_changing(self):
        opts = PocOptions(url="https://a.example/", profile="aggressive")
        self.assertTrue(profiles.resolve_options(opts).allow_state_changing)


class StateTests(unittest.TestCase):
    def test_roundtrip_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            state = RunState.load(path, "https://a.example/")
            state.mark_done("poc.xss", [], 3)
            state.save()

            again = RunState.load(path, "https://a.example/")
            self.assertTrue(again.is_done("poc.xss"))
            self.assertEqual(again.completed["poc.xss"]["requests"], 3)

    def test_target_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            RunState.load(path, "https://a.example/").save()
            with self.assertRaises(StateError):
                RunState.load(path, "https://b.example/")

    def test_force_allows_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            RunState.load(path, "https://a.example/").save()
            loaded = RunState.load(path, "https://b.example/", force=True)
            self.assertEqual(loaded.target, "https://b.example/")

    def test_bad_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text(json.dumps({"version": 99}), encoding="utf-8")
            with self.assertRaises(StateError):
                RunState.load(path, "https://a.example/")


if __name__ == "__main__":
    unittest.main()