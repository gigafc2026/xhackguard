"""Spec ingestion: prefixes, templates, refs, dedupe and limits."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import spec  # noqa: E402
from poc.spec import SpecError  # noqa: E402

HOST = "http://127.0.0.1:8000"

SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/items/{id}": {
            "get": {"parameters": [
                {"name": "q", "in": "query"},
                {"name": "id", "in": "path"},
            ]},
        },
        "/login": {
            "post": {"parameters": [{"$ref": "#/components/parameters/User"}]},
        },
        "/plain": {"get": {}},
    },
    "components": {"parameters": {"User": {"name": "user", "in": "query"}}},
}


class SpecCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "spec.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, payload):
        self.path.write_text(json.dumps(payload), encoding="utf-8")

    def urls(self, payload=None, limit=200):
        self.write(payload if payload is not None else SPEC)
        endpoints, stats = spec.map_spec(self.path, HOST + "/", limit=limit)
        return [e.url for e in endpoints], stats


class LoadTests(SpecCase):
    def test_rejects_non_json(self):
        self.path.write_text("openapi: 3.0.0", encoding="utf-8")
        with self.assertRaises(SpecError):
            spec.load_spec(self.path)

    def test_rejects_missing_paths(self):
        self.write({"openapi": "3.0.0"})
        with self.assertRaises(SpecError):
            spec.load_spec(self.path)

    def test_rejects_missing_file(self):
        with self.assertRaises(SpecError):
            spec.load_spec(Path(self.tmp.name) / "nope.json")


class MapTests(SpecCase):
    def test_prefix_and_template_are_applied(self):
        urls, _ = self.urls()
        self.assertIn(HOST + "/api/v1/items/1?q=", urls)

    def test_path_parameter_is_not_a_query_parameter(self):
        urls, _ = self.urls()
        item = [u for u in urls if "/items/" in u][0]
        self.assertNotIn("id=", item)

    def test_ref_parameter_is_resolved(self):
        urls, _ = self.urls()
        self.assertIn(HOST + "/api/v1/login?user=", urls)

    def test_operation_without_parameters_still_maps(self):
        urls, _ = self.urls()
        self.assertIn(HOST + "/api/v1/plain", urls)

    def test_swagger_base_path_is_used(self):
        payload = {"swagger": "2.0", "basePath": "/v2",
                   "paths": {"/thing": {"get": {}}}}
        urls, _ = self.urls(payload)
        self.assertEqual(urls, [HOST + "/v2/thing"])

    def test_limit_caps_output(self):
        urls, stats = self.urls(limit=1)
        self.assertEqual(len(urls), 1)
        self.assertGreaterEqual(stats.capped, 1)

    def test_missing_ref_is_counted(self):
        payload = {"openapi": "3.0.0", "paths": {
            "/x": {"get": {"parameters": [{"$ref": "#/components/parameters/Gone"}]}}}}
        urls, stats = self.urls(payload)
        self.assertEqual(stats.refs_missing, 1)
        self.assertEqual(urls, [HOST + "/x"])

    def test_duplicate_operations_collapse(self):
        payload = {"openapi": "3.0.0", "paths": {
            "/x": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
            "/x/": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
        }}
        urls, stats = self.urls(payload)
        self.assertEqual(len(urls), 1)
        self.assertEqual(stats.mapped, 1)


if __name__ == "__main__":
    unittest.main()
