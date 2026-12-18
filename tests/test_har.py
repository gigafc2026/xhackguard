"""HAR export shape and import filtering."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import har  # noqa: E402
from poc.har import HarError  # noqa: E402


class FakeRequest:
    def __init__(self, method, url):
        self.method = method
        self.url = url


class FakeResult:
    def __init__(self, method, url, status=200, body=b"ok"):
        self.request = FakeRequest(method, url)
        self.url = url
        self.method = method
        self.status = status
        self.reason = "OK"
        self.headers = {"content-type": "text/html"}
        self.body = body
        self.elapsed = 0.05


def entry(url, method="GET"):
    return {"request": {"method": method, "url": url}}


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "out.har"

    def tearDown(self):
        self.tmp.cleanup()

    def test_export_writes_valid_har(self):
        har.write(self.path, [FakeResult("GET", "http://x/a?b=1")], "http://x/")
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["log"]["version"], "1.2")
        self.assertEqual(len(data["log"]["entries"]), 1)
        entry_data = data["log"]["entries"][0]
        self.assertEqual(entry_data["request"]["url"], "http://x/a?b=1")
        self.assertEqual(entry_data["response"]["status"], 200)
        self.assertEqual(entry_data["request"]["queryString"],
                         [{"name": "b", "value": "1"}])

    def test_export_keeps_creator_and_page(self):
        har.write(self.path, [], "http://x/")
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["log"]["creator"]["name"], "XHackGuard-PoC")
        self.assertEqual(data["log"]["pages"][0]["title"], "http://x/")


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "in.har"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, entries):
        self.path.write_text(json.dumps({"log": {"entries": entries}}),
                             encoding="utf-8")

    def test_urls_and_parameters_are_read(self):
        self.write([entry("http://x/item?id=1&page=2")])
        endpoints, stats = har.load_urls(self.path)
        self.assertEqual(len(endpoints), 1)
        self.assertIn("id", endpoints[0].params)
        self.assertIn("page", endpoints[0].params)
        self.assertEqual(stats.usable, 1)

    def test_duplicates_are_dropped(self):
        self.write([entry("http://x/a?b=1"), entry("http://x/a?b=1")])
        endpoints, stats = har.load_urls(self.path)
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(stats.duplicated, 1)

    def test_non_http_entries_are_skipped(self):
        self.write([entry("chrome-extension://abc/x"), entry("http://x/ok")])
        endpoints, _ = har.load_urls(self.path)
        self.assertEqual([e.url for e in endpoints], ["http://x/ok"])

    def test_fragment_is_dropped(self):
        self.write([entry("http://x/a#top")])
        endpoints, _ = har.load_urls(self.path)
        self.assertEqual(endpoints[0].url, "http://x/a")

    def test_limit_caps_output(self):
        self.write([entry(f"http://x/{n}") for n in range(5)])
        endpoints, stats = har.load_urls(self.path, limit=2)
        self.assertEqual(len(endpoints), 2)
        self.assertGreater(stats.capped, 0)

    def test_missing_file_is_reported(self):
        with self.assertRaises(HarError):
            har.load_urls(Path(self.tmp.name) / "nope.har")

    def test_non_json_is_reported(self):
        self.path.write_text("not json", encoding="utf-8")
        with self.assertRaises(HarError):
            har.load_urls(self.path)

    def test_missing_entries_is_reported(self):
        self.path.write_text(json.dumps({"log": {}}), encoding="utf-8")
        with self.assertRaises(HarError):
            har.load_urls(self.path)


if __name__ == "__main__":
    unittest.main()
