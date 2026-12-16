"""Static report -> URL mapping tests (no network)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import routes  # noqa: E402

FLASK = '''
@app.route("/item/<int:item_id>")
def item():
    item_id = request.args.get("ref")
    return render_template("item.html", item_id=item_id)
'''

PHP = '''
<?php
$id = $_GET['id'];
$q = $conn->query("SELECT * FROM t WHERE id=" . $id);
'''

NO_ROUTE = "x = 1\n"


class RouteTests(unittest.TestCase):
    def _project(self, tmp: Path, files: dict, findings: list) -> Path:
        for name, body in files.items():
            target = tmp / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        report = {"target": str(tmp), "findings_flat": findings}
        path = tmp / "report.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_maps_route_and_param(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = self._project(root, {"app.py": FLASK}, [
                {"file": "app.py", "line": 4, "title": "SQLi"}])
            endpoints, stats = routes.map_report(report, "https://h.example")
            self.assertEqual(len(endpoints), 1)
            self.assertIn("/item/1", endpoints[0].url)
            self.assertIn("ref", endpoints[0].params)
            self.assertEqual(endpoints[0].source_ref, "app.py:4")
            self.assertEqual(stats.mapped, 1)

    def test_php_param(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = self._project(root, {"web/cart.php": PHP}, [
                {"file": "web/cart.php", "line": 3, "title": "SQLi"}])
            endpoints, _ = routes.map_report(report, "https://h.example")
            self.assertTrue(endpoints)
            self.assertIn("id=", endpoints[0].url)

    def test_missing_route_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = self._project(root, {"a.py": NO_ROUTE}, [
                {"file": "a.py", "line": 1, "title": "x"}])
            endpoints, stats = routes.map_report(report, "https://h.example")
            self.assertEqual(endpoints, [])
            self.assertEqual(stats.skipped_no_route, 1)

    def test_limit_and_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = [{"file": "app.py", "line": 3, "title": "x"} for _ in range(5)]
            report = self._project(root, {"app.py": FLASK}, findings)
            endpoints, _ = routes.map_report(report, "https://h.example", limit=2)
            self.assertLessEqual(len(endpoints), 2)
            urls = [e.url for e in endpoints]
            self.assertEqual(len(urls), len(set(urls)))

    def test_base_path_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = self._project(root, {"app.py": FLASK}, [
                {"file": "app.py", "line": 4, "title": "x"}])
            endpoints, _ = routes.map_report(report, "https://h.example/app")
            self.assertTrue(endpoints[0].url.startswith("https://h.example/app/item/1"))

    def test_missing_root_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            path.write_text(json.dumps({"target": "/nope/nope", "findings_flat": []}),
                            encoding="utf-8")
            with self.assertRaises(FileNotFoundError):
                routes.map_report(path, "https://h.example")


if __name__ == "__main__":
    unittest.main()
