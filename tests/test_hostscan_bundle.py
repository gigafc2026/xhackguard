"""Tests for the Host Scan and Host Diff ZIP bundles."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan.diff import (  # noqa: E402
    render_html as render_diff_html,
    render_json as render_diff_json,
    render_markdown as render_diff_markdown,
)
from hostscan.gui_backend import (  # noqa: E402
    HostScanInputError,
    parse_scan_request,
    run_host_diff,
    run_host_scan,
)
from hostscan.scanner import HostScanner  # noqa: E402
from tests.test_hostscan_diff import _new_report, _old_report  # noqa: E402
from tests.test_hostscan_gui_backend import (  # noqa: E402
    _fake_scan_for,
    _smb_service,
)

SCAN_MEMBERS = [
    "host-report.json", "host-report.md", "host-report.html",
    "host-inventory.csv", "host-report.sarif",
]
DIFF_MEMBERS = ["host-diff.json", "host-diff.md", "host-diff.html"]


def _zip_members(path):
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _write_reports(folder: Path):
    old = folder / "old.json"
    new = folder / "new.json"
    old.write_text(json.dumps(_old_report()), encoding="utf-8")
    new.write_text(json.dumps(_new_report()), encoding="utf-8")
    return old, new


class ScanBundleTests(unittest.TestCase):
    def _run_scan(self, tmp, **request_kwargs):
        request = parse_scan_request(
            target="127.0.0.1", ports_spec="445", base_dir=tmp,
            **request_kwargs)
        logs = []
        with mock.patch.object(
                HostScanner, "scan",
                new=_fake_scan_for({445: _smb_service()})):
            result = run_host_scan(request, on_log=logs.append)
        return result, logs

    def test_default_scan_bundle_contains_all_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, logs = self._run_scan(tmp, out_dir="scan1")
            folder = Path(tmp) / "scan1"
            bundle_path = folder / "host-report.zip"
            self.assertTrue(bundle_path.is_file())
            self.assertIsNone(result.zip_path)
            with zipfile.ZipFile(bundle_path) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.namelist(), SCAN_MEMBERS)
                for info in archive.infolist():
                    self.assertEqual(info.compress_type,
                                     zipfile.ZIP_DEFLATED)
            members = _zip_members(bundle_path)
            for name in SCAN_MEMBERS[:4]:
                self.assertEqual(members[name],
                                 (folder / name).read_bytes(), name)
            sarif = json.loads(members["host-report.sarif"].decode("utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertTrue(sarif["runs"][0]["results"])
            self.assertEqual(json.loads(members["host-report.json"]),
                             json.loads((folder / "host-report.json")
                                        .read_text(encoding="utf-8")))
            self.assertIn(b"Exposed SMB file sharing",
                          members["host-report.html"])
            self.assertIn(b"Exposed SMB file sharing",
                          members["host-inventory.csv"])
        self.assertFalse(any(line.startswith("ZIP: ") for line in logs))

    def test_custom_scan_zip_copy_and_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, logs = self._run_scan(
                tmp, out_dir="scan1", zip_path="copies/custom.zip")
            folder = Path(tmp)
            default_zip = folder / "scan1" / "host-report.zip"
            custom_zip = folder / "copies" / "custom.zip"
            self.assertEqual(result.zip_path, custom_zip)
            self.assertTrue(default_zip.is_file())
            self.assertTrue(custom_zip.is_file())
            self.assertEqual(custom_zip.read_bytes(),
                             default_zip.read_bytes())
            self.assertEqual(_zip_members(custom_zip),
                             _zip_members(default_zip))
            self.assertEqual(list(_zip_members(custom_zip)), SCAN_MEMBERS)
        self.assertIn(f"ZIP: {custom_zip}", logs)

    def test_scan_zip_write_error_uses_output_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a folder", encoding="utf-8")
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445",
                out_dir="scan1", zip_path="blocker/custom.zip",
                base_dir=tmp)
            with mock.patch.object(
                    HostScanner, "scan",
                    new=_fake_scan_for({445: _smb_service()})):
                with self.assertRaises(HostScanInputError) as ctx:
                    run_host_scan(request)
            self.assertEqual(ctx.exception.field, "output")
            self.assertIn("Cannot write reports", str(ctx.exception))
            self.assertIn("custom.zip", str(ctx.exception))
            self.assertTrue((Path(tmp) / "scan1" / "host-report.zip")
                            .is_file())
            self.assertFalse((blocker / "custom.zip").exists())

    def test_cli_scan_writes_default_and_custom_zip(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            custom = Path(tmp) / "reports" / "bundle.zip"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "445",
                        "--hostscan-out", str(out),
                        "--hostscan-zip", str(custom),
                    ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(f"ZIP       -> {custom}", stdout.getvalue())
            default_zip = out / "host-report.zip"
            self.assertTrue(default_zip.is_file())
            self.assertTrue(custom.is_file())
            self.assertEqual(custom.read_bytes(), default_zip.read_bytes())
            members = _zip_members(custom)
            self.assertEqual(list(members), SCAN_MEMBERS)
            self.assertIn(b"Exposed SMB file sharing",
                          members["host-report.html"])
            self.assertIn(b"Exposed SMB file sharing",
                          members["host-inventory.csv"])


class DiffBundleTests(unittest.TestCase):
    def test_default_diff_bundle_in_output_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old, new = _write_reports(folder)
            result = run_host_diff(
                str(old), str(new), out_dir="diff-out", base_dir=tmp)
            out = folder / "diff-out"
            bundle_path = out / "host-diff.zip"
            self.assertTrue(bundle_path.is_file())
            self.assertIsNone(result.zip_path)
            with zipfile.ZipFile(bundle_path) as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual(archive.namelist(), DIFF_MEMBERS)
            members = _zip_members(bundle_path)
            data = result.data
            self.assertEqual(members["host-diff.json"],
                             render_diff_json(data).encode("utf-8"))
            self.assertEqual(members["host-diff.md"],
                             render_diff_markdown(data).encode("utf-8"))
            self.assertEqual(members["host-diff.html"],
                             render_diff_html(data).encode("utf-8"))
            for name in DIFF_MEMBERS:
                self.assertEqual(members[name], (out / name).read_bytes(),
                                 name)
            self.assertIn(b"CVE-2099-0004", members["host-diff.html"])
            self.assertNotIn(b"<script", members["host-diff.html"].lower())

    def test_diff_custom_zip_without_output_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old, new = _write_reports(folder)
            result = run_host_diff(
                str(old), str(new), zip_path="copies/diff.zip",
                base_dir=tmp)
            custom = folder / "copies" / "diff.zip"
            self.assertIsNone(result.out_dir)
            self.assertEqual(result.zip_path, custom)
            self.assertTrue(custom.is_file())
            self.assertFalse((folder / "host-diff.json").exists())
            self.assertFalse((folder / "host-diff.zip").exists())
            members = _zip_members(custom)
            self.assertEqual(list(members), DIFF_MEMBERS)
            self.assertEqual(members["host-diff.json"],
                             render_diff_json(result.data).encode("utf-8"))
            self.assertEqual(members["host-diff.md"],
                             render_diff_markdown(result.data).encode("utf-8"))
            self.assertEqual(members["host-diff.html"],
                             render_diff_html(result.data).encode("utf-8"))

    def test_diff_custom_zip_matches_folder_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old, new = _write_reports(folder)
            result = run_host_diff(
                str(old), str(new), out_dir="diff-out",
                html_path="copies/diff.html", zip_path="copies/diff.zip",
                base_dir=tmp)
            out = folder / "diff-out"
            custom = folder / "copies" / "diff.zip"
            self.assertEqual(result.zip_path, custom)
            self.assertTrue((out / "host-diff.zip").is_file())
            self.assertTrue((out / "host-diff.html").is_file())
            self.assertEqual(custom.read_bytes(),
                             (out / "host-diff.zip").read_bytes())
            self.assertEqual(_zip_members(custom),
                             _zip_members(out / "host-diff.zip"))

    def test_diff_zip_write_error_uses_output_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old, _new = _write_reports(folder)
            blocker = folder / "blocker"
            blocker.write_text("not a folder", encoding="utf-8")
            with self.assertRaises(HostScanInputError) as ctx:
                run_host_diff(
                    str(old), str(old), zip_path="blocker/diff.zip",
                    base_dir=tmp)
            self.assertEqual(ctx.exception.field, "output")
            self.assertIn("Cannot write diff reports", str(ctx.exception))
            self.assertIn("diff.zip", str(ctx.exception))

    def test_cli_diff_writes_folder_and_custom_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old, new = _write_reports(folder)
            out = folder / "diff-out"
            custom = folder / "custom" / "diff.zip"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old), str(new),
                    "--hostscan-out", str(out),
                    "--hostscan-zip", str(custom),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(f"ZIP       -> {custom}", stdout.getvalue())
            default_zip = out / "host-diff.zip"
            self.assertTrue(default_zip.is_file())
            self.assertTrue(custom.is_file())
            self.assertEqual(custom.read_bytes(), default_zip.read_bytes())
            self.assertEqual(list(_zip_members(custom)), DIFF_MEMBERS)

            only_zip = folder / "only" / "diff.zip"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old), str(new),
                    "--hostscan-zip", str(only_zip),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(f"ZIP       -> {only_zip}", stdout.getvalue())
            self.assertNotIn("Artifacts ->", stdout.getvalue())
            self.assertTrue(only_zip.is_file())
            self.assertEqual(list(_zip_members(only_zip)), DIFF_MEMBERS)


if __name__ == "__main__":
    unittest.main()
