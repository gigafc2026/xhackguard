"""Tests for host scan diff mode (old report -> new report)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan.diff import (  # noqa: E402
    DIFF_FORMAT,
    DiffError,
    diff_reports,
    load_report,
    render_html,
    render_markdown,
    write_html,
)


def _service(name, product, version, confidence="high",
             version_confidence="high"):
    software = " ".join(part for part in (product, version) if part)
    label = " ".join(part for part in (name, software) if part)
    return {
        "name": name,
        "product": product,
        "version": version,
        "confidence": confidence,
        "version_confidence": version_confidence,
        "software": software,
        "label": label,
    }


def _kev(date_added="2024-07-04", due_date="2024-07-25",
         required_action="Apply vendor patch", ransomware="Unknown",
         name="Test KEV", vendor="Vendor", product="Product",
         notes="https://example.test/note"):
    return {
        "name": name,
        "vendor": vendor,
        "product": product,
        "date_added": date_added,
        "due_date": due_date,
        "required_action": required_action,
        "ransomware": ransomware,
        "notes": notes,
    }


def _epss(score, percentile, date="2026-01-01"):
    return {"score": score, "percentile": percentile, "date": date}


def _match(cve_id, **overrides):
    data = {
        "cve_id": cve_id,
        "confidence": "high",
        "confidence_reasons": ["NVD CPE range match"],
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_version": "3.1",
        "cwes": ["CWE-400"],
        "match_sources": ["nvd"],
        "vendor_advisories": [],
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "kev": None,
        "epss": None,
    }
    data.update(overrides)
    return data


def _port(port, service=None, matches=None, protocol="tcp"):
    data = {
        "port": port,
        "protocol": protocol,
        "state": "open",
        "service": service,
    }
    if matches is not None:
        data["cve"] = {"checked": True, "matches": matches}
    return data


def _host(host, ip, ports):
    return {"target": host, "host": host, "ip": ip, "ports": ports}


def _report(hosts, *, generated_at="2026-12-20T10:00:00Z",
            target="vps.example.com"):
    return {
        "tool": "XHackGuard Host Scan",
        "format": "hostscan-report/1",
        "target": target,
        "generated_at": generated_at,
        "hosts": hosts,
    }


def _old_report():
    ssh = _service("ssh", "OpenSSH", "9.6p1")
    nginx_old = _service("https", "nginx", "1.31.8")
    nginx_removed = _service("http", "nginx", "1.24.0")
    matches = [
        _match(
            "CVE-2099-0001", cvss_score=7.5,
            confidence_reasons=["NVD CPE range match"],
            match_sources=["nvd"],
            vendor_advisories=[{
                "url": "https://example.test/adv-1",
                "source": "vendor",
            }],
            kev=_kev(required_action="Apply vendor patch"),
            epss=_epss(0.4, 0.9, "2026-01-01"),
        ),
        _match(
            "CVE-2099-0002", cvss_score=5.0, cvss_severity="MEDIUM",
            cwes=["CWE-200"], epss=_epss(0.1, 0.5, "2026-01-01"),
        ),
        _match(
            "CVE-2099-0003", confidence="medium",
            confidence_reasons=["NVD CPE match with extra condition"],
            cvss_score=6.0, cvss_severity="MEDIUM",
            kev=_kev(date_added="2025-01-01", due_date="2025-01-22",
                     required_action="Mitigate"),
            epss=_epss(0.05, 0.3, "2026-01-01"),
        ),
        _match(
            "CVE-2099-0005", cvss_score=4.0,
            kev=_kev(date_added="2024-01-01", due_date="2024-01-22"),
            epss=_epss(0.2, 0.6, "2026-01-01"),
        ),
    ]
    return _report([_host("vps.example.com", "203.0.113.10", [
        _port(22, ssh, matches),
        _port(8443, nginx_old, []),
        _port(8080, nginx_removed),
    ])])


def _new_report():
    ssh = _service("ssh", "OpenSSH", "9.6p1")
    nginx_new = _service("https", "nginx", "1.31.9")
    matches = [
        _match(
            "CVE-2099-0001", cvss_score=8.1, cvss_severity="HIGH",
            confidence_reasons=["NVD and vendor advisory agree"],
            match_sources=["nvd", "vendor_advisory"],
            vendor_advisories=[
                {"url": "https://example.test/adv-1", "source": "vendor"},
                {"url": "https://example.test/adv-2", "source": "vendor"},
            ],
            kev=_kev(required_action="Apply vendor patch or mitigate"),
            epss=_epss(0.42, 0.91, "2026-01-02"),
        ),
        _match(
            "CVE-2099-0002", cvss_score=5.0, cvss_severity="MEDIUM",
            cwes=["CWE-200"],
            kev=_kev(date_added="2026-02-01", due_date="2026-02-22",
                     required_action="Apply fix"),
        ),
        _match(
            "CVE-2099-0004", cvss_score=9.8, cvss_severity="CRITICAL",
            cwes=["CWE-94"],
            kev=_kev(date_added="2026-03-01", due_date="2026-03-22",
                     required_action="Apply fix"),
            epss=_epss(0.6, 0.95, "2026-02-01"),
        ),
        _match(
            "CVE-2099-0005", cvss_score=4.0,
            kev=_kev(date_added="2024-01-01", due_date="2024-01-22"),
            epss=_epss(0.2, 0.6, "2026-01-01"),
        ),
    ]
    return _report([_host("vps.example.com", "203.0.113.10", [
        _port(22, ssh, matches),
        _port(8443, nginx_new, []),
        _port(443, nginx_new),
    ])], generated_at="2026-12-21T10:00:00Z")


def _ids(entries):
    return [entry.get("cve_id") for entry in entries]


class HostScanDiffTests(unittest.TestCase):
    def test_diff_reports_new_removed_and_changed_sections(self):
        diff = diff_reports(
            _old_report(), _new_report(),
            old_path="old.json", new_path="new.json")
        self.assertEqual(diff["format"], DIFF_FORMAT)
        self.assertEqual(diff["old"], {
            "path": "old.json",
            "target": "vps.example.com",
            "generated_at": "2026-12-20T10:00:00Z",
        })
        self.assertEqual(diff["new"], {
            "path": "new.json",
            "target": "vps.example.com",
            "generated_at": "2026-12-21T10:00:00Z",
        })
        self.assertIn("tracked separately", diff["note"])
        self.assertEqual(diff["summary"], {
            "ports": {"added": 1, "removed": 1, "changed": 1,
                      "unchanged": 1},
            "services": {"added": 1, "removed": 1, "changed": 1,
                         "unchanged": 1},
            "cves": {"added": 1, "removed": 1, "changed": 1,
                     "unchanged": 2},
            "kev": {"added": 2, "removed": 1, "changed": 1,
                    "unchanged": 1},
            "epss": {"added": 1, "removed": 2, "changed": 1,
                     "unchanged": 1},
        })

        ports = diff["ports"]
        self.assertEqual([entry["port"] for entry in ports["added"]], [443])
        self.assertEqual([entry["port"] for entry in ports["removed"]], [8080])
        self.assertEqual(ports["added"][0]["endpoint"],
                         "203.0.113.10:443/tcp")
        self.assertEqual(ports["added"][0]["service"],
                         "https nginx 1.31.9")
        self.assertEqual(ports["removed"][0]["service"],
                         "http nginx 1.24.0")
        self.assertEqual(ports["changed"], [{
            "host": "vps.example.com",
            "ip": "203.0.113.10",
            "port": 8443,
            "protocol": "tcp",
            "endpoint": "203.0.113.10:8443/tcp",
            "state": "open",
            "service": "https nginx 1.31.9",
            "changes": [{
                "field": "service.version",
                "old": "1.31.8",
                "new": "1.31.9",
            }],
        }])

        services = diff["services"]
        self.assertEqual([entry["port"] for entry in services["added"]],
                         [443])
        self.assertEqual([entry["port"] for entry in services["removed"]],
                         [8080])
        self.assertEqual(services["added"][0]["service"],
                         "https nginx 1.31.9")
        self.assertEqual(services["added"][0]["product"], "nginx")
        self.assertEqual(services["changed"][0]["changes"], [{
            "field": "version", "old": "1.31.8", "new": "1.31.9",
        }])

        cves = diff["cves"]
        self.assertEqual(_ids(cves["added"]), ["CVE-2099-0004"])
        self.assertEqual(_ids(cves["removed"]), ["CVE-2099-0003"])
        self.assertEqual(_ids(cves["changed"]), ["CVE-2099-0001"])
        added_cve = cves["added"][0]
        self.assertEqual(added_cve["endpoint"], "203.0.113.10:22/tcp")
        self.assertEqual(added_cve["service"], "ssh OpenSSH 9.6p1")
        self.assertEqual(added_cve["confidence"], "high")
        self.assertEqual(added_cve["cvss_score"], 9.8)
        self.assertEqual(added_cve["cvss_severity"], "CRITICAL")
        self.assertIs(added_cve["kev"], True)
        self.assertEqual(added_cve["epss"], 0.6)
        removed_cve = cves["removed"][0]
        self.assertEqual(removed_cve["confidence"], "medium")
        self.assertEqual(removed_cve["cvss_score"], 6.0)
        self.assertIs(removed_cve["kev"], True)
        changed_cve = cves["changed"][0]
        self.assertEqual(changed_cve["confidence"], "high")
        changes = {item["field"]: item
                   for item in changed_cve["changes"]}
        self.assertEqual(sorted(changes), [
            "confidence_reasons", "cvss_score", "match_sources",
            "vendor_advisories",
        ])
        self.assertEqual(changes["cvss_score"]["old"], 7.5)
        self.assertEqual(changes["cvss_score"]["new"], 8.1)
        self.assertEqual(changes["match_sources"]["old"], ["nvd"])
        self.assertEqual(changes["match_sources"]["new"],
                         ["nvd", "vendor_advisory"])
        self.assertEqual(changes["vendor_advisories"]["new"], [
            "https://example.test/adv-1",
            "https://example.test/adv-2",
        ])

        kev = diff["kev"]
        self.assertEqual(_ids(kev["added"]),
                         ["CVE-2099-0002", "CVE-2099-0004"])
        self.assertEqual(_ids(kev["removed"]), ["CVE-2099-0003"])
        self.assertEqual(_ids(kev["changed"]), ["CVE-2099-0001"])
        self.assertEqual(kev["added"][0]["kev"]["date_added"],
                         "2026-02-01")
        self.assertEqual(kev["added"][0]["kev"]["required_action"],
                         "Apply fix")
        self.assertEqual(kev["changed"][0]["changes"], [{
            "field": "kev.required_action",
            "old": "Apply vendor patch",
            "new": "Apply vendor patch or mitigate",
        }])

        epss = diff["epss"]
        self.assertEqual(_ids(epss["added"]), ["CVE-2099-0004"])
        self.assertEqual(_ids(epss["removed"]),
                         ["CVE-2099-0002", "CVE-2099-0003"])
        self.assertEqual(_ids(epss["changed"]), ["CVE-2099-0001"])
        self.assertEqual(epss["added"][0]["epss"], {
            "score": 0.6, "percentile": 0.95, "date": "2026-02-01",
        })
        self.assertEqual(epss["changed"][0]["changes"], [
            {"field": "epss.score", "old": 0.4, "new": 0.42},
            {"field": "epss.percentile", "old": 0.9, "new": 0.91},
            {"field": "epss.date", "old": "2026-01-01",
             "new": "2026-01-02"},
        ])

    def test_identical_and_stage1_reports_without_cve_data(self):
        report = _report([_host("vps.example.com", "203.0.113.10", [
            _port(22, _service("ssh", "OpenSSH", "9.6p1")),
        ])])
        same = diff_reports(report, json.loads(json.dumps(report)))
        self.assertEqual(same["summary"], {
            "ports": {"added": 0, "removed": 0, "changed": 0,
                      "unchanged": 1},
            "services": {"added": 0, "removed": 0, "changed": 0,
                         "unchanged": 1},
            "cves": {"added": 0, "removed": 0, "changed": 0,
                     "unchanged": 0},
            "kev": {"added": 0, "removed": 0, "changed": 0,
                    "unchanged": 0},
            "epss": {"added": 0, "removed": 0, "changed": 0,
                     "unchanged": 0},
        })
        for key in ("ports", "services", "cves", "kev", "epss"):
            for status in ("added", "removed", "changed"):
                self.assertEqual(same[key][status], [], (key, status))
        markdown = render_markdown(same)
        self.assertEqual(markdown.count("No changes."), 5)
        self.assertIn("| CVE matches | 0 | 0 | 0 | 0 |", markdown)
        document = render_html(same)
        self.assertEqual(document.count("No changes."), 5)
        self.assertNotIn("<h3>", document)
        self.assertIn(
            "<tr><td>Ports</td><td>0</td><td>0</td><td>0</td><td>1</td></tr>",
            document)
        self.assertIn(
            "<tr><td>CVE matches</td><td>0</td><td>0</td><td>0</td>"
            "<td>0</td></tr>", document)

        report_new = _report([_host("vps.example.com", "203.0.113.10", [
            _port(22, _service("ssh", "OpenSSH", "9.6p1")),
            _port(80, _service("http", "nginx", "1.31.9")),
        ])], generated_at="2026-12-21T10:00:00Z")
        stage1 = diff_reports(report, report_new)
        self.assertEqual(_ids(stage1["cves"]["added"]), [])
        self.assertEqual(stage1["summary"]["cves"]["added"], 0)
        self.assertEqual(stage1["summary"]["ports"], {
            "added": 1, "removed": 0, "changed": 0, "unchanged": 1,
        })
        self.assertEqual([entry["port"]
                          for entry in stage1["services"]["added"]], [80])
        self.assertEqual(stage1["services"]["added"][0]["service"],
                         "http nginx 1.31.9")

    def test_render_html_is_standalone_and_complete(self):
        diff = diff_reports(
            _old_report(), _new_report(),
            old_path="old.json", new_path="new.json")
        document = render_html(diff)
        self.assertTrue(document.startswith("<!DOCTYPE html>"))
        self.assertIn('<meta charset="utf-8">', document)
        self.assertIn("<title>XHackGuard Host Scan Diff - vps.example.com"
                      "</title>", document)
        self.assertIn("<style>", document)
        self.assertIn("color-scheme", document)
        lowered = document.lower()
        self.assertNotIn("<link", lowered)
        self.assertNotIn("<script", lowered)
        self.assertNotIn("<iframe", lowered)
        self.assertNotIn("src=", lowered)
        self.assertIn("<h1>Host Scan Diff: vps.example.com</h1>", document)
        self.assertIn("<td>Old report</td>", document)
        self.assertIn("<td>New report</td>", document)
        self.assertIn("<code>old.json</code>", document)
        self.assertIn("<code>new.json</code>", document)
        self.assertIn("2026-12-20T10:00:00Z", document)
        self.assertIn("2026-12-21T10:00:00Z", document)
        self.assertIn("tracked separately", document)
        headings = [
            "<h2>Summary</h2>", "<h2>Ports</h2>", "<h2>Services</h2>",
            "<h2>CVE matches</h2>", "<h2>CISA KEV</h2>", "<h2>EPSS</h2>",
        ]
        positions = [document.index(heading) for heading in headings]
        self.assertEqual(positions, sorted(positions))
        self.assertIn(
            "<tr><td>Ports</td><td>1</td><td>1</td><td>1</td><td>1</td></tr>",
            document)
        self.assertIn(
            "<tr><td>CVE matches</td><td>1</td><td>1</td><td>1</td>"
            "<td>2</td></tr>", document)
        self.assertIn(
            "<tr><td>CISA KEV</td><td>2</td><td>1</td><td>1</td><td>1</td></tr>",
            document)
        self.assertIn(
            "<tr><td>EPSS</td><td>1</td><td>2</td><td>1</td><td>1</td></tr>",
            document)
        self.assertIn("<h3>Added (1)</h3>", document)
        self.assertIn("<h3>Removed (1)</h3>", document)
        self.assertIn("<h3>Changed (1)</h3>", document)
        self.assertIn("<code>203.0.113.10:443/tcp</code>", document)
        self.assertIn("203.0.113.10:443/tcp (vps.example.com) - "
                      "https nginx 1.31.9", document)
        self.assertIn("203.0.113.10:8080/tcp (vps.example.com) - "
                      "http nginx 1.24.0", document)
        self.assertIn("service.version: 1.31.8 -&gt; 1.31.9", document)
        self.assertIn("CVE-2099-0004", document)
        self.assertIn("confidence high", document)
        self.assertIn("CVSS 9.8 CRITICAL", document)
        self.assertIn("CISA KEV", document)
        self.assertIn("EPSS 0.6", document)
        self.assertIn("kev.required_action: Apply vendor patch -&gt; "
                      "Apply vendor patch or mitigate", document)
        self.assertIn("epss.score: 0.4 -&gt; 0.42; epss.percentile: "
                      "0.9 -&gt; 0.91", document)
        self.assertIn("Read-only comparison of two host scan reports.",
                      document)
        self.assertIn("</html>", document)

    def test_render_html_escapes_untrusted_values(self):
        diff = {
            "old": {"path": "<b>old</b>.json",
                    "target": "<script>alert(1)</script>",
                    "generated_at": "<i>now</i>"},
            "new": {"path": "new.json",
                    "target": "<script>alert(2)</script>",
                    "generated_at": "later"},
            "note": "<img src=x onerror=alert(3)>",
            "summary": {"ports": {
                "added": 1, "removed": 0, "changed": 0, "unchanged": 0,
            }},
            "ports": {"added": [{
                "endpoint": "<script>ep</script>",
                "host": "<b>host</b>",
                "service": "svc & <script>x</script>",
            }]},
            "services": {"added": [{
                "endpoint": "h:1/tcp", "host": "h", "service": "x",
                "changes": [{"field": "version",
                             "old": "<b>1</b>", "new": "<i>2</i>"}],
            }]},
            "cves": {"added": [{
                "endpoint": "h:1/tcp", "host": "h",
                "cve_id": "CVE-<script>",
            }]},
            "kev": {}, "epss": {},
        }
        document = render_html(diff)
        lowered = document.lower()
        for raw in ("<script", "<img", "<b>", "<i>", "<link", "<iframe"):
            self.assertNotIn(raw, lowered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", document)
        self.assertIn("&lt;b&gt;old&lt;/b&gt;.json", document)
        self.assertIn("&lt;img src=x onerror=alert(3)&gt;", document)
        self.assertIn("&lt;b&gt;host&lt;/b&gt;", document)
        self.assertIn("&lt;script&gt;ep&lt;/script&gt;", document)
        self.assertIn("version: &lt;b&gt;1&lt;/b&gt; -&gt; &lt;i&gt;2&lt;/i&gt;",
                      document)
        self.assertIn("CVE-&lt;script&gt;", document)
        self.assertIn("No changes.", document)
        self.assertNotIn("<script", document.lower())

    def test_write_html_creates_parents(self):
        diff = diff_reports(_old_report(), _new_report(),
                            old_path="old.json", new_path="new.json")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "diff.html"
            write_html(diff, path)
            self.assertEqual(path.read_text(encoding="utf-8"),
                             render_html(diff))

    def test_load_report_validation_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid = tmp_path / "valid.json"
            valid.write_text(json.dumps(_old_report()), encoding="utf-8")
            self.assertEqual(load_report(valid)["target"], "vps.example.com")

            with self.assertRaises(DiffError) as missing:
                load_report(tmp_path / "missing.json")
            self.assertIn("cannot read", str(missing.exception))

            broken = tmp_path / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(DiffError) as invalid:
                load_report(broken)
            self.assertIn("invalid JSON", str(invalid.exception))

            root_list = tmp_path / "list.json"
            root_list.write_text("[]", encoding="utf-8")
            with self.assertRaises(DiffError) as root:
                load_report(root_list)
            self.assertIn("JSON object", str(root.exception))

            wrong_format = tmp_path / "format.json"
            wrong_format.write_text(json.dumps({"format": "other/1"}),
                                    encoding="utf-8")
            with self.assertRaises(DiffError) as fmt:
                load_report(wrong_format)
            self.assertIn("unsupported report format", str(fmt.exception))

            bad_hosts = tmp_path / "hosts.json"
            bad_hosts.write_text(json.dumps({
                "format": "hostscan-report/1", "hosts": "nope",
            }), encoding="utf-8")
            with self.assertRaises(DiffError) as hosts:
                load_report(bad_hosts)
            self.assertIn("'hosts' must be a list", str(hosts.exception))

    def test_cli_diff_prints_and_writes_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old_path = tmp_path / "old.json"
            new_path = tmp_path / "new.json"
            old_path.write_text(json.dumps(_old_report()), encoding="utf-8")
            new_path.write_text(json.dumps(_new_report()), encoding="utf-8")
            out_dir = tmp_path / "diff-out"
            json_path = tmp_path / "diff.json"
            md_path = tmp_path / "diff.md"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old_path), str(new_path),
                    "--hostscan-out", str(out_dir),
                    "--hostscan-json", str(json_path),
                    "--hostscan-md", str(md_path),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            printed = stdout.getvalue()
            data = json.loads(json_path.read_text(encoding="utf-8"))
            md = md_path.read_text(encoding="utf-8")
            artifact_data = json.loads(
                (out_dir / "host-diff.json").read_text(encoding="utf-8"))
            artifact_md =                 (out_dir / "host-diff.md").read_text(
                    encoding="utf-8")
            artifact_html = (out_dir / "host-diff.html").read_text(
                encoding="utf-8")

        self.assertEqual(artifact_data, data)
        self.assertEqual(artifact_md, md)
        self.assertEqual(artifact_html, render_html(data))
        self.assertEqual(data["format"], DIFF_FORMAT)
        self.assertEqual(data["old"]["path"], str(old_path))
        self.assertEqual(data["new"]["path"], str(new_path))
        self.assertEqual(data["old"]["generated_at"],
                         "2026-12-20T10:00:00Z")
        self.assertEqual(data["new"]["generated_at"],
                         "2026-12-21T10:00:00Z")
        self.assertEqual(data["summary"]["ports"], {
            "added": 1, "removed": 1, "changed": 1, "unchanged": 1,
        })
        self.assertEqual(data["summary"]["cves"], {
            "added": 1, "removed": 1, "changed": 1, "unchanged": 2,
        })

        self.assertIn("Host scan diff", printed)
        self.assertIn(f"Old    : {old_path}  target=vps.example.com  "
                      "generated=2026-12-20T10:00:00Z", printed)
        self.assertIn(f"New    : {new_path}  target=vps.example.com  "
                      "generated=2026-12-21T10:00:00Z", printed)
        self.assertIn("Ports    : +1 -1 ~1  unchanged=1", printed)
        self.assertIn("+ 203.0.113.10:443/tcp (vps.example.com) - "
                      "https nginx 1.31.9", printed)
        self.assertIn("- 203.0.113.10:8080/tcp (vps.example.com) - "
                      "http nginx 1.24.0", printed)
        self.assertIn("~ 203.0.113.10:8443/tcp (vps.example.com) - "
                      "service.version: 1.31.8 -> 1.31.9", printed)
        self.assertIn("Services : +1 -1 ~1  unchanged=1", printed)
        self.assertIn("~ 203.0.113.10:8443/tcp (vps.example.com) - "
                      "version: 1.31.8 -> 1.31.9", printed)
        self.assertIn("CVE      : +1 -1 ~1  unchanged=2", printed)
        self.assertIn(
            "- 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0003 "
            "(confidence medium, CVSS 6 MEDIUM, CISA KEV, EPSS 0.05)",
            printed)
        self.assertIn(
            "+ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0004 "
            "(confidence high, CVSS 9.8 CRITICAL, CISA KEV, EPSS 0.6)",
            printed)
        self.assertIn(
            "~ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0001 - "
            "confidence_reasons: NVD CPE range match -> NVD and vendor "
            "advisory agree; cvss_score: 7.5 -> 8.1; match_sources: nvd -> "
            "nvd, vendor_advisory; vendor_advisories: "
            "https://example.test/adv-1 -> https://example.test/adv-1, "
            "https://example.test/adv-2", printed)
        self.assertIn("KEV      : +2 -1 ~1  unchanged=1", printed)
        self.assertIn(
            "+ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0002 - "
            "added 2026-02-01; due 2026-02-22; ransomware Unknown; "
            "action: Apply fix", printed)
        self.assertIn(
            "~ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0001 - "
            "kev.required_action: Apply vendor patch -> Apply vendor patch "
            "or mitigate", printed)
        self.assertIn("EPSS     : +1 -2 ~1  unchanged=1", printed)
        self.assertIn(
            "+ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0004 - "
            "score 0.6, percentile 0.95, date 2026-02-01", printed)
        self.assertIn(
            "~ 203.0.113.10:22/tcp (vps.example.com) - CVE-2099-0001 - "
            "epss.score: 0.4 -> 0.42; epss.percentile: 0.9 -> 0.91; "
            "epss.date: 2026-01-01 -> 2026-01-02", printed)
        self.assertIn(f"JSON      -> {json_path}", printed)
        self.assertIn(f"MD        -> {md_path}", printed)
        self.assertIn(f"Artifacts -> {out_dir}", printed)

        self.assertTrue(md.startswith("# XHackGuard host scan diff\n"))
        self.assertIn(f"- Old: `{old_path}` (target `vps.example.com`, "
                      "generated 2026-12-20T10:00:00Z)", md)
        self.assertIn("| Ports | 1 | 1 | 1 | 1 |", md)
        self.assertIn("| Services | 1 | 1 | 1 | 1 |", md)
        self.assertIn("| CVE matches | 1 | 1 | 1 | 2 |", md)
        self.assertIn("| CISA KEV | 2 | 1 | 1 | 1 |", md)
        self.assertIn("| EPSS | 1 | 2 | 1 | 1 |", md)
        headings = [
            "## Summary", "## Ports", "## Services", "## CVE matches",
            "## CISA KEV", "## EPSS",
        ]
        positions = [md.index(heading) for heading in headings]
        self.assertEqual(positions, sorted(positions))
        self.assertIn(
            "- `203.0.113.10:443/tcp` (vps.example.com) - "
            "https nginx 1.31.9", md)
        self.assertIn(
            "- `203.0.113.10:8443/tcp` (vps.example.com) - "
            "service.version: 1.31.8 -> 1.31.9", md)
        self.assertIn(
            "- `203.0.113.10:22/tcp` (vps.example.com) - "
            "CVE-2099-0004 (confidence high, CVSS 9.8 CRITICAL, "
            "CISA KEV, EPSS 0.6)", md)
        self.assertIn("kev.required_action: Apply vendor patch -> "
                      "Apply vendor patch or mitigate", md)
        self.assertIn("epss.score: 0.4 -> 0.42; epss.percentile: "
                      "0.9 -> 0.91", md)
        self.assertIn("### Added (1)", md)
        self.assertIn("### Removed (1)", md)
        self.assertIn("### Changed (1)", md)

    def test_cli_diff_writes_html_and_custom_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old_path = tmp_path / "old.json"
            new_path = tmp_path / "new.json"
            old_path.write_text(json.dumps(_old_report()), encoding="utf-8")
            new_path.write_text(json.dumps(_new_report()), encoding="utf-8")
            out_dir = tmp_path / "diff-out"
            html_path = tmp_path / "custom" / "diff.html"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old_path), str(new_path),
                    "--hostscan-out", str(out_dir),
                    "--hostscan-html", str(html_path),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(f"HTML      -> {html_path}", stdout.getvalue())
            default_html = out_dir / "host-diff.html"
            self.assertTrue(default_html.is_file())
            self.assertTrue(html_path.is_file())
            document = html_path.read_text(encoding="utf-8")
            self.assertEqual(document,
                             default_html.read_text(encoding="utf-8"))
            self.assertIn("<title>XHackGuard Host Scan Diff - "
                          "vps.example.com</title>", document)
            self.assertIn("CVE-2099-0004", document)
            self.assertNotIn("<script", document.lower())

            only_html = tmp_path / "only" / "diff.html"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old_path), str(new_path),
                    "--hostscan-html", str(only_html),
                ])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn(f"HTML      -> {only_html}", stdout.getvalue())
            self.assertNotIn("Artifacts ->", stdout.getvalue())
            self.assertTrue(only_html.is_file())

    def test_cli_diff_identical_and_error_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old_path = tmp_path / "old.json"
            new_path = tmp_path / "new.json"
            old_path.write_text(json.dumps(_old_report()), encoding="utf-8")
            new_path.write_text(json.dumps(_new_report()), encoding="utf-8")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                code = main.main([
                    "--hostscan-diff", str(old_path), str(old_path)])
            self.assertEqual(code, 0, stderr.getvalue())
            self.assertIn("No differences between the two reports.",
                          stdout.getvalue())
            self.assertIn("Ports    : +0 -0 ~0  unchanged=3",
                          stdout.getvalue())

            broken = tmp_path / "broken.json"
            broken.write_text("{broken", encoding="utf-8")
            wrong = tmp_path / "wrong.json"
            wrong.write_text(json.dumps({"format": "other/1"}),
                             encoding="utf-8")
            cases = [
                (["--hostscan-diff", str(tmp_path / "missing.json"),
                  str(new_path)], "diff error:"),
                (["--hostscan-diff", str(tmp_path / "missing.json"),
                  str(new_path)], "cannot read"),
                (["--hostscan-diff", str(broken), str(new_path)],
                 "invalid JSON"),
                (["--hostscan-diff", str(wrong), str(new_path)],
                 "unsupported report format"),
                (["--hostscan", "127.0.0.1", "--hostscan-diff",
                  str(old_path), str(new_path)], "cannot be combined"),
            ]
            for argv, needle in cases:
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main(argv)
                self.assertEqual(code, 2, argv)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn(needle, stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
