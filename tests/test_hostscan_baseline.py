"""Baseline and exception tests for Host Scan (pure, no internet)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import main  # noqa: E402
from hostscan import report as report_writer  # noqa: E402
from hostscan.baseline import (  # noqa: E402
    BaselineError,
    ExclusionEntry,
    apply_exclusions,
    exclusion_matches,
    finding_rule_key,
    load_baseline_report,
    load_baseline_sources,
    load_exceptions,
    normalize_rule,
    parse_exceptions_text,
)
from hostscan.gui_backend import (  # noqa: E402
    HostScanInputError,
    build_accepted_rows,
    build_entry_rows,
    entry_summary_text,
    format_accepted_detail,
    format_scan_text,
    parse_scan_request,
    run_host_scan,
    scan_summary_text,
)
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.scanner import HostScanner  # noqa: E402
from hostscan.service import (  # noqa: E402
    ScanInputError,
    execute_scan,
    parse_scan_options,
)


def _smb_service():
    return ServiceInfo(
        name="smb", version="SMB 2.1", confidence=CONFIDENCE_HIGH,
        version_confidence=CONFIDENCE_HIGH,
        reason="SMB2 NEGOTIATE response read (dialect SMB 2.1)",
        evidence="SMB2 NEGOTIATE response: dialect 0x0210 (SMB 2.1)",
        details={"smb_dialect": "SMB 2.1", "smb_signing_enabled": False,
                 "smb_signing_required": False})


def _ftp_service():
    return ServiceInfo(
        name="ftp", confidence=CONFIDENCE_LOW, version_confidence="none",
        reason="port 21/tcp open; banner read",
        evidence="220 (vsFTPd 3.5.3)")


def _fake_scan_for(ports):
    def fake_scan(scanner_self, hosts):
        results = []
        for entry in hosts:
            result = HostResult(target=entry.target, host=entry.host,
                                ip=entry.ip)
            for port, service in ports.items():
                result.ports.append(PortResult(
                    ip=entry.ip, port=port, service=service))
            result.ports.sort(key=lambda item: item.port)
            results.append(result)
        return results
    return fake_scan


def _path(port, finding, host="vps.example.com", ip="203.0.113.10",
          says="smb SMB 2.1", rank=1):
    return {
        "id": f"{ip}:{port}/tcp", "rank": rank, "host": host, "ip": ip,
        "port": port, "protocol": "tcp", "service": says,
        "confidence": finding.get("confidence") or "high",
        "visible": {"endpoint": f"{ip}:{port}/tcp"},
        "findings": [finding],
    }


def _smb_finding():
    return {
        "kind": "exposure", "title": "Exposed SMB file sharing",
        "rule": "smb", "confidence": "high", "rank": 1,
        "confidence_reasons": ["exposure rule"],
        "entry_point": {"status": "candidate", "target": "smb://203.0.113.10:445",
                        "summary": "SMB is reachable."},
        "conditions": [], "impact": {"summary": "SMB exposure.",
                                     "basis": [], "note": ""},
        "safe_evidence": [], "remediation": {"permanent": ["Disable SMB"]},
    }


def _cve_finding(cve_id="CVE-2099-0001", cvss=7.5, severity="HIGH"):
    return {
        "cve_id": cve_id, "confidence": "high", "rank": 1,
        "confidence_reasons": ["feed range match"],
        "entry_point": {"status": "candidate",
                        "target": "mysql://203.0.113.10:3306",
                        "summary": "MySQL is reachable."},
        "conditions": [],
        "impact": {"summary": "Remote flaw.", "cvss_score": cvss,
                   "cvss_severity": severity, "cvss_version": "3.1",
                   "cwes": ["CWE-400"], "kev": None, "epss": None,
                   "basis": [], "note": ""},
        "safe_evidence": [], "remediation": {"permanent": ["Patch MySQL"]},
    }


class NormalizeAndMatchTests(unittest.TestCase):
    def test_rule_aliases_are_normalized(self):
        self.assertEqual(normalize_rule("cve-2021-41773"), "CVE-2021-41773")
        self.assertEqual(normalize_rule("exposure:TLS-Expired"), "tls-expired")
        self.assertEqual(
            normalize_rule("hostscan:exposure:tls-self-signed"),
            "tls-self-signed")
        self.assertEqual(finding_rule_key({"cve_id": "cve-2021-41773"}),
                         "CVE-2021-41773")
        self.assertEqual(finding_rule_key({"rule": "smb"}), "smb")

    def test_host_ip_port_protocol_wildcards(self):
        path = _path(445, _smb_finding())
        finding = path["findings"][0]
        self.assertTrue(exclusion_matches(
            ExclusionEntry(rule="smb", host="vps.example.com", port=445),
            path, finding))
        self.assertTrue(exclusion_matches(
            ExclusionEntry(rule="smb", host="203.0.113.10", port=445),
            path, finding))
        self.assertTrue(exclusion_matches(
            ExclusionEntry(rule="*", host="*", port="*", protocol="*"),
            path, finding))
        self.assertTrue(exclusion_matches(
            ExclusionEntry(rule="smb", ip="203.0.113.10", port="*"),
            path, finding))
        self.assertFalse(exclusion_matches(
            ExclusionEntry(rule="smb", host="other.example.com", port=445),
            path, finding))
        self.assertFalse(exclusion_matches(
            ExclusionEntry(rule="smb", ip="203.0.113.11", port=445),
            path, finding))
        self.assertFalse(exclusion_matches(
            ExclusionEntry(rule="smb", host="vps.example.com", port=446),
            path, finding))
        self.assertFalse(exclusion_matches(
            ExclusionEntry(rule="ftp", host="vps.example.com", port=445),
            path, finding))
        self.assertFalse(exclusion_matches(
            ExclusionEntry(rule="smb", host="vps.example.com", port=445,
                           protocol="udp"), path, finding))


class ExceptionFileTests(unittest.TestCase):
    def test_json_object_and_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "exc.json"
            first.write_text(json.dumps({"exceptions": [
                {"host": "203.0.113.10", "port": 445, "rule": "smb",
                 "reason": "Approved file share"},
                {"cve": "cve-2099-0001", "port": "*", "reason": "Accepted"},
            ]}), encoding="utf-8")
            entries = load_exceptions(first)
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].rule, "smb")
            self.assertEqual(entries[0].port, 445)
            self.assertEqual(entries[0].protocol, "tcp")
            self.assertEqual(entries[0].reason, "Approved file share")
            self.assertEqual(entries[0].source, "exceptions")
            self.assertEqual(entries[1].rule, "CVE-2099-0001")
            self.assertEqual(entries[1].port, "*")
            self.assertEqual(entries[1].host, "*")

            second = Path(tmp) / "list.json"
            second.write_text(json.dumps([
                {"host": "*", "port": 21, "rule": "ftp",
                 "reason": "Legacy host"},
            ]), encoding="utf-8")
            listed = load_exceptions(second)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].rule, "ftp")

    def test_text_lines_with_comments_and_reason(self):
        entries = parse_exceptions_text(
            "# approved\n"
            "vps.example.com 445 smb Approved file share\n"
            "* 21 ftp \"Legacy FTP, until Q3\"\n"
            "\n",
            source_file="exceptions.txt")
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].host, "vps.example.com")
        self.assertEqual(entries[0].port, 445)
        self.assertEqual(entries[0].rule, "smb")
        self.assertEqual(entries[0].reason, "Approved file share")
        self.assertEqual(entries[1].host, "*")
        self.assertEqual(entries[1].port, 21)
        self.assertEqual(entries[1].reason, "Legacy FTP, until Q3")
        self.assertEqual(entries[0].source_file, "exceptions.txt")

    def test_errors_report_field_and_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(folder / "missing.json")
            self.assertEqual(ctx.exception.field, "exceptions")
            self.assertIn("cannot be read", str(ctx.exception))

            bad_json = folder / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(bad_json)
            self.assertEqual(ctx.exception.field, "exceptions")
            self.assertIn("invalid JSON", str(ctx.exception))

            bad_shape = folder / "shape.json"
            bad_shape.write_text(json.dumps({"items": []}), encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(bad_shape)
            self.assertIn("exceptions", str(ctx.exception))

            missing_rule = folder / "norule.json"
            missing_rule.write_text(json.dumps([
                {"host": "vps.example.com", "port": 445},
            ]), encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(missing_rule)
            self.assertIn("needs 'rule' or 'cve'", str(ctx.exception))

            bad_port = folder / "badport.json"
            bad_port.write_text(json.dumps([
                {"rule": "smb", "port": 70000},
            ]), encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(bad_port)
            self.assertIn("port must be a number", str(ctx.exception))

            bad_proto = folder / "badproto.json"
            bad_proto.write_text(json.dumps([
                {"rule": "smb", "protocol": "udp"},
            ]), encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(bad_proto)
            self.assertIn("protocol must be", str(ctx.exception))

            bad_line = folder / "bad.txt"
            bad_line.write_text("vps.example.com 445\n", encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_exceptions(bad_line)
            self.assertIn("bad.txt:1", str(ctx.exception))
            self.assertIn("HOST PORT RULE", str(ctx.exception))


class BaselineReportTests(unittest.TestCase):
    def _report(self):
        return {
            "tool": "XHackGuard Host Scan",
            "format": "hostscan-report/1",
            "target": "vps.example.com",
            "entry_paths": [
                _path(445, _smb_finding()),
                _path(3306, _cve_finding(), says="mysql MySQL 8.0.36"),
            ],
        }

    def test_loads_every_entry_path_finding_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.json"
            data = self._report()
            data["entry_paths"].append(copy.deepcopy(data["entry_paths"][0]))
            path.write_text(json.dumps(data), encoding="utf-8")
            entries = load_baseline_report(path)
        self.assertEqual(len(entries), 2)
        by_rule = {entry.rule: entry for entry in entries}
        self.assertEqual(by_rule["smb"].host, "vps.example.com")
        self.assertEqual(by_rule["smb"].port, 445)
        self.assertEqual(by_rule["smb"].source, "baseline")
        self.assertIn("baseline report", by_rule["smb"].reason.lower())
        self.assertIn("old.json", by_rule["smb"].source_file)
        self.assertEqual(by_rule["CVE-2099-0001"].port, 3306)

    def test_invalid_reports_fail_with_baseline_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            bad_json = folder / "bad.json"
            bad_json.write_text("[broken", encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_baseline_report(bad_json)
            self.assertEqual(ctx.exception.field, "baseline")
            self.assertIn("invalid JSON", str(ctx.exception))

            wrong_format = folder / "fmt.json"
            wrong_format.write_text(json.dumps({"format": "other/1"}),
                                    encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_baseline_report(wrong_format)
            self.assertIn("hostscan-report/1", str(ctx.exception))

            no_paths = folder / "nopaths.json"
            no_paths.write_text(json.dumps({
                "format": "hostscan-report/1", "hosts": [],
            }), encoding="utf-8")
            with self.assertRaises(BaselineError) as ctx:
                load_baseline_report(no_paths)
            self.assertIn("no entry_paths", str(ctx.exception))

    def test_load_both_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = folder / "old.json"
            old.write_text(json.dumps(self._report()), encoding="utf-8")
            exc = folder / "exc.txt"
            exc.write_text("vps.example.com 21 ftp Legacy\n", encoding="utf-8")
            entries, sources = load_baseline_sources(str(old), str(exc))
        self.assertEqual(len(entries), 3)
        self.assertEqual(len(sources), 2)
        self.assertEqual(sources[0]["type"], "baseline_report")
        self.assertEqual(sources[0]["entries"], 2)
        self.assertEqual(sources[1]["type"], "exceptions")
        self.assertEqual(sources[1]["entries"], 1)


class ApplyExclusionsTests(unittest.TestCase):
    def test_accepted_is_marked_removed_and_renumbered(self):
        smb = _path(445, _smb_finding(), rank=1)
        mysql_finding = _cve_finding()
        mysql = _path(3306, mysql_finding, says="mysql MySQL 8.0.36", rank=2)
        entries = [ExclusionEntry(
            rule="smb", host="vps.example.com", port=445,
            reason="Approved file share", source="exceptions",
            source_file="exc.json")]
        active, info = apply_exclusions([smb, mysql], entries,
                                       [{"type": "exceptions",
                                         "path": "exc.json", "entries": 1}])
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["port"], 3306)
        self.assertEqual(active[0]["rank"], 1)
        self.assertEqual(active[0]["findings"][0]["rank"], 1)
        self.assertEqual(active[0]["findings"][0]["cve_id"], "CVE-2099-0001")
        self.assertEqual(info["accepted_count"], 1)
        self.assertEqual(info["entries"], 1)
        self.assertEqual(info["unmatched_count"], 0)
        accepted = info["accepted"][0]
        self.assertEqual(accepted["endpoint"], "vps.example.com:445/tcp")
        self.assertEqual(accepted["rule"], "smb")
        self.assertEqual(accepted["title"], "Exposed SMB file sharing")
        self.assertEqual(accepted["reason"], "Approved file share")
        self.assertEqual(accepted["source"], "exceptions")
        self.assertEqual(accepted["source_file"], "exc.json")
        finding = accepted["finding"]
        self.assertTrue(finding["accepted"])
        self.assertEqual(finding["suppression"]["kind"], "external")
        self.assertEqual(finding["suppression"]["reason"],
                         "Approved file share")

    def test_card_left_without_findings_is_dropped_and_unmatched_tracked(self):
        smb = _path(445, _smb_finding())
        ftp = _path(21, {
            "kind": "exposure", "title": "Exposed FTP service",
            "rule": "ftp", "confidence": "low", "rank": 1,
            "impact": {"summary": "FTP exposure."},
        }, says="ftp", rank=2)
        entries = [
            ExclusionEntry(rule="smb", host="*", port="*", reason="ok"),
            ExclusionEntry(rule="ftp", host="other.example.com", port=21,
                           reason="other host"),
        ]
        active, info = apply_exclusions([smb, ftp], entries)
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["port"], 21)
        self.assertEqual(active[0]["rank"], 1)
        self.assertEqual(info["accepted_count"], 1)
        self.assertEqual(info["unmatched_count"], 1)
        self.assertEqual(info["unmatched"][0]["rule"], "ftp")
        self.assertIn("other.example.com", info["unmatched"][0]["host"])

        none_active, all_accepted = apply_exclusions(
            [smb], [ExclusionEntry(rule="smb", host="*", port="*")])
        self.assertEqual(none_active, [])
        self.assertEqual(all_accepted["accepted_count"], 1)

    def test_without_entries_returns_original_paths_and_none(self):
        paths = [_path(445, _smb_finding())]
        active, info = apply_exclusions(paths, [], [])
        self.assertEqual(active, paths)
        self.assertIsNone(info)

    def test_multiple_findings_on_one_card_keep_remaining(self):
        card = _path(445, _smb_finding())
        tls = {
            "kind": "exposure", "title": "Self-signed TLS certificate",
            "rule": "tls-self-signed", "confidence": "high", "rank": 2,
            "impact": {"summary": "TLS exposure."},
        }
        card["findings"].append(tls)
        active, info = apply_exclusions(
            [card], [ExclusionEntry(rule="smb", host="*", port="*")])
        self.assertEqual(len(active), 1)
        self.assertEqual(len(active[0]["findings"]), 1)
        self.assertEqual(active[0]["findings"][0]["rule"], "tls-self-signed")
        self.assertEqual(active[0]["findings"][0]["rank"], 1)
        self.assertEqual(active[0]["confidence"], "high")
        self.assertEqual(info["accepted_count"], 1)


class ReportAndThresholdTests(unittest.TestCase):
    def _payload_with_baseline(self):
        smb = _path(445, _smb_finding())
        mysql = _path(3306, _cve_finding(), says="mysql MySQL 8.0.36", rank=2)
        entries = [ExclusionEntry(
            rule="smb", host="vps.example.com", port=445,
            reason="Approved file share", source="exceptions",
            source_file="exc.json")]
        active, info = apply_exclusions([smb, mysql], entries)
        report = HostScanReport(
            target="vps.example.com", hosts=[], entry_paths=active,
            entry_summary={"totals": {"paths": 1, "findings": 1, "kev": 0,
                                      "by_confidence": {"high": 1,
                                                        "medium": 0,
                                                        "low": 0}},
                           "by_kind": {"cve": 1, "exposure": 0}},
            baseline=info, notes=["test note"])
        return report.to_dict()

    def test_fail_on_skips_accepted_findings(self):
        payload = self._payload_with_baseline()
        result = report_writer.evaluate_fail_on(payload, "any")
        self.assertEqual(result["hits"], 1)
        self.assertEqual(result["total_findings"], 1)
        self.assertTrue(result["exceeded"])

        payload["entry_paths"] = []
        clean = report_writer.evaluate_fail_on(payload, "any")
        self.assertEqual(clean["hits"], 0)
        self.assertEqual(clean["total_findings"], 0)
        self.assertFalse(clean["exceeded"])

        marked = copy.deepcopy(payload)
        finding = _smb_finding()
        finding["accepted"] = True
        marked["entry_paths"] = [_path(445, finding)]
        skipped = report_writer.evaluate_fail_on(marked, "any")
        self.assertEqual(skipped["hits"], 0)
        self.assertEqual(skipped["total_findings"], 0)

    def test_sarif_has_suppressed_accepted_result(self):
        payload = self._payload_with_baseline()
        sarif = report_writer.build_sarif(payload)
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        active = [item for item in run["results"]
                  if not item["properties"].get("accepted")]
        accepted = [item for item in run["results"]
                    if item["properties"].get("accepted")]
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["ruleId"], "CVE-2099-0001")
        self.assertNotIn("suppressions", active[0])
        self.assertEqual(len(accepted), 1)
        result = accepted[0]
        self.assertEqual(result["ruleId"], "hostscan:exposure:smb")
        self.assertEqual(result["suppressions"][0]["kind"], "external")
        self.assertEqual(result["suppressions"][0]["justification"],
                         "Approved file share")
        self.assertEqual(
            result["suppressions"][0]["properties"]["source"], "exceptions")
        self.assertEqual(result["properties"]["baseline_source"],
                         "exceptions")
        self.assertEqual(run["properties"]["total_findings"], 1)
        self.assertEqual(run["properties"]["accepted_findings"], 1)
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {"CVE-2099-0001",
                                    "hostscan:exposure:smb"})

    def test_markdown_lists_baseline_and_keeps_it_out_of_jalur_masuk(self):
        payload = self._payload_with_baseline()
        active, info = apply_exclusions(
            [_path(445, _smb_finding())],
            [ExclusionEntry(rule="smb", host="vps.example.com", port=445,
                            reason="Approved file share",
                            source="exceptions", source_file="exc.json")])
        report = HostScanReport(
            target="vps.example.com", hosts=[], entry_paths=active,
            entry_summary={"totals": {"paths": 0, "findings": 0, "kev": 0,
                                      "by_confidence": {"high": 0,
                                                        "medium": 0,
                                                        "low": 0}},
                           "by_kind": {"cve": 0, "exposure": 0}},
            baseline=info, notes=[])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            report_writer.write_markdown(report, path)
            md = path.read_text(encoding="utf-8")
        self.assertIn("## Baseline and exclusions", md)
        self.assertIn("Accepted findings: 1", md)
        self.assertIn("excluded from Jalur Masuk and fail-on", md)
        self.assertIn("Approved file share", md)
        self.assertIn("vps.example.com:445/tcp", md)
        self.assertIn("exceptions", md)
        self.assertNotIn(
            "#### Exposed SMB file sharing - finding confidence", md)
        self.assertTrue(payload["baseline"]["accepted"][0]["finding"]["accepted"])


class ServiceScanBaselineTests(unittest.TestCase):
    def test_scan_with_baseline_and_exceptions(self):
        fake_scan = _fake_scan_for({445: _smb_service(), 21: _ftp_service()})
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old_report = folder / "old.json"
            old_data = {
                "format": "hostscan-report/1", "target": "127.0.0.1",
                "entry_paths": [_path(445, _smb_finding(), host="127.0.0.1",
                                      ip="127.0.0.1")],
            }
            old_report.write_text(json.dumps(old_data), encoding="utf-8")
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                options = parse_scan_options(
                    target="127.0.0.1", ports_spec="21,445",
                    out_dir="scan-base", baseline_report="old.json",
                    fail_on="any", base_dir=tmp)
                outcome = execute_scan(options)
            payload = outcome.payload
            active_ports = [path["port"] for path in payload["entry_paths"]]
            self.assertEqual(active_ports, [21])
            self.assertEqual(payload["baseline"]["accepted_count"], 1)
            self.assertEqual(payload["baseline"]["entries"], 1)
            self.assertEqual(
                payload["baseline"]["sources"][0]["type"], "baseline_report")
            self.assertEqual(
                payload["entry_summary"]["totals"]["findings"], 1)
            self.assertEqual(outcome.threshold_hits, 1)
            self.assertTrue(outcome.threshold_exceeded)
            written = json.loads(
                (folder / "scan-base" / "host-report.json").read_text(
                    encoding="utf-8"))
            self.assertEqual(written["baseline"]["accepted_count"], 1)
            self.assertTrue(any("Baseline/exclusions" in note
                                for note in payload["notes"]))

            exc = folder / "exc.txt"
            exc.write_text("127.0.0.1 21 ftp Approved legacy FTP\n",
                           encoding="utf-8")
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                options = parse_scan_options(
                    target="127.0.0.1", ports_spec="21,445",
                    out_dir="scan-all", baseline_report="old.json",
                    exceptions_file="exc.txt", fail_on="any",
                    base_dir=tmp)
                outcome = execute_scan(options)
            payload = outcome.payload
            self.assertEqual(payload["entry_paths"], [])
            self.assertEqual(payload["entry_summary"]["totals"]["paths"], 0)
            self.assertEqual(payload["baseline"]["accepted_count"], 2)
            self.assertEqual(payload["baseline"]["entries"], 2)
            self.assertFalse(outcome.threshold_exceeded)
            self.assertEqual(outcome.threshold_hits, 0)

    def test_missing_or_invalid_baseline_inputs_use_fields(self):
        fake_scan = _fake_scan_for({445: _smb_service()})
        with tempfile.TemporaryDirectory() as tmp:
            no_scan = mock.Mock(side_effect=AssertionError("scan should not run"))
            with mock.patch.object(HostScanner, "scan", new=no_scan):
                with self.assertRaises(ScanInputError) as ctx:
                    execute_scan(parse_scan_options(
                        target="127.0.0.1", ports_spec="445",
                        out_dir="scan", baseline_report="missing.json",
                        base_dir=tmp))
            self.assertEqual(ctx.exception.field, "baseline")
            self.assertIn("cannot be read", str(ctx.exception))

            bad = Path(tmp) / "bad.txt"
            bad.write_text("127.0.0.1 445\n", encoding="utf-8")
            with mock.patch.object(HostScanner, "scan", new=no_scan):
                with self.assertRaises(ScanInputError) as ctx:
                    execute_scan(parse_scan_options(
                        target="127.0.0.1", ports_spec="445",
                        out_dir="scan", exceptions_file="bad.txt",
                        base_dir=tmp))
            self.assertEqual(ctx.exception.field, "exceptions")
            self.assertIn("HOST PORT RULE", str(ctx.exception))


class BaselineGuiBackendTests(unittest.TestCase):
    def test_parse_request_passes_baseline_fields(self):
        request = parse_scan_request(
            target="127.0.0.1", ports_spec="445,21",
            baseline_report="old.json", exceptions_file="exc.txt")
        self.assertEqual(request.baseline_report, "old.json")
        self.assertEqual(request.exceptions_file, "exc.txt")

    def test_scan_with_baseline_logs_and_rows(self):
        fake_scan = _fake_scan_for({445: _smb_service(), 21: _ftp_service()})
        logs = []
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = folder / "old.json"
            old.write_text(json.dumps({
                "format": "hostscan-report/1", "target": "127.0.0.1",
                "entry_paths": [_path(445, _smb_finding(), host="127.0.0.1",
                                      ip="127.0.0.1")],
            }), encoding="utf-8")
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="21,445",
                out_dir="scan", baseline_report="old.json",
                fail_on="any", base_dir=tmp)
            with mock.patch.object(HostScanner, "scan", new=fake_scan):
                result = run_host_scan(request, on_log=logs.append)
            payload = result.payload
        self.assertEqual(payload["baseline"]["accepted_count"], 1)
        self.assertEqual([row["port"] for row in build_entry_rows(payload)],
                         [21])
        accepted_rows = build_accepted_rows(payload)
        self.assertEqual(len(accepted_rows), 1)
        row = accepted_rows[0]
        self.assertEqual(row["host"], "127.0.0.1")
        self.assertEqual(row["port"], 445)
        self.assertEqual(row["finding"], "Exposed SMB file sharing")
        self.assertEqual(row["source"], "baseline")
        detail = format_accepted_detail(row["item"])
        self.assertIn("Accepted finding", detail)
        self.assertIn("excluded from Jalur Masuk and fail-on", detail)
        self.assertIn("Present in baseline report", detail)
        self.assertIn("Reason:", detail)
        summary = scan_summary_text(payload)
        self.assertIn("Accepted: 1", summary)
        text = format_scan_text(payload)
        self.assertIn("Baseline: entries=1  accepted=1  unmatched=0", text)
        self.assertIn("accepted  127.0.0.1:445/tcp", text)
        self.assertIn("accepted=1", entry_summary_text(
            result.entry_summary, len(result.entry_paths), 1))
        self.assertTrue(any(line.startswith("Baseline: entries=1")
                            for line in logs))
        self.assertTrue(any("accepted  127.0.0.1:445/tcp" in line
                            for line in logs))
        self.assertEqual(result.threshold_hits, 1)

    def test_gui_input_error_for_missing_exceptions(self):
        with tempfile.TemporaryDirectory() as tmp:
            request = parse_scan_request(
                target="127.0.0.1", ports_spec="445", out_dir="scan",
                exceptions_file="missing.txt", base_dir=tmp)
            with self.assertRaises(HostScanInputError) as ctx:
                run_host_scan(request)
        self.assertEqual(ctx.exception.field, "exceptions")


class BaselineCliTests(unittest.TestCase):
    def _fake_two_ports(self):
        return _fake_scan_for({445: _smb_service(), 21: _ftp_service()})

    def test_cli_baseline_and_exceptions(self):
        fake_scan = self._fake_two_ports()
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            old = folder / "old.json"
            old.write_text(json.dumps({
                "format": "hostscan-report/1", "target": "127.0.0.1",
                "entry_paths": [_path(445, _smb_finding(), host="127.0.0.1",
                                      ip="127.0.0.1")],
            }), encoding="utf-8")
            exc = folder / "exc.json"
            exc.write_text(json.dumps({"exceptions": [
                {"host": "127.0.0.1", "port": 21, "rule": "ftp",
                 "reason": "Approved legacy FTP"},
            ]}), encoding="utf-8")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "21,445",
                        "--hostscan-out", str(folder / "scan1"),
                        "--hostscan-baseline", str(old),
                        "--hostscan-fail-on", "any",
                    ])
            self.assertEqual(code, 1, stderr.getvalue())
            printed = stdout.getvalue()
            self.assertIn("Baseline: entries=1  accepted=1  unmatched=0",
                          printed)
            self.assertIn("accepted  127.0.0.1:445/tcp", printed)
            self.assertIn("FAIL      : fail-on=any matched 1 finding(s)",
                          printed)
            self.assertIn("Jalur Masuk: paths=1  findings=1", printed)
            self.assertIn("accepted=1", printed)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "21,445",
                        "--hostscan-out", str(folder / "scan2"),
                        "--hostscan-baseline", str(old),
                        "--hostscan-exceptions", str(exc),
                        "--hostscan-sarif", str(folder / "scan.sarif"),
                        "--hostscan-fail-on", "any",
                    ])
            self.assertEqual(code, 0, stderr.getvalue())
            printed = stdout.getvalue()
            self.assertIn("Baseline: entries=2  accepted=2  unmatched=0",
                          printed)
            self.assertIn("accepted  127.0.0.1:21/tcp", printed)
            self.assertIn("Approved legacy FTP", printed)
            self.assertIn(
                "PASS      : fail-on=any; no finding at or above threshold "
                "(2 accepted excluded)", printed)
            self.assertIn("Jalur Masuk: paths=0  findings=0", printed)
            data = json.loads((folder / "scan2" / "host-report.json")
                              .read_text(encoding="utf-8"))
            self.assertEqual(data["entry_paths"], [])
            self.assertEqual(data["baseline"]["accepted_count"], 2)
            sarif = json.loads((folder / "scan.sarif").read_text(
                encoding="utf-8"))
            run = sarif["runs"][0]
            self.assertEqual(len(run["results"]), 2)
            self.assertTrue(all(item.get("suppressions")
                                for item in run["results"]))
            self.assertEqual(run["properties"]["total_findings"], 0)
            self.assertEqual(run["properties"]["accepted_findings"], 2)

    def test_cli_error_mentions_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            for flag, name in (("--hostscan-exceptions", "missing.txt"),
                               ("--hostscan-baseline", "missing.json")):
                with self.subTest(flag=flag):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with contextlib.redirect_stdout(stdout), \
                            contextlib.redirect_stderr(stderr):
                        code = main.main([
                            "--hostscan", "127.0.0.1",
                            "--hostscan-ports", "445",
                            "--hostscan-out", str(Path(tmp) / "scan"),
                            flag, str(Path(tmp) / name),
                        ])
                    self.assertEqual(code, 2)
                    self.assertIn(flag, stderr.getvalue())
                    self.assertFalse((Path(tmp) / "scan").exists())


if __name__ == "__main__":
    unittest.main()
