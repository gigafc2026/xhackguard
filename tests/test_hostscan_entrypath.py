"""Tests for Jalur Masuk (entry paths) built from server findings."""

from __future__ import annotations

import contextlib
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
from hostscan.cli import _print_entry_summary  # noqa: E402
from hostscan.entrypath import build_entry_paths, summarize_entry_paths  # noqa: E402
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CveAssessment,
    CveMatch,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.report import write_json, write_markdown  # noqa: E402

OBSERVED_AT = 100.0
OBSERVED_TEXT = "1970-01-01T00:01:40Z"
NGINX_ADVISORY = "https://nginx.org/en/security_advisories.html"
OPENBSD_ADVISORY = "https://www.openbsd.org/errata.html"


def _match(cve_id, **overrides):
    data = {
        "cve_id": cve_id,
        "description": (
            "A remote flaw allows an attacker to affect the service."),
        "confidence": CONFIDENCE_HIGH,
        "confidence_reasons": ["NVD CPE range match"],
        "cvss_score": 7.5,
        "cvss_severity": "HIGH",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_version": "3.1",
        "cwes": ["CWE-400"],
        "match_sources": ["nvd"],
        "matched_entry": {
            "kind": "range",
            "version": "*",
            "wildcard": False,
            "conditional": False,
            "bounds": {
                "version_start_including": "9.0",
                "version_end_excluding": "9.8",
            },
        },
        "vendor_advisories": [],
        "references": [],
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }
    data.update(overrides)
    return CveMatch(**data)


def _nginx_service():
    return ServiceInfo(
        name="https", product="nginx", version="1.31.8",
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="HTTP Server header on TLS",
        evidence="HTTP/1.1 200 OK\nServer: nginx/1.31.8",
        tls={
            "version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "alpn": "h2",
        },
        details={"server_header": "nginx/1.31.8"},
    )


def _ssh_service():
    return ServiceInfo(
        name="ssh", product="OpenSSH", version="9.6p1",
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
        reason="SSH banner read",
        evidence="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
        details={"comment": "Ubuntu-3ubuntu13.5"},
    )


def _sample_hosts():
    nginx_match = _match(
        "CVE-2026-123633",
        confidence_reasons=[
            "NVD and vendor advisory agree",
            "Vendor advisory range confirms the version",
        ],
        cvss_score=9.1, cvss_severity="CRITICAL", cwes=["CWE-416"],
        match_sources=["nvd", "vendor_advisory"],
        matched_entry={
            "kind": "range",
            "version": "*",
            "wildcard": False,
            "conditional": False,
            "bounds": {
                "version_start_including": "1.28.0",
                "version_end_excluding": "1.31.9",
            },
            "vendor_affected_ranges": [["1.29.0", "1.31.8"]],
        },
        vendor_advisories=[{
            "source": "nginx.org",
            "title": "Use-after-free in HTTP/2",
            "url": NGINX_ADVISORY,
            "tags": ["Vendor Advisory"],
        }],
        kev={
            "date_added": "2026-12-05",
            "due_date": "2026-12-26",
            "required_action": "Apply vendor mitigations",
            "ransomware": "Unknown",
        },
        epss={"score": 0.42, "percentile": 0.91, "date": "2026-12-20"},
    )
    ssh_matches = [
        _match(
            "CVE-2099-0003", confidence=CONFIDENCE_LOW,
            confidence_reasons=["NVD wildcard-only CPE match"],
            cvss_score=10.0, cvss_severity="CRITICAL",
            match_sources=["nvd"],
            matched_entry={"kind": "wildcard", "wildcard": True,
                           "conditional": False,
                           "vendor_affected_ranges": []},
            kev={"date_added": "2026-01-01", "due_date": "2026-01-22",
                 "required_action": "", "ransomware": "Known"},
            epss={"score": 0.9, "percentile": 0.99, "date": "2026-01-02"},
        ),
        _match(
            "CVE-2099-0002", confidence=CONFIDENCE_MEDIUM,
            confidence_reasons=["NVD CPE matches with extra platform condition"],
            cvss_score=6.5, cvss_severity="MEDIUM",
            matched_entry={
                "kind": "range", "version": "*", "wildcard": False,
                "conditional": True,
                "bounds": {"version_start_including": "9.0",
                           "version_end_including": "9.6"},
            },
        ),
        _match(
            "CVE-2099-0001", cvss_score=5.0, cvss_severity="MEDIUM",
            matched_entry={
                "kind": "range", "version": "*", "wildcard": False,
                "conditional": False,
                "bounds": {"version_start_including": "9.0",
                           "version_end_excluding": "9.7"},
            },
            epss={"score": 0.1, "percentile": 0.4, "date": "2026-01-02"},
        ),
        _match(
            "CVE-2099-0004", cvss_score=7.0, cvss_severity="HIGH",
            confidence_reasons=["NVD and vendor advisory agree"],
            match_sources=["nvd", "vendor_advisory"],
            matched_entry={
                "kind": "range", "version": "*", "wildcard": False,
                "conditional": False,
                "bounds": {"version_start_including": "8.6",
                           "version_end_excluding": "9.8"},
                "vendor_affected_ranges": [["8.6", "9.7"]],
            },
            vendor_advisories=[{
                "source": "openbsd.org",
                "title": "OpenSSH signal handler race",
                "url": OPENBSD_ADVISORY,
            }],
            kev={"date_added": "2024-07-04", "due_date": "2024-07-25",
                 "required_action": "Apply OpenSSH patch",
                 "ransomware": "Unknown"},
            epss={"score": 0.974, "percentile": 0.999, "date": "2026-01-02"},
        ),
    ]
    host = HostResult(target="vps.example.com", host="vps.example.com",
                      ip="203.0.113.10")
    host.ports = [
        PortResult(
            ip="203.0.113.10", port=8443, service=_nginx_service(),
            cve=CveAssessment(
                checked=True, product="f5:nginx", version="1.31.8",
                matches=[nginx_match])),
        PortResult(
            ip="203.0.113.10", port=22, service=_ssh_service(),
            cve=CveAssessment(
                checked=True, product="openbsd:openssh", version="9.6p1",
                matches=ssh_matches)),
        PortResult(
            ip="203.0.113.10", port=8080,
            service=ServiceInfo(
                name="http", product="nginx", version="1.31.8",
                confidence=CONFIDENCE_HIGH,
                version_confidence=CONFIDENCE_HIGH),
            cve=CveAssessment(checked=True, product="f5:nginx",
                              version="1.31.8", matches=[])),
        PortResult(ip="203.0.113.10", port=445),
        PortResult(
            ip="203.0.113.10", port=2222, service=_ssh_service(),
            cve=CveAssessment(checked=False, reason="feed missing")),
    ]
    return [host]


def _evidence_by_label(finding):
    return {item["label"]: item for item in finding["safe_evidence"]}


class EntryPathBuilderTests(unittest.TestCase):
    def test_entry_paths_follow_attacker_order_and_confidence(self):
        hosts = _sample_hosts()
        ssh_port = hosts[0].ports[1]
        original_matches = list(ssh_port.cve.matches)
        paths = build_entry_paths(hosts, observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)

        # Only checked services with CVE matches become cards.
        self.assertEqual(len(paths), 2)
        nginx_path, ssh_path = paths
        self.assertEqual(nginx_path["rank"], 1)
        self.assertEqual(ssh_path["rank"], 2)
        self.assertEqual(nginx_path["findings"][0]["cve_id"],
                         "CVE-2026-123633")
        self.assertEqual(nginx_path["host"], "vps.example.com")
        self.assertEqual(nginx_path["ip"], "203.0.113.10")
        self.assertEqual(nginx_path["port"], 8443)
        self.assertEqual(nginx_path["service"], "https nginx 1.31.8")
        self.assertEqual(nginx_path["confidence"], CONFIDENCE_HIGH)
        self.assertEqual(ssh_path["port"], 22)
        self.assertEqual(ssh_path["service"], "ssh OpenSSH 9.6p1")

        visible = nginx_path["visible"]
        self.assertEqual(visible["endpoint"], "203.0.113.10:8443/tcp")
        self.assertEqual(visible["observed_at"], OBSERVED_TEXT)
        self.assertIn("from the scan point", visible["summary"])
        self.assertIn("not proof of global internet exposure",
                      visible["summary"])
        self.assertIn("Server: nginx/1.31.8", visible["banner"])
        self.assertEqual(visible["tls"]["version"], "TLSv1.3")
        self.assertEqual(visible["service_confidence"], CONFIDENCE_HIGH)
        self.assertEqual(visible["version_confidence"], CONFIDENCE_HIGH)

        # Finding sections stay in the designed order.
        finding = nginx_path["findings"][0]
        self.assertEqual(
            list(finding.keys())[:8],
            ["cve_id", "confidence", "confidence_reasons",
             "entry_point", "conditions", "impact", "safe_evidence",
             "remediation"])
        self.assertEqual(finding["rank"], 1)
        self.assertEqual(finding["confidence"], CONFIDENCE_HIGH)
        entry = finding["entry_point"]
        self.assertEqual(entry["status"], "candidate")
        self.assertEqual(entry["target"], "https://vps.example.com:8443/")
        self.assertEqual(entry["advisory_focus"],
                         "Use-after-free in HTTP/2")
        self.assertIn("Candidate entry", entry["summary"])
        self.assertIn("Not confirmed by exploitation", entry["note"])

        statuses = [item["status"] for item in finding["conditions"]]
        self.assertEqual(statuses.count("observed"), 2)
        self.assertEqual(statuses.count("not_applicable"), 1)
        self.assertGreaterEqual(statuses.count("unknown"), 4)
        texts = " ".join(item["text"] for item in finding["conditions"])
        self.assertIn("from the scan point", texts)
        self.assertIn("Banner version matches CVE-2026-123633", texts)
        self.assertIn("No extra NVD platform condition", texts)
        self.assertIn("affected feature, module, or configuration", texts)
        self.assertIn("did not test it", texts)

        impact = finding["impact"]
        self.assertIn("A remote flaw allows an attacker", impact["summary"])
        self.assertEqual(impact["cvss_score"], 9.1)
        self.assertEqual(impact["cvss_severity"], "CRITICAL")
        self.assertEqual(impact["kev"]["date_added"], "2026-12-05")
        self.assertAlmostEqual(impact["epss"]["score"], 0.42)
        self.assertIn("CVSS 9.1 CRITICAL (v3.1)", impact["basis"])
        self.assertIn("CISA KEV (added 2026-12-05)", impact["basis"])
        self.assertIn("EPSS 0.420", impact["basis"])
        self.assertIn("not tested for exploitation", impact["note"])

        evidence = _evidence_by_label(finding)
        self.assertIn("Passive service evidence", evidence)
        self.assertIn("Server: nginx/1.31.8",
                      evidence["Passive service evidence"]["value"])
        self.assertIn("TLS observation", evidence)
        self.assertEqual(evidence["Reachable from the scan point"]["source"],
                         "host scan")
        self.assertIn("nginx 1.31.8 matches CVE-2026-123633",
                      evidence["Version match"]["value"])
        self.assertIn("NVD and vendor advisory agree",
                      evidence["Match basis"]["value"])
        range_text = evidence["Version range check"]["value"]
        self.assertIn("NVD CPE range: >= 1.28.0, < 1.31.9", range_text)
        self.assertIn("Vendor advisory range: 1.29.0 - 1.31.8", range_text)
        self.assertEqual(evidence["CISA KEV"]["kind"], "intel")
        self.assertIn("added 2026-12-05", evidence["CISA KEV"]["value"])
        self.assertIn("Apply vendor mitigations", evidence["CISA KEV"]["value"])
        self.assertIn("score 0.420", evidence["EPSS"]["value"])
        self.assertEqual(evidence["Vendor advisory (nginx.org)"]["url"],
                         NGINX_ADVISORY)
        self.assertEqual(evidence["NVD"]["url"],
                         "https://nvd.nist.gov/vuln/detail/CVE-2026-123633")
        safety = evidence["Not performed"]
        self.assertEqual(safety["kind"], "safety")
        self.assertIn("No exploit payload", safety["value"])
        self.assertIn("No exploit payload, login attempt, brute force",
                      safety["value"])

        remediation = finding["remediation"]
        self.assertEqual(remediation["kev_required_action"],
                         "Apply vendor mitigations")
        self.assertTrue(remediation["permanent"][0].startswith(
            "CISA KEV required action: Apply vendor mitigations"))
        self.assertTrue(any(
            "Upgrade or patch nginx 1.31.8 to a vendor-fixed release for "
            "CVE-2026-123633" in item for item in remediation["permanent"]))
        self.assertTrue(any("known exploited" in item
                            for item in remediation["mitigation"]))
        self.assertTrue(any("Disable unused modules" in item
                            for item in remediation["mitigation"]))
        self.assertEqual(remediation["sources"], [
            NGINX_ADVISORY,
            "https://nvd.nist.gov/vuln/detail/CVE-2026-123633",
        ])
        self.assertEqual(len(remediation["verify"]), 3)
        self.assertIn("does not guess", remediation["note"])

        # SSH card: confidence first, then conditions, KEV, CVSS, EPSS.
        ssh_findings = ssh_path["findings"]
        self.assertEqual(
            [item["cve_id"] for item in ssh_findings],
            ["CVE-2099-0004", "CVE-2099-0001", "CVE-2099-0002",
             "CVE-2099-0003"])
        self.assertEqual([item["rank"] for item in ssh_findings], [1, 2, 3, 4])
        self.assertEqual([item.cve_id for item in ssh_port.cve.matches],
                         [item.cve_id for item in original_matches])
        top_ssh = ssh_findings[0]
        self.assertEqual(top_ssh["entry_point"]["target"],
                         "ssh://vps.example.com:22")
        self.assertEqual(top_ssh["entry_point"]["advisory_focus"],
                         "OpenSSH signal handler race")
        ssh_evidence = _evidence_by_label(top_ssh)
        self.assertIn("Vendor advisory range: 8.6 - 9.7",
                      ssh_evidence["Version range check"]["value"])
        self.assertIn("Distribution/build suffix present",
                      " ".join(item["text"]
                               for item in top_ssh["conditions"]))
        self.assertTrue(any("Limit SSH access by source address" in item
                            for item in top_ssh["remediation"]["mitigation"]))
        self.assertTrue(top_ssh["remediation"]["permanent"][0].startswith(
            "CISA KEV required action: Apply OpenSSH patch"))

        medium = ssh_findings[2]
        self.assertEqual(medium["confidence"], CONFIDENCE_MEDIUM)
        medium_statuses = [item["status"] for item in medium["conditions"]]
        self.assertNotIn("not_applicable", medium_statuses)
        self.assertIn("Extra platform conditions in the matched NVD "
                      "configuration are met.",
                      " ".join(item["text"] for item in medium["conditions"]))
        low = ssh_findings[3]
        self.assertEqual(low["confidence"], CONFIDENCE_LOW)
        low_texts = " ".join(item["text"] for item in low["conditions"])
        self.assertIn("product wildcard or low-confidence lead", low_texts)
        self.assertIn("installed version is inside the affected range",
                      low_texts)
        self.assertTrue(low["remediation"]["permanent"][0].startswith(
            "Verify the exact product and installed version first"))
        self.assertTrue(low["remediation"]["verify"][0].startswith(
            "Confirm the exact installed version through an authorised"))

        self.assertTrue(summary["enabled"])
        self.assertIn("not proof of exploitability", summary["note"])
        self.assertEqual(summary["totals"], {
            "paths": 2,
            "findings": 5,
            "kev": 3,
            "by_confidence": {"high": 3, "medium": 1, "low": 1},
        })
        self.assertEqual(summary["by_kind"], {"cve": 5, "exposure": 0})

    def test_build_entry_paths_skips_services_without_findings(self):
        host = HostResult(target="example.test", host="example.test",
                          ip="198.51.100.7")
        host.ports = [
            PortResult(ip="198.51.100.7", port=80),
            PortResult(
                ip="198.51.100.7", port=443,
                service=ServiceInfo(
                    name="https", product="nginx", version="1.31.8",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH),
                cve=CveAssessment(checked=True, matches=[])),
            PortResult(
                ip="198.51.100.7", port=22,
                service=ServiceInfo(
                    name="ssh", product="OpenSSH", version="9.6p1",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH),
                cve=CveAssessment(checked=False, reason="no feed data")),
        ]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        self.assertEqual(paths, [])
        summary = summarize_entry_paths(paths)
        self.assertEqual(summary["totals"], {
            "paths": 0,
            "findings": 0,
            "kev": 0,
            "by_confidence": {"high": 0, "medium": 0, "low": 0},
        })
        self.assertEqual(summarize_entry_paths(None)["totals"]["paths"], 0)


class EntryPathReportTests(unittest.TestCase):
    def _report(self):
        hosts = _sample_hosts()
        paths = build_entry_paths(hosts, observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)
        cve_summary = {
            "offline": True,
            "cache_dir": "cache",
            "max_age_hours": 24.0,
            "totals": {
                "services_seen": 2, "services_checked": 2,
                "services_with_matches": 2, "matched_cves": 5,
                "unique_cves": 5,
                "by_confidence": {"high": 3, "medium": 1, "low": 1},
                "kev": 3, "epss": 4, "suppressed_by_vendor": 0,
            },
            "feeds": {}, "warnings": [], "method": "test method",
        }
        return HostScanReport(
            target="vps.example.com", hosts=hosts,
            cve_summary=cve_summary, entry_paths=paths,
            entry_summary=summary, notes=["test note"],
            started_at=90.0, finished_at=OBSERVED_AT)

    def test_json_and_markdown_include_entry_paths_in_order(self):
        report = self._report()
        payload = report.to_dict()
        self.assertIn("entry_paths", payload)
        self.assertIn("entry_summary", payload)
        self.assertEqual(len(payload["entry_paths"]), 2)
        self.assertEqual(payload["entry_summary"]["totals"]["findings"], 5)
        self.assertEqual(
            list(payload["entry_paths"][0]["findings"][0].keys())[:8],
            ["cve_id", "confidence", "confidence_reasons", "entry_point",
             "conditions", "impact", "safe_evidence", "remediation"])

        plain = HostScanReport(target="x")
        plain_payload = plain.to_dict()
        self.assertNotIn("entry_paths", plain_payload)
        self.assertNotIn("entry_summary", plain_payload)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            json_path = tmp_path / "report.json"
            md_path = tmp_path / "report.md"
            write_json(report, json_path)
            write_markdown(report, md_path)
            written = json.loads(json_path.read_text(encoding="utf-8"))
            md = md_path.read_text(encoding="utf-8")
        self.assertEqual(written["entry_paths"][0]["port"], 8443)
        self.assertEqual(written["entry_paths"][1]["port"], 22)
        self.assertEqual(written["entry_summary"]["totals"]["kev"], 3)

        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            "- Paths: 2; findings: 5; confidence high 3, medium 1, low 1; "
            "CISA KEV 3", md)
        self.assertIn("- Findings by source: CVE 5, exposure 0", md)
        order = ["## Hosts", "## CVE matches", "## Jalur Masuk", "## Notes"]
        positions = [md.index(heading) for heading in order]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("### Jalur Masuk 1: vps.example.com (203.0.113.10) - "
                      "8443/tcp https nginx 1.31.8 [confidence: high]", md)
        self.assertIn("### Jalur Masuk 2: vps.example.com (203.0.113.10) - "
                      "22/tcp ssh OpenSSH 9.6p1 [confidence: high]", md)

        first_card = md[md.index("### Jalur Masuk 1:"):
                        md.index("### Jalur Masuk 2:")]
        steps = [
            "#### 1. Visible from the internet",
            "#### CVE-2026-123633 - finding confidence: high (rank 1)",
            "##### 2. Entry point",
            "##### 3. Conditions for success",
            "##### 4. Impact",
            "##### 5. Safe evidence",
            "##### 6. Remediation",
        ]
        step_positions = [first_card.index(step) for step in steps]
        self.assertEqual(step_positions, sorted(step_positions))
        self.assertIn("**observed**:", first_card)
        self.assertIn("**unknown**:", first_card)
        self.assertIn("**not applicable**:", first_card)
        self.assertIn("CVSS: 9.1 CRITICAL (v3.1)", first_card)
        self.assertIn("- CISA KEV: added 2026-12-05, due 2026-12-26",
                      first_card)
        self.assertIn("- EPSS: 0.420 (percentile 0.910, date 2026-12-20)",
                      first_card)
        self.assertIn(f"[{NGINX_ADVISORY}]({NGINX_ADVISORY})", first_card)
        self.assertIn("No exploit payload, login attempt, brute force, or "
                      "change to the target was made.", first_card)
        self.assertIn("**Permanent fix**", first_card)
        self.assertIn("**Temporary mitigation**", first_card)
        self.assertIn("**Verify after fix**", first_card)
        self.assertIn("https://vps.example.com:8443/", first_card)
        self.assertIn("Use-after-free in HTTP/2", first_card)

        second_card = md[md.index("### Jalur Masuk 2:"):
                         md.index("## Notes")]
        ssh_order = [
            "#### CVE-2099-0004 - finding confidence: high (rank 1)",
            "#### CVE-2099-0001 - finding confidence: high (rank 2)",
            "#### CVE-2099-0002 - finding confidence: medium (rank 3)",
            "#### CVE-2099-0003 - finding confidence: low (rank 4)",
        ]
        ssh_positions = [second_card.index(item) for item in ssh_order]
        self.assertEqual(ssh_positions, sorted(ssh_positions))
        self.assertIn("Distribution/build suffix present", second_card)
        self.assertIn("ssh://vps.example.com:22", second_card)
        self.assertIn(f"[{OPENBSD_ADVISORY}]({OPENBSD_ADVISORY})",
                      second_card)

    def test_empty_entry_paths_are_reported_clearly(self):
        report = HostScanReport(
            target="vps.example.com", entry_paths=[],
            entry_summary=summarize_entry_paths([]))
        payload = report.to_dict()
        self.assertEqual(payload["entry_paths"], [])
        self.assertEqual(payload["entry_summary"]["totals"]["paths"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "report.md"
            write_markdown(report, md_path)
            md = md_path.read_text(encoding="utf-8")
        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            "No services with CVE matches or exposure findings were available "
            "for entry path cards.", md)
        self.assertNotIn("## CVE matches", md)


class TlsEntryPathTests(unittest.TestCase):
    def _issues(self):
        return [
            {
                "rule": "tls-expired",
                "title": "TLS certificate expired",
                "detail": ("Certificate expired at 2021-01-01T00:00:00Z."),
                "confidence": CONFIDENCE_HIGH,
                "check": "expired",
            },
            {
                "rule": "tls-self-signed",
                "title": "Self-signed TLS certificate",
                "detail": ("Certificate subject and issuer are both "
                           "CN=localhost; it is self-signed."),
                "confidence": CONFIDENCE_HIGH,
                "check": "self-signed",
            },
            {
                "rule": "tls-hostname-mismatch",
                "title": "TLS certificate hostname mismatch",
                "detail": ("Certificate names (DNS:localhost, IP:127.0.0.1) "
                           "do not match vps.example.com."),
                "confidence": CONFIDENCE_HIGH,
                "check": "hostname",
            },
            {
                "rule": "tls-weak-protocol",
                "title": "Weak TLS protocol supported",
                "detail": "Server accepted weak TLS protocol(s): TLSv1.1.",
                "confidence": CONFIDENCE_HIGH,
                "check": "weak-protocol",
            },
        ]

    def _service(self, issues=None):
        return ServiceInfo(
            name="https", product="nginx", version="1.24.0",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason=("TLS handshake succeeded (TLSv1.3 / TLS_AES_256_GCM_SHA384); "
                    "HTTP 1.1 response read (status 200); Server header: "
                    "nginx/1.24.0"),
            evidence=("TLS: TLSv1.3 / TLS_AES_256_GCM_SHA384\n"
                      "HTTP/1.1 200 OK\nServer: nginx/1.24.0"),
            tls={
                "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "alpn": "h2",
                "certificate": {
                    "subject": "CN=localhost",
                    "issuer": "CN=localhost",
                    "subject_cn": "localhost",
                    "issuer_cn": "localhost",
                    "serial": "24015CAF3913AA05",
                    "sha256": "ab" * 32,
                    "not_before": "2020-01-01T00:00:00Z",
                    "not_after": "2021-01-01T00:00:00Z",
                    "san_dns": ["localhost"],
                    "san_ip": ["127.0.0.1"],
                    "self_signed": True,
                    "expired": True,
                    "days_until_expiry": -100,
                    "hostname": "vps.example.com",
                    "hostname_matches": False,
                },
                "weak_protocols": ["TLSv1.1"],
                "checks": [
                    {"id": "expired", "status": "issue",
                     "detail": "Certificate expired at 2021-01-01T00:00:00Z."},
                    {"id": "self-signed", "status": "issue",
                     "detail": "Certificate is self-signed."},
                    {"id": "hostname", "status": "issue",
                     "detail": "Certificate hostname does not match."},
                    {"id": "weak-protocol", "status": "issue",
                     "detail": ("Server accepted weak TLS protocol(s): "
                                "TLSv1.1.")},
                ],
                "issues": self._issues() if issues is None else issues,
            },
            details={"server_header": "nginx/1.24.0"},
        )

    def test_tls_issues_build_entry_path_findings_and_report(self):
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        host.ports = [PortResult(
            ip="203.0.113.10", port=443,
            service=self._service())]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)

        self.assertEqual(len(paths), 1)
        card = paths[0]
        self.assertEqual(card["port"], 443)
        self.assertEqual(card["service"], "https nginx 1.24.0")
        self.assertEqual(card["confidence"], CONFIDENCE_HIGH)
        findings = card["findings"]
        self.assertEqual(len(findings), 4)
        by_rule = {finding["rule"]: finding for finding in findings}
        self.assertEqual(set(by_rule), {
            "tls-expired", "tls-self-signed", "tls-hostname-mismatch",
            "tls-weak-protocol",
        })
        for rule_key, finding in by_rule.items():
            self.assertEqual(finding["kind"], "exposure")
            self.assertNotIn("cve_id", finding)
            self.assertEqual(finding["confidence"], CONFIDENCE_HIGH)
            entry = finding["entry_point"]
            self.assertEqual(entry["status"], "candidate")
            self.assertEqual(entry["target"],
                             "https://vps.example.com:443/")
            self.assertIn("TLS finding", entry["summary"])
            self.assertIn("without a CVE match", entry["summary"])
            self.assertIn("Not confirmed by exploitation", entry["note"])
            statuses = [item["status"] for item in finding["conditions"]]
            self.assertEqual(statuses.count("observed"), 2)
            self.assertEqual(statuses.count("unknown"), 2)
            self.assertEqual(statuses.count("not_applicable"), 1)
            texts = " ".join(item["text"]
                             for item in finding["conditions"])
            self.assertIn("TLS check reported:", texts)
            self.assertNotIn("..", texts)
            impact = finding["impact"]
            self.assertIsNone(impact["cvss_score"])
            self.assertIsNone(impact["kev"])
            self.assertIsNone(impact["epss"])
            self.assertIn("Observed:", " ".join(impact["basis"]))
            self.assertIn("TLS evidence: TLS version: TLSv1.3",
                          " ".join(impact["basis"]))
            self.assertIn("read-only handshake", impact["note"])
            evidence = _evidence_by_label(finding)
            self.assertIn("TLS observation", evidence)
            self.assertIn("TLS certificate", evidence)
            self.assertIn("CN=localhost", evidence["TLS certificate"]["value"])
            self.assertIn("TLS checks", evidence)
            self.assertIn("TLS finding", evidence)
            self.assertIn("No exploit payload",
                          evidence["Not performed"]["value"])
            self.assertNotIn("Version match", evidence)
            remediation = finding["remediation"]
            self.assertTrue(remediation["permanent"])
            self.assertTrue(remediation["mitigation"])
            self.assertEqual(len(remediation["verify"]), 3)
            self.assertEqual(remediation["sources"], [])
            self.assertIn("No CVE is matched", remediation["note"])
        self.assertIn("Install a renewed certificate",
                      " ".join(by_rule["tls-expired"]["remediation"][
                          "permanent"]))
        self.assertIn("Replace the self-signed certificate",
                      " ".join(by_rule["tls-self-signed"]["remediation"][
                          "permanent"]))
        self.assertIn("Reissue the certificate",
                      " ".join(by_rule["tls-hostname-mismatch"]
                               ["remediation"]["permanent"]))
        self.assertIn("Disable TLS 1.0 and TLS 1.1",
                      " ".join(by_rule["tls-weak-protocol"]
                               ["remediation"]["permanent"]))
        self.assertEqual(summary["totals"], {
            "paths": 1, "findings": 4, "kev": 0,
            "by_confidence": {"high": 4, "medium": 0, "low": 0},
        })
        self.assertEqual(summary["by_kind"], {"cve": 0, "exposure": 4})

        report = HostScanReport(
            target="vps.example.com", hosts=[host], entry_paths=paths,
            entry_summary=summary, notes=["test note"],
            started_at=90.0, finished_at=OBSERVED_AT)
        payload = report.to_dict()
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 4})
        service_tls = payload["hosts"][0]["ports"][0]["service"]["tls"]
        self.assertTrue(service_tls["certificate"]["expired"])
        self.assertEqual(len(service_tls["issues"]), 4)
        card_tls = payload["entry_paths"][0]["visible"]["tls"]
        self.assertEqual(len(card_tls["checks"]), 4)
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "report.md"
            write_markdown(report, md_path)
            md = md_path.read_text(encoding="utf-8")
        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            "- Findings by source: CVE 0, exposure 4", md)
        self.assertIn("- TLS certificate: subject=CN=localhost", md)
        self.assertIn("- Weak TLS protocols: TLSv1.1", md)
        self.assertIn(
            "- TLS check expired: **issue** - Certificate expired at "
            "2021-01-01T00:00:00Z.", md)
        self.assertIn(
            "#### TLS certificate expired - finding confidence: high", md)
        self.assertIn(
            "#### Self-signed TLS certificate - finding confidence: high", md)
        self.assertIn(
            "#### TLS certificate hostname mismatch - finding confidence: "
            "high", md)
        self.assertIn(
            "#### Weak TLS protocol supported - finding confidence: high", md)
        self.assertIn("https://vps.example.com:443/", md)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            _print_entry_summary(paths, summary)
        printed = stdout.getvalue()
        self.assertIn("exposure=4", printed)
        self.assertIn("findings=4", printed)

    def test_tls_issue_is_added_alongside_cve_match(self):
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        service = self._service(issues=[self._issues()[1]])
        host.ports = [PortResult(
            ip="203.0.113.10", port=443, service=service,
            cve=CveAssessment(
                checked=True, product="f5:nginx", version="1.24.0",
                matches=[_match("CVE-2099-0100")]))]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        summary = summarize_entry_paths(paths)
        self.assertEqual(len(paths), 1)
        findings = paths[0]["findings"]
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].get("cve_id"), "CVE-2099-0100")
        self.assertEqual(findings[1]["rule"], "tls-self-signed")
        self.assertEqual(summary["by_kind"], {"cve": 1, "exposure": 1})


class ExposureEntryPathTests(unittest.TestCase):
    def _hint(self, name, port, **overrides):
        data = {
            "name": name,
            "confidence": CONFIDENCE_LOW,
            "version_confidence": "none",
            "reason": (f"port {port}/tcp open; standard-port hint '{name}' "
                       "only (no protocol probe for this port in stage 1)"),
        }
        data.update(overrides)
        return ServiceInfo(**data)

    def test_exposure_cards_for_risky_services_without_cve(self):
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        ip = "203.0.113.10"
        host.ports = [
            PortResult(
                ip=ip, port=445, service=ServiceInfo(
                    name="smb", version="SMB 2.1",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH,
                    reason=("SMB2 NEGOTIATE response read (dialect SMB "
                            "2.1); signing disabled"),
                    evidence=("SMB2 NEGOTIATE response: dialect 0x0210 "
                              "(SMB 2.1), security mode 0x0000"),
                    details={"smb_dialect": "SMB 2.1",
                             "smb_signing_enabled": False,
                             "smb_signing_required": False})),
            PortResult(
                ip=ip, port=3389, service=ServiceInfo(
                    name="rdp", product="RDP", version="TLS",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH,
                    reason=("RDP negotiation response (X.224 Connection "
                            "Confirm): selected protocol TLS"),
                    evidence=("X.224 Connection Confirm, RDP_NEG_RSP "
                              "selectedProtocol=0x00000001 (TLS)"),
                    details={"selected_protocol": "TLS"}),
                cve=CveAssessment(checked=True, product="rdp:rdp",
                                  version="TLS", matches=[])),
            PortResult(
                ip=ip, port=21, service=ServiceInfo(
                    name="ftp", confidence=CONFIDENCE_LOW,
                    version_confidence="none",
                    reason=("port 21/tcp open; banner read, but the "
                            "service is not recognised by stage 1"),
                    evidence="220 (vsFTPd 3.5.3)")),
            PortResult(ip=ip, port=23, service=self._hint("telnet", 23)),
            PortResult(
                ip=ip, port=3306, service=ServiceInfo(
                    name="unknown", confidence=CONFIDENCE_LOW,
                    version_confidence="none",
                    reason=("port 3306/tcp open; no protocol response and "
                            "no standard-port hint"))),
            PortResult(ip=ip, port=5432,
                       service=self._hint("postgresql", 5432)),
            PortResult(ip=ip, port=6379, service=self._hint("redis", 6379)),
            PortResult(ip=ip, port=27017,
                       service=self._hint("mongodb", 27017)),
            PortResult(
                ip=ip, port=22, service=ServiceInfo(
                    name="ssh", product="OpenSSH", version="9.6p1",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH)),
            PortResult(
                ip=ip, port=8080, service=ServiceInfo(
                    name="http", product="nginx", version="1.31.8",
                    confidence=CONFIDENCE_HIGH,
                    version_confidence=CONFIDENCE_HIGH),
                cve=CveAssessment(checked=True, product="f5:nginx",
                                  version="1.31.8", matches=[])),
            PortResult(ip=ip, port=80),
        ]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        # High-confidence SMB/RDP come first; low-confidence hints follow.
        self.assertEqual(
            [path["port"] for path in paths],
            [445, 3389, 21, 23, 3306, 5432, 6379, 27017])
        self.assertEqual([path["rank"] for path in paths],
                         list(range(1, 9)))
        by_port = {path["port"]: path for path in paths}

        smb = by_port[445]
        self.assertEqual(smb["service"], "smb SMB 2.1")
        self.assertEqual(smb["confidence"], CONFIDENCE_HIGH)
        finding = smb["findings"][0]
        self.assertEqual(finding["kind"], "exposure")
        self.assertEqual(finding["title"], "Exposed SMB file sharing")
        self.assertEqual(finding["rule"], "smb")
        self.assertNotIn("cve_id", finding)
        self.assertEqual(finding["confidence"], CONFIDENCE_HIGH)
        self.assertEqual(list(finding.keys())[:10], [
            "kind", "title", "rule", "confidence", "confidence_reasons",
            "entry_point", "conditions", "impact", "safe_evidence",
            "remediation"])
        entry = finding["entry_point"]
        self.assertEqual(entry["status"], "candidate")
        self.assertEqual(entry["target"], "smb://vps.example.com:445")
        self.assertEqual(entry["advisory_focus"], "")
        self.assertIn("exposure finding without a CVE match",
                      entry["summary"])
        self.assertIn("Not confirmed by login, authentication testing, or "
                      "exploitation.", entry["note"])
        condition_texts = " ".join(item["text"]
                                  for item in finding["conditions"])
        self.assertIn("SMB dialect: SMB 2.1", condition_texts)
        self.assertIn("SMB signing: disabled", condition_texts)
        self.assertIn("A CVE match is not required for this exposure finding",
                      condition_texts)
        self.assertEqual(
            {item["status"] for item in finding["conditions"]},
            {"observed", "unknown", "not_applicable"})
        impact = finding["impact"]
        self.assertIsNone(impact["cvss_score"])
        self.assertIsNone(impact["kev"])
        self.assertIsNone(impact["epss"])
        self.assertEqual(impact["cwes"], [])
        self.assertIn("Exposed SMB file sharing can leak files",
                      impact["summary"])
        self.assertIn("Exposure rule: SMB", impact["basis"])
        self.assertIn("Observed: SMB dialect: SMB 2.1; SMB signing: disabled",
                      impact["basis"])
        self.assertIn("not on proof of exploitation", impact["note"])
        evidence = _evidence_by_label(finding)
        self.assertIn("Passive service evidence", evidence)
        self.assertIn("SMB2 NEGOTIATE response",
                      evidence["Passive service evidence"]["value"])
        self.assertIn("confidence: high",
                      evidence["Service identity"]["value"])
        self.assertEqual(evidence["Protocol observation"]["value"],
                         "SMB dialect: SMB 2.1; SMB signing: disabled")
        self.assertTrue(evidence["Finding confidence"]["value"].startswith(
            "high: "))
        self.assertIn("Exposure rule", evidence)
        self.assertIn("No exploit payload",
                      evidence["Not performed"]["value"])
        self.assertNotIn("Version match", evidence)
        remediation = finding["remediation"]
        self.assertTrue(any("Disable SMB on internet-facing interfaces"
                            in item for item in remediation["permanent"]))
        self.assertTrue(any("Block SMB ports 139 and 445" in item
                            for item in remediation["mitigation"]))
        self.assertEqual(len(remediation["verify"]), 3)
        self.assertEqual(remediation["sources"], [])
        self.assertEqual(remediation["kev_required_action"], "")
        self.assertIn("No CVE is matched", remediation["note"])

        rdp = by_port[3389]
        self.assertEqual(rdp["rank"], 2)
        rdp_finding = rdp["findings"][0]
        self.assertEqual(rdp_finding["title"], "Exposed RDP service")
        self.assertEqual(rdp_finding["confidence"], CONFIDENCE_HIGH)
        self.assertEqual(rdp_finding["entry_point"]["target"],
                         "rdp://vps.example.com:3389")
        rdp_text = " ".join(item["text"]
                            for item in rdp_finding["conditions"])
        self.assertIn("RDP selected protocol: TLS", rdp_text)
        self.assertTrue(any("Put RDP behind a VPN" in item
                            for item in rdp_finding["remediation"]["permanent"]))

        ftp = by_port[21]
        self.assertEqual(ftp["rank"], 3)
        self.assertEqual(ftp["confidence"], CONFIDENCE_LOW)
        ftp_finding = ftp["findings"][0]
        self.assertEqual(ftp_finding["kind"], "exposure")
        self.assertEqual(ftp_finding["title"], "Exposed FTP service")
        self.assertEqual(ftp_finding["confidence"], CONFIDENCE_LOW)
        self.assertIn("low-confidence port hint",
                      " ".join(ftp_finding["confidence_reasons"]))
        self.assertEqual(ftp_finding["entry_point"]["target"],
                         "ftp://vps.example.com:21")
        self.assertIn("low-confidence port hint",
                      ftp_finding["entry_point"]["summary"])
        ftp_text = " ".join(item["text"]
                            for item in ftp_finding["conditions"])
        self.assertIn("service identity is low confidence", ftp_text)
        self.assertIn("standard FTP port or hint", ftp_text)
        self.assertIn("If confirmed, FTP sends credentials", ftp_text)
        ftp_evidence = _evidence_by_label(ftp_finding)
        self.assertIn("220 (vsFTPd 3.5.3)",
                      ftp_evidence["Passive service evidence"]["value"])
        self.assertIn("confidence: low",
                      ftp_evidence["Service identity"]["value"])
        self.assertIn("FTP sends credentials and files in clear text",
                      ftp_finding["impact"]["summary"])
        self.assertIn("Replace FTP with SFTP or FTPS",
                      " ".join(ftp_finding["remediation"]["permanent"]))
        self.assertTrue(ftp_finding["remediation"]["verify"][0].startswith(
            "Confirm the service identity through an authorised"))

        self.assertEqual(by_port[23]["findings"][0]["title"],
                         "Exposed Telnet service")
        self.assertEqual(by_port[23]["findings"][0]["entry_point"]["target"],
                         "telnet://vps.example.com:23")
        self.assertIn("Disable Telnet and use SSH",
                      by_port[23]["findings"][0]["remediation"]["permanent"][0])
        mysql_finding = by_port[3306]["findings"][0]
        self.assertEqual(mysql_finding["title"], "Exposed MySQL service")
        self.assertEqual(mysql_finding["rule"], "mysql")
        self.assertEqual(mysql_finding["entry_point"]["target"],
                         "mysql://vps.example.com:3306")
        for port, title, target in (
            (5432, "Exposed PostgreSQL service",
             "postgresql://vps.example.com:5432"),
            (6379, "Exposed Redis service",
             "redis://vps.example.com:6379"),
            (27017, "Exposed MongoDB service",
             "mongodb://vps.example.com:27017"),
        ):
            card = by_port[port]
            self.assertEqual(card["confidence"], CONFIDENCE_LOW)
            self.assertEqual(card["findings"][0]["kind"], "exposure")
            self.assertEqual(card["findings"][0]["title"], title)
            self.assertEqual(card["findings"][0]["entry_point"]["target"],
                             target)

        summary = summarize_entry_paths(paths)
        self.assertEqual(summary["totals"], {
            "paths": 8,
            "findings": 8,
            "kev": 0,
            "by_confidence": {"high": 2, "medium": 0, "low": 6},
        })
        self.assertEqual(summary["by_kind"], {"cve": 0, "exposure": 8})

    def test_exposure_rule_skipped_when_cve_match_or_unchecked(self):
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip="203.0.113.10")
        ip = "203.0.113.10"
        rdp = ServiceInfo(
            name="rdp", product="RDP", version="TLS",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH,
            reason="RDP negotiation response: selected protocol TLS",
            details={"selected_protocol": "TLS"})
        smb = ServiceInfo(
            name="smb", version="SMB 2.1", confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_HIGH,
            reason="SMB2 NEGOTIATE response read")
        host.ports = [
            PortResult(
                ip=ip, port=3389, service=rdp,
                cve=CveAssessment(checked=True, product="rdp:rdp",
                                  version="TLS",
                                  matches=[_match("CVE-2099-0001")])),
            PortResult(
                ip=ip, port=445, service=smb,
                cve=CveAssessment(checked=False, reason="feed missing")),
        ]
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        self.assertEqual([path["port"] for path in paths], [445, 3389])
        by_port = {path["port"]: path for path in paths}
        rdp_finding = by_port[3389]["findings"][0]
        self.assertEqual(rdp_finding["cve_id"], "CVE-2099-0001")
        self.assertNotEqual(rdp_finding.get("kind"), "exposure")
        self.assertEqual(len(by_port[3389]["findings"]), 1)
        smb_finding = by_port[445]["findings"][0]
        self.assertEqual(smb_finding["kind"], "exposure")
        self.assertEqual(smb_finding["title"], "Exposed SMB file sharing")
        summary = summarize_entry_paths(paths)
        self.assertEqual(summary["by_kind"], {"cve": 1, "exposure": 1})

    def test_all_exposure_rules_build_cards_and_report(self):
        expected = {
            21: ("ftp", "Exposed FTP service", "ftp://vps.example.com:21"),
            23: ("telnet", "Exposed Telnet service",
                 "telnet://vps.example.com:23"),
            445: ("smb", "Exposed SMB file sharing",
                  "smb://vps.example.com:445"),
            1433: ("mssql", "Exposed Microsoft SQL Server",
                   "mssql://vps.example.com:1433"),
            1521: ("oracle", "Exposed Oracle Database",
                   "oracle://vps.example.com:1521"),
            2049: ("nfs", "Exposed NFS service",
                   "nfs://vps.example.com:2049"),
            2375: ("docker", "Exposed Docker API",
                   "docker://vps.example.com:2375"),
            3306: ("mysql", "Exposed MySQL service",
                   "mysql://vps.example.com:3306"),
            3389: ("rdp", "Exposed RDP service",
                   "rdp://vps.example.com:3389"),
            5432: ("postgresql", "Exposed PostgreSQL service",
                   "postgresql://vps.example.com:5432"),
            5900: ("vnc", "Exposed VNC service",
                   "vnc://vps.example.com:5900"),
            6379: ("redis", "Exposed Redis service",
                   "redis://vps.example.com:6379"),
            9200: ("elasticsearch", "Exposed Elasticsearch service",
                   "http://vps.example.com:9200/"),
            11211: ("memcached", "Exposed Memcached service",
                    "memcached://vps.example.com:11211"),
            27017: ("mongodb", "Exposed MongoDB service",
                    "mongodb://vps.example.com:27017"),
        }
        ip = "203.0.113.10"
        host = HostResult(target="vps.example.com", host="vps.example.com",
                          ip=ip)
        for port, (name, _title, _target) in expected.items():
            host.ports.append(PortResult(
                ip=ip, port=port, service=self._hint(name, port)))
        paths = build_entry_paths([host], observed_at=OBSERVED_AT)
        self.assertEqual(len(paths), len(expected))
        self.assertEqual(len(paths), 15)
        by_port = {path["port"]: path for path in paths}
        for port, (name, title, target) in expected.items():
            card = by_port[port]
            finding = card["findings"][0]
            self.assertEqual(finding["kind"], "exposure")
            self.assertEqual(finding["rule"], name)
            self.assertEqual(finding["title"], title)
            self.assertEqual(finding["entry_point"]["target"], target)
            self.assertEqual(card["confidence"], CONFIDENCE_LOW)
        summary = summarize_entry_paths(paths)
        self.assertEqual(summary["totals"], {
            "paths": 15, "findings": 15, "kev": 0,
            "by_confidence": {"high": 0, "medium": 0, "low": 15},
        })
        self.assertEqual(summary["by_kind"], {"cve": 0, "exposure": 15})

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            _print_entry_summary(paths, summary)
        printed = stdout.getvalue()
        self.assertIn(
            "Jalur Masuk: paths=15  findings=15  high=0 medium=0 low=15  "
            "KEV=0  exposure=15", printed)
        self.assertIn(
            "#1 vps.example.com (203.0.113.10) 21/tcp ftp  "
            "[confidence: low]  findings=1  top=Exposed FTP service",
            printed)

        report = HostScanReport(
            target="vps.example.com", hosts=[host], entry_paths=paths,
            entry_summary=summary, notes=["test note"])
        payload = report.to_dict()
        self.assertEqual(payload["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 15})
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "report.md"
            json_path = Path(tmp) / "report.json"
            write_markdown(report, md_path)
            write_json(report, json_path)
            md = md_path.read_text(encoding="utf-8")
            written = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(len(written["entry_paths"]), 15)
        self.assertIn("## Jalur Masuk", md)
        self.assertIn("- Findings by source: CVE 0, exposure 15", md)
        self.assertIn(
            "### Jalur Masuk 1: vps.example.com (203.0.113.10) - "
            "21/tcp ftp [confidence: low]", md)
        self.assertIn(
            "#### Exposed FTP service - finding confidence: low (rank 1)",
            md)
        self.assertIn("#### Exposed Elasticsearch service - finding confidence: low",
                      md)
        self.assertIn("- Target: `http://vps.example.com:9200/`", md)
        self.assertIn(
            "**not applicable**: A CVE match is not required for this "
            "exposure finding", md)
        self.assertIn("**Permanent fix**", md)
        self.assertIn("**Temporary mitigation**", md)
        self.assertIn("**Verify after fix**", md)
        self.assertIn("Exposure rule", md)
        self.assertIn("Not performed", md)
        self.assertIn("No exploit payload", md)
        self.assertNotIn("- CVSS:", md)
        self.assertNotIn("## CVE matches", md)

    def test_cli_without_cve_matching_builds_exposure_card(self):
        def fake_scan(_scanner, hosts):
            results = []
            for entry in hosts:
                result = HostResult(target=entry.target, host=entry.host,
                                    ip=entry.ip)
                result.ports.append(PortResult(
                    ip=entry.ip, port=445, service=ServiceInfo(
                        name="smb", version="SMB 2.1",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence=CONFIDENCE_HIGH,
                        reason=("SMB2 NEGOTIATE response read (dialect "
                                "SMB 2.1); signing disabled"),
                        evidence=("SMB2 NEGOTIATE response: dialect 0x0210 "
                                  "(SMB 2.1), security mode 0x0000"),
                        details={"smb_dialect": "SMB 2.1",
                                 "smb_signing_enabled": False,
                                 "smb_signing_required": False})))
                results.append(result)
            return results

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scan"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch("hostscan.cli.HostScanner.scan", new=fake_scan):
                with contextlib.redirect_stdout(stdout), \
                        contextlib.redirect_stderr(stderr):
                    code = main.main([
                        "--hostscan", "127.0.0.1",
                        "--hostscan-ports", "445",
                        "--hostscan-out", str(out),
                    ])
            self.assertEqual(code, 0, stderr.getvalue())
            data = json.loads(
                (out / "host-report.json").read_text(encoding="utf-8"))
            md = (out / "host-report.md").read_text(encoding="utf-8")
            printed = stdout.getvalue()
        self.assertNotIn("cve", data)
        self.assertEqual(len(data["entry_paths"]), 1)
        card = data["entry_paths"][0]
        self.assertEqual(card["service"], "smb SMB 2.1")
        self.assertEqual(card["confidence"], "high")
        finding = card["findings"][0]
        self.assertEqual(finding["kind"], "exposure")
        self.assertEqual(finding["title"], "Exposed SMB file sharing")
        self.assertEqual(finding["entry_point"]["target"],
                         "smb://127.0.0.1:445")
        self.assertEqual(data["entry_summary"]["by_kind"],
                         {"cve": 0, "exposure": 1})
        self.assertIn("## Jalur Masuk", md)
        self.assertIn(
            "#### Exposed SMB file sharing - finding confidence: high "
            "(rank 1)", md)
        self.assertIn("No exploit payload", md)
        self.assertIn(
            "Jalur Masuk: paths=1  findings=1  high=1 medium=0 low=0  "
            "KEV=0  exposure=1", printed)
        self.assertIn("top=Exposed SMB file sharing", printed)


if __name__ == "__main__":
    unittest.main()
