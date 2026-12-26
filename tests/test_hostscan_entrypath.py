"""Tests for Jalur Masuk (entry paths) built from server findings."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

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
            "No services with CVE matches were available for entry path cards.",
            md)
        self.assertNotIn("## CVE matches", md)


if __name__ == "__main__":
    unittest.main()
