"""Engine, confidence, vendor suppression and report tests for stage 2 CVE matching."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan import report as report_writer  # noqa: E402
from hostscan.cve.cache import CveCache  # noqa: E402
from hostscan.cve.feeds import parse_nginx_advisories  # noqa: E402
from hostscan.cve.matcher import CveEngine, match_sort_key  # noqa: E402
from hostscan.cve.products import (  # noqa: E402
    BIND,
    CADDY,
    CYRUS_IMAP,
    DNSMASQ,
    DOVECOT,
    ELASTICSEARCH,
    EXIM,
    FILEZILLA_SERVER,
    GUNICORN,
    JETTY_ECLIPSE,
    JETTY_LEGACY,
    MARIADB,
    MEMCACHED,
    MICROSOFT_SQL_SERVER,
    MONGODB,
    MYSQL,
    MYSQL_LEGACY,
    NGINX,
    OPENRESTY,
    OPENSSH,
    POSTFIX,
    POSTGRESQL,
    PROFTPD,
    PUREFTPD,
    REDIS,
    SENDMAIL,
    TOMCAT,
    TORNADO,
    UNBOUND,
    VSFTPD,
    WERKZEUG,
    has_distro_suffix,
    products_for,
    unmatchable_reason,
)
from hostscan.models import (  # noqa: E402
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CveMatch,
    HostResult,
    HostScanReport,
    PortResult,
    ServiceInfo,
)
from hostscan.probes import HttpObservation, service_from_http  # noqa: E402
from tests.hostscan_cve_support import load_text, prepare_cache  # noqa: E402

DAY = 86400.0


def boom_fetcher(url, headers):
    raise AssertionError(f"unexpected network call to {url}")


def ssh_service(version="9.6p1", comment=" ", confidence=CONFIDENCE_HIGH,
                version_confidence=CONFIDENCE_HIGH) -> ServiceInfo:
    comment = comment.strip()
    details = {"comment": comment} if comment else {}
    return ServiceInfo(
        name="ssh", product="OpenSSH", version=version,
        confidence=confidence, version_confidence=version_confidence,
        reason="SSH banner read", evidence=f"SSH-2.0-OpenSSH_{version}",
        details=details)


def nginx_service(version="1.31.8", confidence=CONFIDENCE_HIGH,
                  header=None) -> ServiceInfo:
    return ServiceInfo(
        name="http", product="nginx", version=version,
        confidence=confidence, version_confidence=CONFIDENCE_HIGH,
        reason="HTTP Server header", details={
            "server_header": header or f"nginx/{version}"})


def apache_service(version="2.4.49", header=None,
                   confidence=CONFIDENCE_HIGH) -> ServiceInfo:
    return ServiceInfo(
        name="http", product="Apache", version=version,
        confidence=confidence, version_confidence=CONFIDENCE_HIGH,
        reason="HTTP Server header", details={
            "server_header": header or f"Apache/{version}"})


def smb_service() -> ServiceInfo:
    return ServiceInfo(
        name="smb", product="SMB", version="3.1.1",
        confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_MEDIUM,
        reason="SMB2 negotiate response",
        details={"smb_dialect": "SMB 3.1.1"})


def match_ids(assessment):
    return [match.cve_id for match in assessment.matches]


class EngineOfflineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.cache_dir = self.tmp / "cache"
        prepare_cache(self.cache_dir, now=1000.0)

    def engine(self, *, offline=True, now=1010.0, cache_dir=None,
               max_age_hours=24.0, fetcher=boom_fetcher, sources=None):
        return CveEngine(
            cache_dir or self.cache_dir, offline=offline,
            max_age_hours=max_age_hours, now=now, fetcher=fetcher,
            sources=sources, nvd_min_interval=0)

    def test_openssh_match_is_high_confidence_and_enriched(self):
        engine = self.engine()
        assessment = engine.assess_service(ssh_service())
        self.assertTrue(assessment.checked)
        self.assertEqual(assessment.product, "openbsd:openssh")
        self.assertEqual(assessment.version, "9.6p1")
        self.assertEqual(match_ids(assessment), ["CVE-2024-6387"])
        self.assertEqual(assessment.reason,
                         "1 CVE match(es) for OpenSSH 9.6p1")
        self.assertEqual(assessment.sources,
                         ["nvd", "cisa_kev", "epss"])
        match = assessment.matches[0]
        self.assertEqual(match.confidence, CONFIDENCE_HIGH)
        self.assertEqual(match.cvss_score, 8.1)
        self.assertEqual(match.cvss_severity, "HIGH")
        self.assertEqual(match.cvss_version, "3.1")
        self.assertEqual(match.cwes, ["CWE-362", "CWE-364"])
        self.assertEqual(match.match_sources, ["nvd"])
        self.assertIn("range match", match.confidence_reasons[0])
        self.assertIn(">= 8.6", match.confidence_reasons[0])
        self.assertIn("< 9.8", match.confidence_reasons[0])
        self.assertEqual(match.matched_entry["kind"], "range")
        self.assertEqual(
            match.matched_entry["bounds"]["version_end_excluding"], "9.8")
        self.assertEqual(match.nvd_url,
                         "https://nvd.nist.gov/vuln/detail/CVE-2024-6387")
        # CISA KEV enrichment.
        self.assertEqual(match.kev["date_added"], "2024-07-04")
        self.assertEqual(match.kev["due_date"], "2024-07-25")
        self.assertEqual(match.kev["ransomware"], "Unknown")
        self.assertIn("Apply mitigations", match.kev["required_action"])
        # FIRST EPSS enrichment.
        self.assertAlmostEqual(match.epss["score"], 0.97443, places=6)
        self.assertAlmostEqual(match.epss["percentile"], 0.99953, places=6)
        self.assertEqual(match.epss["date"], "2026-12-22")
        # Vendor advisory link from the NVD reference tag.
        self.assertEqual(len(match.vendor_advisories), 1)
        self.assertEqual(match.vendor_advisories[0]["url"],
                         "https://www.openbsd.org/errata74.html")
        self.assertEqual(len(match.references), 2)

        summary = engine.summary([assessment])
        totals = summary["totals"]
        self.assertEqual(totals["services_seen"], 1)
        self.assertEqual(totals["services_checked"], 1)
        self.assertEqual(totals["services_with_matches"], 1)
        self.assertEqual(totals["matched_cves"], 1)
        self.assertEqual(totals["unique_cves"], 1)
        self.assertEqual(totals["kev"], 1)
        self.assertEqual(totals["epss"], 1)
        self.assertEqual(totals["by_confidence"],
                         {"high": 1, "medium": 0, "low": 0})
        self.assertEqual(totals["suppressed_by_vendor"], 0)
        self.assertEqual(summary["feeds"]["nvd:openbsd:openssh"]["status"],
                         "cache")
        self.assertEqual(summary["feeds"]["kev"]["status"], "cache")
        self.assertEqual(summary["feeds"]["epss"]["status"], "cache")
        self.assertIn("not proof", summary["method"])

    def test_openssh_version_boundaries_and_exact_patch_versions(self):
        engine = self.engine()
        # 9.8p1 is above the < 9.8 range.
        none = engine.assess_service(ssh_service("9.8p1"))
        self.assertTrue(none.checked)
        self.assertEqual(none.matches, [])
        self.assertEqual(none.reason,
                         "no matching CVE for OpenSSH 9.8p1 in the checked CVE data")
        # 9.3p2 is after the 9.3p1 exact entry and not < 9.3: fixed.
        fixed = engine.assess_service(ssh_service("9.3p2"))
        self.assertEqual(match_ids(fixed), ["CVE-2024-6387"])
        # 9.3p1 matches the exact combined CPE version plus the range CVE.
        exact = engine.assess_service(ssh_service("9.3p1"))
        self.assertEqual(match_ids(exact),
                         ["CVE-2024-6387", "CVE-2023-38408"])
        second = exact.matches[1]
        self.assertEqual(second.cvss_score, 9.8)
        self.assertEqual(second.cvss_severity, "CRITICAL")
        self.assertIsNone(second.kev)
        self.assertAlmostEqual(second.epss["score"], 0.15, places=6)
        # 8.5p1 matches the explicit 8.5:p1 CPE entry, not the >= 8.6 range.
        old = engine.assess_service(ssh_service("8.5p1"))
        self.assertEqual(match_ids(old),
                         ["CVE-2024-6387", "CVE-2023-38408"])
        self.assertIn("exact version match",
                      old.matches[0].confidence_reasons[0])
        self.assertIn("8.5:p1", old.matches[0].confidence_reasons[0])

    def test_distribution_suffix_caps_confidence_to_medium(self):
        engine = self.engine()
        distro = ssh_service("9.6p1", comment="Ubuntu-3ubuntu13.5",
                             confidence=CONFIDENCE_MEDIUM)
        self.assertTrue(has_distro_suffix(distro))
        assessment = engine.assess_service(distro)
        self.assertEqual(match_ids(assessment), ["CVE-2024-6387"])
        match = assessment.matches[0]
        self.assertEqual(match.confidence, CONFIDENCE_MEDIUM)
        reasons = " ".join(match.confidence_reasons)
        self.assertIn("distribution/build suffix", reasons)
        self.assertIn("Detection or version confidence is not high", reasons)
        plain = ssh_service("9.6p1")
        self.assertFalse(has_distro_suffix(plain))
        self.assertEqual(
            engine.assess_service(plain).matches[0].confidence,
            CONFIDENCE_HIGH)

    def test_medium_detection_confidence_caps_match(self):
        engine = self.engine()
        service = nginx_service("1.31.8", confidence=CONFIDENCE_MEDIUM)
        self.assertEqual(products_for(service), [NGINX])
        self.assertFalse(has_distro_suffix(service))
        assessment = engine.assess_service(service)
        self.assertEqual(len(assessment.matches), 2)
        for match in assessment.matches:
            self.assertEqual(match.confidence, CONFIDENCE_MEDIUM)
            self.assertIn("not high", " ".join(match.confidence_reasons))

    def test_nginx_vendor_agreement_and_vendor_only_match(self):
        engine = self.engine()
        service = nginx_service("1.31.8")
        self.assertEqual(products_for(service), [NGINX])
        assessment = engine.assess_service(service)
        self.assertTrue(assessment.checked)
        self.assertEqual(match_ids(assessment),
                         ["CVE-2026-123633", "CVE-2026-99999"])
        self.assertEqual(assessment.reason,
                         "2 CVE match(es) for nginx 1.31.8")
        self.assertEqual(
            assessment.sources,
            ["nvd", "vendor:nginx", "cisa_kev", "epss"])
        agreed = assessment.matches[0]
        self.assertEqual(agreed.confidence, CONFIDENCE_HIGH)
        self.assertEqual(agreed.match_sources, ["nvd", "vendor_advisory"])
        self.assertIn("NVD and vendor advisory agree",
                      agreed.confidence_reasons)
        self.assertIn("Vendor advisory (nginx.org)",
                      " ".join(agreed.confidence_reasons))
        self.assertEqual(agreed.cvss_score, 7.5)
        self.assertIsNotNone(agreed.kev)
        self.assertAlmostEqual(agreed.epss["score"], 0.42, places=6)
        # Same F5 advisory URL from NVD and the vendor feed is de-duplicated.
        self.assertEqual(len(agreed.vendor_advisories), 1)
        self.assertEqual(
            agreed.vendor_advisories[0]["url"],
            "https://my.f5.com/manage/s/article/K000163928")

        vendor_only = assessment.matches[1]
        self.assertEqual(vendor_only.confidence, CONFIDENCE_HIGH)
        self.assertEqual(vendor_only.match_sources, ["vendor_advisory"])
        self.assertIsNone(vendor_only.cvss_score)
        self.assertIsNone(vendor_only.kev)
        self.assertIsNone(vendor_only.epss)
        self.assertEqual(vendor_only.description, "Vendor-only test issue")
        self.assertEqual(vendor_only.vendor_advisories[0]["url"],
                         "https://my.f5.com/manage/s/article/K000000001")
        self.assertEqual(
            vendor_only.vendor_advisories[0]["source"], "nginx.org")
        self.assertEqual(
            vendor_only.matched_entry["vendor_affected_ranges"],
            [["1.0.0", "1.31.10"]])

    def test_nginx_vendor_fix_suppresses_nvd_conflict(self):
        engine = self.engine()
        assessment = engine.assess_service(nginx_service("1.30.8"))
        self.assertEqual(match_ids(assessment), ["CVE-2026-99999"])
        self.assertEqual(engine.suppressed_vendor, 1)
        summary = engine.summary([assessment])
        self.assertEqual(summary["totals"]["suppressed_by_vendor"], 1)
        self.assertEqual(summary["totals"]["services_with_matches"], 1)
        self.assertEqual(summary["totals"]["matched_cves"], 1)

    def test_apache_vendor_nvd_and_uncertain_ranges(self):
        engine = self.engine()
        plain = self.engine()
        high = plain.assess_service(apache_service("2.4.49"))
        self.assertEqual(match_ids(high),
                         ["CVE-2021-41773", "CVE-2026-56154"])
        first = high.matches[0]
        self.assertEqual(first.confidence, CONFIDENCE_HIGH)
        self.assertEqual(first.match_sources, ["nvd", "vendor_advisory"])
        self.assertEqual(first.cvss_score, 7.5)
        self.assertIsNotNone(first.kev)
        self.assertIsNotNone(first.epss)
        self.assertEqual(first.vendor_advisories[0]["url"],
                         "https://httpd.apache.org/security/vulnerabilities_24.html")
        second = high.matches[1]
        self.assertEqual(second.confidence, CONFIDENCE_HIGH)
        self.assertEqual(second.match_sources, ["vendor_advisory"])
        rng = second.matched_entry["vendor_affected_ranges"][0]
        self.assertIsNone(rng["start"])
        self.assertEqual((rng["end"], rng["end_inclusive"]),
                         ("2.4.68", True))
        self.assertIn("vendor:apache_httpd", high.sources)

        # 2.4.50 carries a distro suffix and a "?=" legacy vendor entry.
        medium = plain.assess_service(
            apache_service("2.4.50", header="Apache/2.4.50 (Ubuntu)"))
        self.assertEqual(match_ids(medium),
                         ["CVE-2021-41773", "CVE-2026-56154"])
        for match in medium.matches:
            self.assertEqual(match.confidence, CONFIDENCE_MEDIUM)
        reasons = " ".join(medium.matches[0].confidence_reasons)
        self.assertIn("distribution/build suffix", reasons)
        self.assertIn("uncertain", reasons)
        self.assertEqual(
            medium.matches[0].matched_entry["kind"], "exact")

        later = plain.assess_service(apache_service("2.4.57"))
        self.assertEqual(match_ids(later), ["CVE-2026-56154"])
        self.assertEqual(later.matches[0].confidence, CONFIDENCE_HIGH)

    def test_conditional_caps_medium_and_wildcard_caps_low(self):
        cache_dir = self.tmp / "custom-cache"
        cache = CveCache(cache_dir)
        empty = {"version_start_including": "", "version_start_excluding": "",
                 "version_end_including": "", "version_end_excluding": ""}
        cache.write_product(OPENSSH, {
            "source": "nvd", "vendor": "openbsd", "product": "openssh",
            "fetched_at": 1000.0, "count": 2,
            "cves": [
                {
                    "id": "CVE-2099-0001", "description": "conditional",
                    "affected": [dict(empty, criteria=(
                        "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"),
                        version="9.6p1", conditional=True)],
                    "references": [], "vendor_advisories": [],
                },
                {
                    "id": "CVE-2099-0002", "description": "wildcard",
                    "affected": [dict(empty, criteria=(
                        "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"),
                        version="*", conditional=False)],
                    "references": [], "vendor_advisories": [],
                },
            ],
        })
        engine = self.engine(cache_dir=cache_dir)
        assessment = engine.assess_service(ssh_service("9.6p1"))
        self.assertEqual(match_ids(assessment),
                         ["CVE-2099-0001", "CVE-2099-0002"])
        conditional, wildcard = assessment.matches
        self.assertEqual(conditional.confidence, CONFIDENCE_MEDIUM)
        self.assertIn("additional platform conditions",
                      " ".join(conditional.confidence_reasons))
        self.assertTrue(conditional.matched_entry["conditional"])
        self.assertEqual(wildcard.confidence, CONFIDENCE_LOW)
        self.assertIn("no version range",
                      " ".join(wildcard.confidence_reasons))
        self.assertIn("unconfirmed",
                      " ".join(wildcard.confidence_reasons))
        self.assertTrue(wildcard.matched_entry["wildcard"])

    def test_vendor_agreement_resolves_nvd_wildcard_confidence(self):
        cache_dir = self.tmp / "wildcard-vendor-cache"
        cache = CveCache(cache_dir)
        empty = {"version_start_including": "", "version_start_excluding": "",
                 "version_end_including": "", "version_end_excluding": ""}
        cache.write_product(NGINX, {
            "source": "nvd", "vendor": "f5", "product": "nginx",
            "fetched_at": 1000.0, "count": 1,
            "cves": [{
                "id": "CVE-2026-123633",
                "description": "wildcard NVD record with vendor agreement",
                "affected": [dict(empty, criteria=(
                    "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"),
                    version="*", conditional=False)],
                "references": [], "vendor_advisories": [],
            }],
        })
        advisories = parse_nginx_advisories(
            load_text("nginx_advisories.html"))
        cache.write_vendor("nginx", {
            "source": "vendor_nginx", "source_url": "fixture://nginx",
            "fetched_at": 1000.0, "count": len(advisories),
            "advisories": advisories,
        })
        engine = self.engine(cache_dir=cache_dir)
        assessment = engine.assess_service(nginx_service("1.31.8"))
        self.assertEqual(match_ids(assessment),
                         ["CVE-2026-123633", "CVE-2026-99999"])
        agreed = assessment.matches[0]
        self.assertEqual(agreed.confidence, CONFIDENCE_HIGH)
        self.assertEqual(agreed.match_sources, ["nvd", "vendor_advisory"])
        self.assertIn("NVD and vendor advisory agree",
                      agreed.confidence_reasons)

    def test_sort_order_prefers_confidence_then_kev(self):
        high_kev = CveMatch("CVE-2099-0003", confidence=CONFIDENCE_HIGH,
                            cvss_score=7.0, kev={"date_added": "x"})
        high = CveMatch("CVE-2099-0002", confidence=CONFIDENCE_HIGH,
                        cvss_score=5.0)
        low_kev = CveMatch("CVE-2099-0001", confidence=CONFIDENCE_LOW,
                           cvss_score=10.0, kev={"date_added": "x"})
        ordered = sorted([low_kev, high, high_kev], key=match_sort_key)
        self.assertEqual([match.cve_id for match in ordered],
                         ["CVE-2099-0003", "CVE-2099-0002", "CVE-2099-0001"])

    def test_missing_cache_reports_not_checked_without_network(self):
        empty_dir = self.tmp / "empty-cache"
        engine = self.engine(cache_dir=empty_dir)
        assessment = engine.assess_service(ssh_service("9.6p1"))
        self.assertFalse(assessment.checked)
        self.assertEqual(assessment.matches, [])
        self.assertIn("no CVE feed data available", assessment.reason)
        self.assertIn("openbsd:openssh", assessment.reason)
        summary = engine.summary([assessment])
        self.assertEqual(summary["totals"]["services_checked"], 0)
        self.assertEqual(summary["totals"]["services_seen"], 1)
        self.assertEqual(summary["feeds"]["nvd:openbsd:openssh"]["status"],
                         "missing")
        warnings = " ".join(summary["warnings"])
        self.assertIn("NVD data unavailable for openbsd:openssh", warnings)
        self.assertIn("offline and no cached NVD data for openbsd:openssh",
                      warnings)
        self.assertFalse(empty_dir.exists())

    def test_fresh_cache_skips_network_even_when_online(self):
        engine = self.engine(offline=False, now=1010.0)
        assessment = engine.assess_service(ssh_service("9.6p1"))
        self.assertEqual(match_ids(assessment), ["CVE-2024-6387"])
        self.assertEqual(engine.feed_status["nvd:openbsd:openssh"]["status"],
                         "cache")
        self.assertEqual(engine.feed_status["kev"]["status"], "cache")
        self.assertEqual(engine.feed_status["epss"]["status"], "cache")
        self.assertEqual(engine.warnings, [])

    def test_stale_offline_cache_is_used_with_status(self):
        engine = self.engine(now=1000.0 + 2 * DAY, max_age_hours=24.0)
        assessment = engine.assess_service(ssh_service("9.6p1"))
        self.assertEqual(match_ids(assessment), ["CVE-2024-6387"])
        self.assertIsNotNone(assessment.matches[0].kev)
        self.assertIsNotNone(assessment.matches[0].epss)
        self.assertEqual(engine.feed_status["nvd:openbsd:openssh"]["status"],
                         "stale_cache")
        self.assertEqual(engine.feed_status["kev"]["status"], "stale_cache")
        self.assertEqual(engine.feed_status["epss"]["status"], "stale_cache")
        self.assertIn("older than max age",
                      engine.feed_status["nvd:openbsd:openssh"]["error"])
        self.assertEqual(engine.warnings, [])

    def test_unmatchable_services_and_product_mapping(self):
        empty_dir = self.tmp / "empty-unmatchable"
        engine = self.engine(cache_dir=empty_dir)
        cases = [
            (smb_service(),
             "protocol or negotiation value"),
            (ServiceInfo(name="rdp", product="RDP", version="CredSSP (NLA)",
                         confidence=CONFIDENCE_MEDIUM,
                         version_confidence=CONFIDENCE_MEDIUM),
             "protocol or negotiation value"),
            (ServiceInfo(name="winrm", product="Microsoft-HTTPAPI",
                         version="2.0", confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_MEDIUM),
             "not a Windows build version"),
            (ServiceInfo(name="http", product="cloudflare", version="1.0",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_MEDIUM),
             "not in the stage-2 product map"),
            (ServiceInfo(name="mysql", confidence=CONFIDENCE_LOW,
                         version_confidence="none"),
             "no software version was disclosed"),
            (ServiceInfo(name="postgresql", product="PostgreSQL",
                         version="", confidence=CONFIDENCE_HIGH,
                         version_confidence="none"),
             "no software version was disclosed"),
            (ServiceInfo(name="vnc", version="RFB 3.8",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence="none"),
             "RFB protocol version"),
            (ServiceInfo(name="telnet", confidence=CONFIDENCE_HIGH,
                         version_confidence="none"),
             "IAC option negotiation"),
            (ServiceInfo(name="docker", product="Docker Engine",
                         version="24.0.7", confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             "not in the stage-2 product map"),
            (ServiceInfo(name="http", product="nginx", version="1.24.0",
                         confidence=CONFIDENCE_LOW,
                         version_confidence=CONFIDENCE_HIGH),
             "low-confidence port hint"),
            (ServiceInfo(name="http", product="nginx", version="1.24.0",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_LOW),
             "version confidence is low"),
        ]
        for service, needle in cases:
            with self.subTest(service=service.label):
                self.assertEqual(products_for(service), [])
                assessment = engine.assess_service(service)
                self.assertFalse(assessment.checked)
                self.assertEqual(assessment.matches, [])
                self.assertIn(needle, assessment.reason)
                self.assertIn("version-based CVE matching skipped",
                              assessment.reason)
        self.assertEqual(engine.assess_service(None).reason,
                         "no service detected")
        self.assertEqual(engine.feed_status, {})
        self.assertFalse(empty_dir.exists())


class ExpandedProductMapTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    @staticmethod
    def http_service(product, version, header=None, name="http"):
        return ServiceInfo(
            name=name, product=product, version=version,
            confidence=CONFIDENCE_HIGH,
            version_confidence=CONFIDENCE_HIGH if version else "none",
            reason="HTTP Server header",
            details={"server_header": header or f"{product}/{version}"})

    def test_products_for_maps_additional_http_servers(self):
        cases = [
            (self.http_service("Caddy", "2.7.6"), [CADDY]),
            (self.http_service("Caddy", "2.7.6", name="https"), [CADDY]),
            (self.http_service("Apache Tomcat", "9.0.80"), [TOMCAT]),
            (self.http_service("Tomcat", "9.0.80"), [TOMCAT]),
            (self.http_service("Jetty", "9.4.53.v20231009",
                               header="Jetty(9.4.53.v20231009)"),
             [JETTY_ECLIPSE, JETTY_LEGACY]),
            (self.http_service("openresty", "1.21.4.1"), [OPENRESTY]),
            (self.http_service("Werkzeug", "2.0.3"), [WERKZEUG]),
            (self.http_service("gunicorn", "20.1.0"), [GUNICORN]),
            (self.http_service("TornadoServer", "6.3.3"), [TORNADO]),
        ]
        for service, expected in cases:
            with self.subTest(product=service.product):
                self.assertEqual(products_for(service), expected)
        # Versionless banners and unrelated products stay unmapped.
        self.assertEqual(products_for(self.http_service("Caddy", "")), [])
        self.assertEqual(products_for(
            self.http_service("Apache-Coyote", "1.1")), [])
        self.assertEqual(products_for(
            self.http_service("Caddy", "2.7.6", name="ssh")), [])

    def test_banner_parser_feeds_product_map(self):
        cases = [
            ("Apache Tomcat/9.0.80", TOMCAT),
            ("Tomcat/10.1.16", TOMCAT),
            ("Jetty(9.4.53.v20231009)", JETTY_ECLIPSE),
            ("Jetty/9.4.53.v20231009", JETTY_ECLIPSE),
            ("Caddy/2.7.6", CADDY),
            ("openresty/1.21.4.1", OPENRESTY),
            ("Werkzeug/2.0.3 Python/3.9.7", WERKZEUG),
            ("gunicorn/20.1.0", GUNICORN),
            ("TornadoServer/6.3.3", TORNADO),
        ]
        for header, expected in cases:
            with self.subTest(header=header):
                obs = HttpObservation(version="1.1", status=200,
                                      reason="OK", headers={"server": header})
                info = service_from_http(obs)
                self.assertIn(expected, products_for(info))
        # The default Caddy banner has no version and must not be matched.
        info = service_from_http(HttpObservation(
            version="1.1", status=200, reason="OK",
            headers={"server": "Caddy"}))
        self.assertEqual(info.version, "")
        self.assertEqual(info.version_confidence, "none")
        self.assertEqual(products_for(info), [])

    def test_engine_matches_caddy_tomcat_and_jetty_from_cache(self):
        cache_dir = self.tmp / "cache"
        cache = CveCache(cache_dir)

        def doc_for(ref, cve_id, start, end):
            entry = {
                "criteria": (f"cpe:2.3:a:{ref.vendor}:{ref.product}:*"
                             ":*:*:*:*:*:*:*"),
                "version": "*",
                "version_start_including": start,
                "version_start_excluding": "",
                "version_end_including": "",
                "version_end_excluding": end,
                "conditional": False,
            }
            return {
                "source": "nvd", "vendor": ref.vendor,
                "product": ref.product, "fetched_at": 1000.0,
                "count": 1,
                "cves": [{
                    "id": cve_id,
                    "description": f"{ref.display} fixture",
                    "affected": [entry], "references": [],
                    "vendor_advisories": [],
                }],
            }

        cache.write_product(
            CADDY, doc_for(CADDY, "CVE-2099-1001", "2.5.0", "2.8.0"))
        cache.write_product(
            TOMCAT, doc_for(TOMCAT, "CVE-2099-1002", "9.0.0", "9.0.90"))
        cache.write_product(
            JETTY_ECLIPSE,
            doc_for(JETTY_ECLIPSE, "CVE-2099-1003", "9.4.0", "9.4.54"))
        cache.write_product(
            JETTY_LEGACY,
            doc_for(JETTY_LEGACY, "CVE-2099-1004", "", "7.0.0"))
        engine = CveEngine(cache_dir, offline=True, now=1010.0,
                           fetcher=boom_fetcher, nvd_min_interval=0)
        caddy = engine.assess_service(
            self.http_service("Caddy", "2.7.6"))
        self.assertTrue(caddy.checked)
        self.assertEqual(caddy.product, "caddyserver:caddy")
        self.assertEqual(match_ids(caddy), ["CVE-2099-1001"])
        self.assertEqual(caddy.matches[0].confidence, CONFIDENCE_HIGH)
        tomcat = engine.assess_service(
            self.http_service("Apache Tomcat", "9.0.80"))
        self.assertEqual(tomcat.product, "apache:tomcat")
        self.assertEqual(match_ids(tomcat), ["CVE-2099-1002"])
        jetty = engine.assess_service(self.http_service(
            "Jetty", "9.4.53.v20231009",
            header="Jetty(9.4.53.v20231009)"))
        self.assertEqual(jetty.product, "eclipse:jetty, mortbay:jetty")
        self.assertEqual(match_ids(jetty), ["CVE-2099-1003"])
        self.assertEqual(engine.feed_status["nvd:caddyserver:caddy"]["status"],
                         "cache")
        self.assertEqual(engine.feed_status["nvd:apache:tomcat"]["status"],
                         "cache")
        self.assertEqual(engine.feed_status["nvd:eclipse:jetty"]["status"],
                         "cache")
        self.assertEqual(engine.feed_status["nvd:mortbay:jetty"]["status"],
                         "cache")

    def test_products_for_maps_database_services(self):
        cases = [
            (ServiceInfo(name="mysql", product="MySQL", version="8.0.36",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             [MYSQL, MYSQL_LEGACY]),
            (ServiceInfo(name="mysql", product="MariaDB", version="10.11.6",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             [MARIADB]),
            (ServiceInfo(name="postgresql", product="PostgreSQL",
                         version="16.2", confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             [POSTGRESQL]),
            (ServiceInfo(name="redis", product="Redis", version="7.0.15",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             [REDIS]),
            (ServiceInfo(name="mongodb", product="MongoDB", version="7.0.5",
                         confidence=CONFIDENCE_HIGH,
                         version_confidence=CONFIDENCE_HIGH),
             [MONGODB]),
        ]
        for service, expected in cases:
            with self.subTest(service=service.label):
                self.assertEqual(products_for(service), expected)
        unmapped = [
            ServiceInfo(name="mysql", product="MySQL", version="8.0.36",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence="none"),
            ServiceInfo(name="mysql", product="MySQL", version="8.0.36",
                        confidence=CONFIDENCE_LOW,
                        version_confidence=CONFIDENCE_HIGH),
            ServiceInfo(name="postgresql", product="PostgreSQL",
                        version="16.2", confidence=CONFIDENCE_HIGH,
                        version_confidence="none"),
            ServiceInfo(name="redis", product="Redis", version="7.0.15",
                        confidence=CONFIDENCE_MEDIUM,
                        version_confidence="none"),
            ServiceInfo(name="mongodb", product="MongoDB", version="7.0.5",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence="none"),
            ServiceInfo(name="mysql", product="Percona", version="8.0.36",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence=CONFIDENCE_HIGH),
            ServiceInfo(name="vnc", version="RFB 3.8",
                        confidence=CONFIDENCE_HIGH,
                        version_confidence="none"),
        ]
        for service in unmapped:
            with self.subTest(unmapped=service.label):
                self.assertEqual(products_for(service), [])

    def test_probe_parsers_feed_database_product_map(self):
        from hostscan import probes  # noqa: F401
        from tests.hostscan_support import (  # noqa: F401
            mongodb_reply,
            mysql_greeting_packet,
            redis_bulk_response,
        )
        mysql = probes.parse_mysql_greeting(
            mysql_greeting_packet("8.0.36-0ubuntu0.22.04.1"))
        self.assertEqual(mysql.label, "mysql MySQL 8.0.36")
        self.assertEqual(products_for(mysql), [MYSQL, MYSQL_LEGACY])
        self.assertTrue(has_distro_suffix(mysql))
        mariadb = probes.parse_mysql_greeting(
            mysql_greeting_packet("5.5.5-10.11.6-MariaDB-0+deb12u1"))
        self.assertIn(MARIADB, products_for(mariadb))
        redis = probes.parse_redis_response(redis_bulk_response(
            b"redis_version:7.0.15\r\nredis_mode:standalone\r\n"))
        self.assertEqual(products_for(redis), [REDIS])
        mongo = probes.parse_mongodb_response(
            mongodb_reply({"version": "7.0.5", "ok": 1.0}))
        self.assertEqual(products_for(mongo), [MONGODB])
        postgres = probes.parse_postgres_response(b"S")
        self.assertEqual(products_for(postgres), [])
        self.assertIn("no software version was disclosed",
                      unmatchable_reason(postgres))
        vnc = probes.parse_vnc_banner(b"RFB 003.008\n")
        self.assertEqual(products_for(vnc), [])
        self.assertIn("RFB protocol version", unmatchable_reason(vnc))

    def test_engine_matches_database_services_from_cache(self):
        cache_dir = self.tmp / "db-cache"
        cache = CveCache(cache_dir)

        def doc_for(ref, cve_id, start, end):
            entry = {
                "criteria": (f"cpe:2.3:a:{ref.vendor}:{ref.product}:*"
                             ":*:*:*:*:*:*:*"),
                "version": "*",
                "version_start_including": start,
                "version_start_excluding": "",
                "version_end_including": "",
                "version_end_excluding": end,
                "conditional": False,
            }
            return {
                "source": "nvd", "vendor": ref.vendor,
                "product": ref.product, "fetched_at": 1000.0,
                "count": 1,
                "cves": [{
                    "id": cve_id,
                    "description": f"{ref.display} fixture",
                    "affected": [entry], "references": [],
                    "vendor_advisories": [],
                }],
            }

        cache.write_product(
            MYSQL, doc_for(MYSQL, "CVE-2099-2001", "8.0.0", "8.0.40"))
        cache.write_product(
            MYSQL_LEGACY,
            doc_for(MYSQL_LEGACY, "CVE-2099-2006", "5.0.0", "5.7.99"))
        cache.write_product(
            MARIADB, doc_for(MARIADB, "CVE-2099-2002", "10.11.0", "10.11.10"))
        cache.write_product(
            POSTGRESQL,
            doc_for(POSTGRESQL, "CVE-2099-2003", "16.0", "16.4"))
        cache.write_product(
            REDIS, doc_for(REDIS, "CVE-2099-2004", "7.0.0", "7.0.16"))
        cache.write_product(
            MONGODB, doc_for(MONGODB, "CVE-2099-2005", "7.0.0", "7.0.8"))
        engine = CveEngine(cache_dir, offline=True, now=1010.0,
                           fetcher=boom_fetcher, nvd_min_interval=0)
        mysql = engine.assess_service(ServiceInfo(
            name="mysql", product="MySQL", version="8.0.36",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH))
        self.assertTrue(mysql.checked)
        self.assertEqual(mysql.product, "oracle:mysql, mysql:mysql")
        self.assertEqual(match_ids(mysql), ["CVE-2099-2001"])
        mariadb = engine.assess_service(ServiceInfo(
            name="mysql", product="MariaDB", version="10.11.6",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH))
        self.assertEqual(mariadb.product, "mariadb:mariadb")
        self.assertEqual(match_ids(mariadb), ["CVE-2099-2002"])
        postgres = engine.assess_service(ServiceInfo(
            name="postgresql", product="PostgreSQL", version="16.2",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH))
        self.assertEqual(postgres.product, "postgresql:postgresql")
        self.assertEqual(match_ids(postgres), ["CVE-2099-2003"])
        redis = engine.assess_service(ServiceInfo(
            name="redis", product="Redis", version="7.0.15",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH))
        self.assertEqual(redis.product, "redis:redis")
        self.assertEqual(match_ids(redis), ["CVE-2099-2004"])
        mongo = engine.assess_service(ServiceInfo(
            name="mongodb", product="MongoDB", version="7.0.5",
            confidence=CONFIDENCE_HIGH, version_confidence=CONFIDENCE_HIGH))
        self.assertEqual(mongo.product, "mongodb:mongodb")
        self.assertEqual(match_ids(mongo), ["CVE-2099-2005"])
        for key in ("nvd:oracle:mysql", "nvd:mysql:mysql",
                    "nvd:mariadb:mariadb", "nvd:postgresql:postgresql",
                    "nvd:redis:redis", "nvd:mongodb:mongodb"):
            self.assertEqual(engine.feed_status[key]["status"], "cache")


class CommonServiceProductMapTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_probe_parsers_feed_common_service_product_map(self):
        from hostscan import probes
        from tests.hostscan_support import (
            dns_txt_response,
            mssql_prelogin_response,
        )
        vsftpd = probes.parse_ftp_banner(b"220 (vsFTPd 3.0.5)\r\n")
        self.assertEqual(products_for(vsftpd), [VSFTPD])
        proftpd = probes.parse_ftp_banner(
            b"220 ProFTPD 1.3.5 Server (Debian)\r\n")
        self.assertEqual(products_for(proftpd), [PROFTPD])
        self.assertTrue(has_distro_suffix(proftpd))
        pure = probes.parse_ftp_banner(
            b"220---------- Welcome to Pure-FTPd [privsep] ----------\r\n")
        self.assertEqual(pure.product, "Pure-FTPd")
        self.assertEqual(pure.version, "")
        self.assertEqual(products_for(pure), [])
        filezilla = probes.parse_ftp_banner(b"220-FileZilla Server 1.7.2\r\n")
        self.assertEqual(products_for(filezilla), [FILEZILLA_SERVER])
        exim = probes.parse_smtp_banner(b"220 mx ESMTP Exim 4.96 Ubuntu\r\n")
        self.assertEqual(products_for(exim), [EXIM])
        self.assertTrue(has_distro_suffix(exim))
        postfix = probes.parse_smtp_banner(
            b"220 mx ESMTP Postfix (Ubuntu)\r\n")
        self.assertEqual(postfix.product, "Postfix")
        self.assertEqual(products_for(postfix), [])
        sendmail = probes.parse_smtp_banner(
            b"220 mx ESMTP Sendmail 8.17.1/8.17.1; Wed, 1 Jan 2025\r\n")
        self.assertEqual(products_for(sendmail), [SENDMAIL])
        dovecot = probes.parse_pop3_banner(b"+OK Dovecot 2.3.16 ready.\r\n")
        self.assertEqual(products_for(dovecot), [DOVECOT])
        imap = probes.parse_imap_banner(
            b"* OK [CAPABILITY IMAP4rev1] Cyrus IMAP 3.2.7 server ready\r\n")
        self.assertEqual(products_for(imap), [CYRUS_IMAP])
        bind = probes.parse_dns_response(
            dns_txt_response("9.18.24-1ubuntu1.2"))
        self.assertEqual(products_for(bind), [BIND])
        self.assertTrue(has_distro_suffix(bind))
        dnsmasq = probes.parse_dns_response(dns_txt_response("dnsmasq-2.89"))
        self.assertEqual(products_for(dnsmasq), [DNSMASQ])
        unbound = probes.parse_dns_response(
            dns_txt_response("unbound 1.17.1"))
        self.assertEqual(products_for(unbound), [UNBOUND])
        memcached = probes.parse_memcached_response(b"VERSION 1.6.17\r\n")
        self.assertEqual(products_for(memcached), [MEMCACHED])
        mssql = probes.parse_mssql_prelogin(
            mssql_prelogin_response(15, 0, 2000, 5))
        self.assertEqual(products_for(mssql), [MICROSOFT_SQL_SERVER])
        body = json.dumps({
            "version": {"number": "8.11.3"},
            "tagline": "You Know, for Search",
        }).encode()
        raw = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
               + body)
        elastic = probes.parse_elasticsearch_response(raw)
        self.assertEqual(products_for(elastic), [ELASTICSEARCH])
        telnet = probes.parse_telnet_banner(b"\xff\xfd\x18\xff\xfb\x01")
        self.assertEqual(products_for(telnet), [])
        self.assertIn("IAC option negotiation", unmatchable_reason(telnet))
        docker_body = json.dumps({
            "Version": "24.0.7", "ApiVersion": "1.43",
            "Os": "linux", "Arch": "amd64",
        }).encode()
        docker_raw = (b"HTTP/1.1 200 OK\r\nServer: Docker/24.0.7 (linux)\r\n"
                      b"\r\n" + docker_body)
        docker = probes.parse_docker_response(docker_raw)
        self.assertEqual(docker.version, "24.0.7")
        self.assertEqual(products_for(docker), [])
        self.assertIn("not in the stage-2 product map",
                      unmatchable_reason(docker))
        mssql_old = probes.parse_mssql_prelogin(
            mssql_prelogin_response(10, 50, 6000, 0))
        self.assertEqual(products_for(mssql_old), [])
        self.assertIn("no software version was disclosed",
                      unmatchable_reason(mssql_old))

    def test_engine_matches_common_services_from_cache(self):
        cache_dir = self.tmp / "common-cache"
        cache = CveCache(cache_dir)

        def doc_for(ref, cve_id, start, end):
            entry = {
                "criteria": (f"cpe:2.3:a:{ref.vendor}:{ref.product}:*"
                             ":*:*:*:*:*:*:*"),
                "version": "*",
                "version_start_including": start,
                "version_start_excluding": "",
                "version_end_including": "",
                "version_end_excluding": end,
                "conditional": False,
            }
            return {
                "source": "nvd", "vendor": ref.vendor,
                "product": ref.product, "fetched_at": 1000.0,
                "count": 1,
                "cves": [{
                    "id": cve_id,
                    "description": f"{ref.display} fixture",
                    "affected": [entry], "references": [],
                    "vendor_advisories": [],
                }],
            }

        def svc(name, product, version):
            return ServiceInfo(
                name=name, product=product, version=version,
                confidence=CONFIDENCE_HIGH,
                version_confidence=CONFIDENCE_HIGH)

        cases = [
            (VSFTPD, "CVE-2099-3001", "3.0.0", "3.0.6",
             svc("ftp", "vsftpd", "3.0.5")),
            (PROFTPD, "CVE-2099-3002", "1.3.0", "1.3.6",
             svc("ftp", "ProFTPD", "1.3.5")),
            (PUREFTPD, "CVE-2099-3003", "1.0.0", "1.0.50",
             svc("ftp", "Pure-FTPd", "1.0.49")),
            (FILEZILLA_SERVER, "CVE-2099-3004", "1.7.0", "1.7.3",
             svc("ftp", "FileZilla Server", "1.7.2")),
            (POSTFIX, "CVE-2099-3005", "3.7.0", "3.7.10",
             svc("smtp", "Postfix", "3.7.9")),
            (EXIM, "CVE-2099-3006", "4.90", "4.97",
             svc("smtp", "Exim", "4.96")),
            (SENDMAIL, "CVE-2099-3007", "8.17.0", "8.17.2",
             svc("smtp", "Sendmail", "8.17.1")),
            (DOVECOT, "CVE-2099-3008", "2.3.0", "2.3.20",
             svc("pop3", "Dovecot", "2.3.16")),
            (CYRUS_IMAP, "CVE-2099-3009", "3.2.0", "3.2.8",
             svc("imap", "Cyrus IMAP", "3.2.7")),
            (BIND, "CVE-2099-3010", "9.18.0", "9.18.25",
             svc("dns", "BIND", "9.18.24")),
            (DNSMASQ, "CVE-2099-3011", "2.80", "2.90",
             svc("dns", "dnsmasq", "2.89")),
            (UNBOUND, "CVE-2099-3012", "1.17.0", "1.17.2",
             svc("dns", "Unbound", "1.17.1")),
            (MEMCACHED, "CVE-2099-3013", "1.6.0", "1.6.18",
             svc("memcached", "Memcached", "1.6.17")),
            (ELASTICSEARCH, "CVE-2099-3014", "8.11.0", "8.11.4",
             svc("elasticsearch", "Elasticsearch", "8.11.3")),
            (MICROSOFT_SQL_SERVER, "CVE-2099-3015", "2019", "2020",
             svc("mssql", "Microsoft SQL Server", "2019")),
        ]
        for ref, cve_id, start, end, _service in cases:
            cache.write_product(ref, doc_for(ref, cve_id, start, end))
        engine = CveEngine(cache_dir, offline=True, now=1010.0,
                           fetcher=boom_fetcher, nvd_min_interval=0)
        for ref, cve_id, _start, _end, service in cases:
            with self.subTest(product=ref.display):
                assessment = engine.assess_service(service)
                self.assertTrue(assessment.checked)
                self.assertEqual(assessment.product, ref.key)
                self.assertEqual(match_ids(assessment), [cve_id])
                status = engine.feed_status[f"nvd:{ref.key}"]
                self.assertEqual(status["status"], "cache")


class ReportCveTests(unittest.TestCase):
    def _build(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cache_dir = Path(tmp.name) / "cache"
        prepare_cache(cache_dir, now=1000.0)
        engine = CveEngine(cache_dir, offline=True, now=1010.0,
                           fetcher=boom_fetcher, nvd_min_interval=0)
        match_ssh = ssh_service("9.6p1")
        no_match_ssh = ssh_service("9.8p1")
        smb = smb_service()
        assessments = [
            engine.assess_service(match_ssh),
            engine.assess_service(no_match_ssh),
            engine.assess_service(smb),
        ]
        summary = engine.summary(assessments)
        host = HostResult(
            target="vps.example.com", host="vps.example.com",
            ip="203.0.113.10", closed=1,
            ports=[
                PortResult(ip="203.0.113.10", port=22, service=match_ssh,
                           cve=assessments[0]),
                PortResult(ip="203.0.113.10", port=2222,
                           service=no_match_ssh, cve=assessments[1]),
                PortResult(ip="203.0.113.10", port=445, service=smb,
                           cve=assessments[2]),
            ])
        report = HostScanReport(
            target="vps.example.com", scope_summary="1 allow / 0 deny",
            ports=[22, 2222, 445], rate=10.0, timeout=2.0, workers=1,
            max_hosts=1, connections=6, started_at=100.0, finished_at=102.0,
            hosts=[host], notes=["CVE note."], cve_summary=summary)
        return report

    def test_cve_fields_in_json_report(self):
        report = self._build()
        payload = report.to_dict()
        self.assertEqual(payload["format"], "hostscan-report/1")
        self.assertIn("cve", payload)
        summary = payload["cve"]
        self.assertTrue(summary["offline"])
        totals = summary["totals"]
        self.assertEqual(totals["services_seen"], 3)
        self.assertEqual(totals["services_checked"], 2)
        self.assertEqual(totals["services_with_matches"], 1)
        self.assertEqual(totals["matched_cves"], 1)
        self.assertEqual(totals["kev"], 1)
        self.assertEqual(totals["epss"], 1)
        self.assertEqual(totals["by_confidence"],
                         {"high": 1, "medium": 0, "low": 0})
        self.assertEqual(summary["feeds"]["nvd:openbsd:openssh"]["status"],
                         "cache")
        ports = payload["hosts"][0]["ports"]
        first = ports[0]["cve"]
        self.assertTrue(first["checked"])
        self.assertEqual(first["counts"]["total"], 1)
        self.assertEqual(first["counts"]["kev"], 1)
        match = first["matches"][0]
        self.assertEqual(match["cve_id"], "CVE-2024-6387")
        self.assertEqual(match["confidence"], "high")
        self.assertEqual(match["kev"]["date_added"], "2024-07-04")
        self.assertAlmostEqual(match["epss"]["score"], 0.97443, places=6)
        self.assertEqual(match["vendor_advisories"][0]["url"],
                         "https://www.openbsd.org/errata74.html")
        second = ports[1]["cve"]
        self.assertTrue(second["checked"])
        self.assertEqual(second["matches"], [])
        self.assertEqual(second["counts"]["total"], 0)
        third = ports[2]["cve"]
        self.assertFalse(third["checked"])
        self.assertIn("version-based CVE matching skipped", third["reason"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            report_writer.write_json(report, path)
            loaded = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(loaded["cve"]["totals"]["matched_cves"], 1)
        # Stage-1 report shape stays free of the optional CVE key.
        plain = HostScanReport(target="192.0.2.1")
        self.assertNotIn("cve", plain.to_dict())

    def test_cve_markdown_section(self):
        report = self._build()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            report_writer.write_markdown(report, path)
            text = path.read_text(encoding="utf-8")
        self.assertIn("## CVE matches", text)
        self.assertIn("Offline cache only: yes", text)
        self.assertIn("| Feed | Status | Records | Fetched | Note |", text)
        self.assertIn("| nvd:openbsd:openssh | cache | 3 |", text)
        self.assertIn("| kev | cache | 3 |", text)
        self.assertIn("| epss | cache | 4 |", text)
        self.assertIn("### vps.example.com (203.0.113.10)", text)
        self.assertIn("#### 22/tcp ssh OpenSSH 9.6p1 - 1 CVE match(es)", text)
        self.assertIn(
            "##### CVE-2024-6387 - confidence high - CISA KEV / "
            "EPSS 0.974 / CVSS 8.1 HIGH", text)
        self.assertIn("A signal handler race condition", text)
        self.assertIn("- Confidence: **high** -", text)
        self.assertIn("range match", text)
        self.assertIn("- CVSS: 8.1 HIGH (v3.1)", text)
        self.assertIn("- CWE: CWE-362, CWE-364", text)
        self.assertIn("- Matched by: nvd", text)
        self.assertIn(
            "- CISA KEV: added 2024-07-04, due 2024-07-25, "
            "ransomware: Unknown", text)
        self.assertIn("- Required action: Apply mitigations", text)
        self.assertIn(
            "- EPSS: 0.974 (percentile 1.000, date 2026-12-22)", text)
        self.assertIn(
            "- Vendor advisory: [openbsd.org](https://www.openbsd.org/errata74.html)",
            text)
        self.assertIn(
            "- NVD: [CVE-2024-6387](https://nvd.nist.gov/vuln/detail/CVE-2024-6387)",
            text)
        self.assertIn("`2222/tcp` ssh OpenSSH 9.8p1: **0 matches**", text)
        self.assertIn("`445/tcp` smb SMB 3.1.1: **not checked**", text)
        self.assertIn("CVE note.", text)
        self.assertIn("not proof", text)
        self.assertLess(text.index("## Hosts"), text.index("## CVE matches"))
        self.assertLess(text.index("## CVE matches"), text.index("## Notes"))


if __name__ == "__main__":
    unittest.main()
