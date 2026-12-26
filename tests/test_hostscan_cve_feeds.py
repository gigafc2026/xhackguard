"""CVE feed/parser tests: versions, CPE, NVD, KEV, EPSS, vendor feeds."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from hostscan.cve.cache import CveCache, CveCacheError  # noqa: E402
from hostscan.cve.cpe import (  # noqa: E402
    cpe_effective_version,
    describe_match,
    match_affected_entry,
    parse_cpe23,
)
from hostscan.cve.feeds import (  # noqa: E402
    CveFeedError,
    apache_advisory_verdict,
    default_fetch,
    fetch_epss,
    fetch_kev,
    fetch_nvd_product,
    fetch_vendor_apache,
    fetch_vendor_nginx,
    nginx_advisory_verdict,
    normalize_nvd_cve,
    normalize_nvd_payload,
    parse_apache_advisories,
    parse_epss_payload,
    parse_kev_payload,
    parse_nginx_advisories,
)
from hostscan.cve.products import APACHE_HTTPD, NGINX, OPENSSH  # noqa: E402
from hostscan.cve.versions import (  # noqa: E402
    compare_versions,
    safe_compare,
    version_branch,
    version_sort_key,
)
from tests.hostscan_cve_support import (  # noqa: E402
    FeedHTTPServer,
    load_bytes,
    load_json,
    load_text,
)


def affected(version="*", criteria=None, **bounds):
    return {
        "criteria": criteria or f"cpe:2.3:a:test:prod:{version}:*:*:*:*:*:*:*",
        "version": version,
        "version_start_including": bounds.get("start_inc", ""),
        "version_start_excluding": bounds.get("start_exc", ""),
        "version_end_including": bounds.get("end_inc", ""),
        "version_end_excluding": bounds.get("end_exc", ""),
        "conditional": bounds.get("conditional", False),
    }


class VersionTests(unittest.TestCase):
    def test_compare_versions(self):
        self.assertEqual(compare_versions("8.9p1", "9.8"), -1)
        self.assertEqual(compare_versions("9.6p1", "9.6p1"), 0)
        self.assertEqual(compare_versions("9.3p1", "9.3"), 1)
        self.assertEqual(compare_versions("9.3p1", "9.3p2"), -1)
        self.assertEqual(compare_versions("2.4.57", "2.4.9"), 1)
        self.assertEqual(compare_versions("1.24.0", "1.31.10"), -1)
        self.assertEqual(compare_versions("1.10.0", "1.9.9"), 1)
        self.assertEqual(compare_versions("9.8p1", "9.8"), 1)
        self.assertEqual(compare_versions("v2.0", "2.0"), 0)

    def test_branch_sort_and_bad_input(self):
        self.assertEqual(version_branch("1.30.8"), (1, 30))
        self.assertIsNone(version_branch("OpenSSH"))
        sorted_versions = sorted(["1.31.10", "1.30.9", "1.31.9", "1.9.0"],
                                 key=version_sort_key)
        self.assertEqual(sorted_versions,
                         ["1.9.0", "1.30.9", "1.31.9", "1.31.10"])
        with self.assertRaises(ValueError):
            compare_versions("", "1.0")
        with self.assertRaises(ValueError):
            compare_versions("...", "1.0")
        self.assertIsNone(safe_compare("", "1.0"))
        self.assertEqual(safe_compare("2.0", "1.9"), 1)


class CpeTests(unittest.TestCase):
    def test_parse_cpe23_fields(self):
        cpe = parse_cpe23("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*")
        self.assertIsNotNone(cpe)
        self.assertEqual(cpe["part"], "a")
        self.assertEqual(cpe["vendor"], "openbsd")
        self.assertEqual(cpe["product"], "openssh")
        self.assertEqual(cpe["version"], "9.6")
        self.assertEqual(cpe["update"], "p1")
        self.assertEqual(cpe_effective_version(cpe), "9.6p1")

        plain = parse_cpe23("cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*")
        self.assertEqual(plain["version"], "2.4.57")
        self.assertEqual(cpe_effective_version(plain), "2.4.57")
        no_update = parse_cpe23("cpe:2.3:a:openbsd:openssh:9.3:-:*:*:*:*:*:*")
        self.assertEqual(cpe_effective_version(no_update), "9.3")
        wildcard = parse_cpe23("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*")
        self.assertEqual(cpe_effective_version(wildcard), "*")

    def test_parse_cpe23_bad_values(self):
        for value in ("", None, "not-a-cpe", "cpe:2.2:a:b:1.0:*:*:*:*:*:*:*",
                      "cpe:2.3:a:b"):
            self.assertIsNone(parse_cpe23(value), value)

    def test_match_affected_entry(self):
        exact = affected("9.6p1")
        result = match_affected_entry("9.6p1", exact)
        self.assertEqual(result["kind"], "exact")
        self.assertFalse(result["wildcard"])
        self.assertIsNone(match_affected_entry("9.6", exact))

        rng = affected(start_inc="8.6", end_exc="9.8")
        self.assertEqual(match_affected_entry("8.6", rng)["kind"], "range")
        self.assertEqual(match_affected_entry("8.9p1", rng)["kind"], "range")
        self.assertIsNone(match_affected_entry("8.5p1", rng))
        self.assertIsNone(match_affected_entry("9.8", rng))
        self.assertIsNone(match_affected_entry("9.8p1", rng))

        inclusive = affected(start_exc="2.4.0", end_inc="2.4.57")
        self.assertIsNone(match_affected_entry("2.4.0", inclusive))
        self.assertIsNotNone(match_affected_entry("2.4.1", inclusive))
        self.assertIsNotNone(match_affected_entry("2.4.57", inclusive))
        self.assertIsNone(match_affected_entry("2.4.58", inclusive))

        wild = affected("*")
        wild_result = match_affected_entry("1.2.3", wild)
        self.assertEqual(wild_result["kind"], "wildcard")
        self.assertTrue(wild_result["wildcard"])
        self.assertIsNone(match_affected_entry("bad", affected("1.2.3")))

    def test_describe_match_variants(self):
        exact = match_affected_entry("9.6p1", affected("9.6p1", criteria="cpe:exact"))
        self.assertIn("exact version match", describe_match({"entry": exact}))
        self.assertIn("cpe:exact", describe_match({"entry": exact}))
        wild = match_affected_entry("2.0", affected("*", criteria="cpe:wild"))
        self.assertIn("without a version range", describe_match({"entry": wild}))
        rng = match_affected_entry(
            "2.4.57", affected("*", criteria="cpe:rng", start_inc="2.4.0",
                               end_exc="2.4.58"))
        text = describe_match({"entry": rng})
        self.assertIn("range match", text)
        self.assertIn(">= 2.4.0", text)
        self.assertIn("< 2.4.58", text)


class NvdParserTests(unittest.TestCase):
    def test_normalize_payload_openbsd(self):
        payload = load_json("nvd_openbsd_openssh.json")
        doc = normalize_nvd_payload(payload, OPENSSH, fetched_at=1000.0)
        self.assertEqual(doc["source"], "nvd")
        self.assertEqual(doc["vendor"], "openbsd")
        self.assertEqual(doc["product"], "openssh")
        self.assertEqual(doc["fetched_at"], 1000.0)
        self.assertEqual(doc["count"], 3)
        self.assertEqual([item["id"] for item in doc["cves"]],
                         ["CVE-2023-38408", "CVE-2024-6387", "CVE-2025-99999"])
        regreSSHion = doc["cves"][1]
        self.assertEqual(regreSSHion["cvss_score"], 8.1)
        self.assertEqual(regreSSHion["cvss_severity"], "HIGH")
        self.assertEqual(regreSSHion["cvss_version"], "3.1")
        self.assertIn("CVSS:3.1", regreSSHion["cvss_vector"])
        self.assertEqual(regreSSHion["cwes"], ["CWE-362", "CWE-364"])
        self.assertIn("signal handler race condition",
                      regreSSHion["description"])
        self.assertEqual(len(regreSSHion["affected"]), 2)
        range_entry = regreSSHion["affected"][0]
        self.assertEqual(range_entry["version"], "*")
        self.assertEqual(range_entry["version_start_including"], "8.6")
        self.assertEqual(range_entry["version_end_excluding"], "9.8")
        self.assertFalse(range_entry["conditional"])
        exact_entry = regreSSHion["affected"][1]
        self.assertEqual(exact_entry["version"], "8.5p1")
        self.assertEqual(exact_entry["update"], "p1")
        self.assertEqual(len(regreSSHion["vendor_advisories"]), 1)
        self.assertEqual(regreSSHion["vendor_advisories"][0]["url"],
                         "https://www.openbsd.org/errata74.html")
        self.assertEqual(regreSSHion["nvd_url"],
                         "https://nvd.nist.gov/vuln/detail/CVE-2024-6387")
        # CVSS v2 fallback.
        old = doc["cves"][2]
        self.assertEqual(old["cvss_score"], 7.5)
        self.assertEqual(old["cvss_severity"], "HIGH")
        self.assertEqual(old["cvss_version"], "2.0")

    def test_normalize_filters_other_products(self):
        doc = normalize_nvd_payload(load_json("nvd_openbsd_openssh.json"), NGINX,
                                    fetched_at=1.0)
        self.assertEqual(doc["count"], 0)
        self.assertEqual(doc["cves"], [])

    def test_conditional_negated_and_nested_configurations(self):
        cve = {
            "id": "CVE-2099-0001",
            "descriptions": [{"lang": "en", "value": "fixture"}],
            "configurations": [
                {"nodes": [
                    {"operator": "OR", "cpeMatch": [
                        {"vulnerable": True,
                         "criteria": "cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*"}]},
                    {"operator": "OR", "cpeMatch": [
                        {"vulnerable": True,
                         "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]},
                ]},
                {"nodes": [
                    {"operator": "AND", "cpeMatch": [
                        {"vulnerable": True,
                         "criteria": "cpe:2.3:a:openbsd:openssh:9.1:*:*:*:*:*:*:*"},
                        {"vulnerable": True,
                         "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]},
                ]},
                {"nodes": [
                    {"operator": "OR", "negate": True, "cpeMatch": [
                        {"vulnerable": True,
                         "criteria": "cpe:2.3:a:openbsd:openssh:9.2:*:*:*:*:*:*:*"}]},
                ]},
                {"nodes": [
                    {"operator": "OR", "children": [
                        {"operator": "OR", "cpeMatch": [
                            {"vulnerable": True,
                             "criteria": "cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*"}]}]},
                ]},
                {"nodes": [
                    {"operator": "OR", "cpeMatch": [
                        {"vulnerable": False,
                         "criteria": "cpe:2.3:a:openbsd:openssh:9.4:*:*:*:*:*:*:*"}]},
                ]},
            ],
        }
        record = normalize_nvd_cve(cve, OPENSSH)
        versions = [entry["version"] for entry in record["affected"]]
        self.assertEqual(versions, ["9.0", "9.1", "9.3"])
        self.assertTrue(all(entry["conditional"]
                            for entry in record["affected"]))
        only_negated = {
            "id": "CVE-2099-0002",
            "configurations": [{"nodes": [
                {"operator": "OR", "negate": True, "cpeMatch": [
                    {"vulnerable": True,
                     "criteria": "cpe:2.3:a:openbsd:openssh:9.2:*:*:*:*:*:*:*"}]}]}],
        }
        self.assertIsNone(normalize_nvd_cve(only_negated, OPENSSH))

    def test_fetch_nvd_product_paginates_and_sends_key(self):
        payload = load_json("nvd_openbsd_openssh.json")
        calls = []

        def fake_get(url, headers):
            calls.append((url, dict(headers)))
            if "startIndex=0" in url:
                page = dict(payload, vulnerabilities=payload["vulnerabilities"][:1],
                            totalResults=3, resultsPerPage=1, startIndex=0)
            else:
                page = dict(payload, vulnerabilities=payload["vulnerabilities"][1:],
                            totalResults=3, resultsPerPage=1, startIndex=1)
            return json.dumps(page).encode("utf-8")

        doc = fetch_nvd_product(OPENSSH, fake_get, api_key="fixture-key",
                                page_size=1, max_pages=5, now=1234.0,
                                base_url="https://nvd.example/cves")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][1], {"apiKey": "fixture-key"})
        self.assertNotIn("fixture-key", calls[0][0])
        self.assertIn("virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh",
                      calls[0][0])
        self.assertIn("resultsPerPage=1", calls[0][0])
        self.assertIn("startIndex=0", calls[0][0])
        self.assertIn("startIndex=1", calls[1][0])
        self.assertEqual(doc["count"], 3)
        self.assertEqual(doc["fetched_at"], 1234.0)
        self.assertEqual(doc["pages"], 2)
        self.assertEqual(doc["total_results"], 3)
        self.assertEqual(doc["source_url"], "https://nvd.example/cves")

    def test_fetch_nvd_bad_json_and_page_cap(self):
        with self.assertRaises(CveFeedError):
            fetch_nvd_product(OPENSSH, lambda url, headers: b"not json")
        payload = load_json("nvd_openbsd_openssh.json")
        calls = []

        def fake_get(url, headers):
            calls.append(url)
            return json.dumps(dict(payload, totalResults=99)).encode("utf-8")

        doc = fetch_nvd_product(OPENSSH, fake_get, page_size=1, max_pages=2,
                                now=5.0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(doc["pages"], 2)
        self.assertEqual(doc["count"], 3)


class KevEpssTests(unittest.TestCase):
    def test_parse_kev_payload(self):
        doc = parse_kev_payload(load_json("kev.json"), fetched_at=500.0,
                                source_url="https://kev.example/feed.json")
        self.assertEqual(doc["source"], "cisa_kev")
        self.assertEqual(doc["catalog_version"], "2026.12.23")
        self.assertEqual(doc["count"], 3)
        self.assertEqual(doc["fetched_at"], 500.0)
        entry = doc["vulnerabilities"]["CVE-2024-6387"]
        self.assertEqual(entry["vendor"], "OpenBSD")
        self.assertEqual(entry["product"], "OpenSSH")
        self.assertEqual(entry["date_added"], "2024-07-04")
        self.assertIn("Apply mitigations", entry["required_action"])
        self.assertEqual(entry["ransomware"], "Unknown")
        self.assertEqual(entry["cwes"], ["CWE-362"])
        with self.assertRaises(CveFeedError):
            parse_kev_payload([])
        with self.assertRaises(CveFeedError):
            fetch_kev(lambda url, headers: b"[]", base_url="https://x/kev")

    def test_parse_epss_payload(self):
        entries = parse_epss_payload(load_json("epss.json"), fetched_at=700.0)
        self.assertEqual(len(entries), 4)
        entry = entries["CVE-2024-6387"]
        self.assertAlmostEqual(entry["score"], 0.97443, places=6)
        self.assertAlmostEqual(entry["percentile"], 0.99953, places=6)
        self.assertEqual(entry["date"], "2026-12-22")
        self.assertEqual(entry["fetched_at"], 700.0)
        bad = {"data": [{"cve": "CVE-1", "epss": "x", "percentile": "1"},
                        {"cve": "", "epss": "0.1", "percentile": "0.1"},
                        {"cve": "CVE-2", "epss": "0.2", "percentile": "0.5",
                         "date": "2026-01-01"}]}
        cleaned = parse_epss_payload(bad, fetched_at=1.0)
        self.assertEqual(sorted(cleaned), ["CVE-2"])
        with self.assertRaises(CveFeedError):
            parse_epss_payload("nope")

    def test_fetch_epss_batches(self):
        calls = []

        def fake_get(url, headers):
            calls.append(url)
            cve = url.split("cve=")[-1]
            return json.dumps({"data": [
                {"cve": cve, "epss": "0.5", "percentile": "0.9",
                 "date": "2026-12-22"}]}).encode("utf-8")

        entries = fetch_epss(["cve-2024-6387", "CVE-2023-38408", "CVE-2024-6387"],
                             fake_get, batch_size=1, now=20.0,
                             base_url="https://epss.example/epss")
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].startswith("https://epss.example/epss?cve="))
        self.assertEqual(sorted(entries), ["CVE-2023-38408", "CVE-2024-6387"])
        self.assertEqual(entries["CVE-2024-6387"]["fetched_at"], 20.0)


class NginxVendorTests(unittest.TestCase):
    def test_parse_nginx_fixture(self):
        adv = parse_nginx_advisories(load_text("nginx_advisories.html"))
        self.assertEqual(sorted(adv), ["CVE-2026-123633", "CVE-2026-99999"])
        record = adv["CVE-2026-123633"]
        self.assertEqual(record["title"], "Use-after-free in HTTP/2")
        self.assertEqual(record["advisory_url"],
                         "https://my.f5.com/manage/s/article/K000163928")
        self.assertEqual(record["not_vulnerable"], ["1.31.9", "1.30.7"])
        self.assertEqual(record["vulnerable_ranges"], [["1.19.7", "1.31.8"]])
        self.assertFalse(record["vulnerable_all"])
        self.assertEqual(record["source"], "nginx.org")

    def test_nginx_verdict_is_branch_aware(self):
        record = parse_nginx_advisories(
            load_text("nginx_advisories.html"))["CVE-2026-123633"]
        cases = {
            "1.19.6": False, "1.19.7": True, "1.29.9": True,
            "1.30.6": True, "1.30.7": False, "1.30.8": False,
            "1.31.7": True, "1.31.8": True, "1.31.9": False,
            "1.32.0": False,
        }
        for version, expected in cases.items():
            with self.subTest(version=version):
                self.assertIs(nginx_advisory_verdict(version, record), expected)

    def test_nginx_parse_all_versions_and_missing_advisory_link(self):
        html = (
            '<ul><li><p>An error log data are not sanitized<br>'
            '<a href="https://www.cve.org/CVERecord?id=CVE-2009-4487">'
            'CVE-2009-4487</a><br>Not vulnerable: none<br>Vulnerable: all'
            '</p></li></ul>')
        adv = parse_nginx_advisories(
            html, source_url="https://nginx.org/en/security_advisories.html")
        record = adv["CVE-2009-4487"]
        self.assertTrue(record["vulnerable_all"])
        self.assertEqual(record["vulnerable_ranges"], [])
        self.assertEqual(record["not_vulnerable"], [])
        self.assertEqual(record["advisory_url"],
                         "https://nginx.org/en/security_advisories.html")
        self.assertTrue(nginx_advisory_verdict("9.9.9", record))

    def test_nginx_verdict_all_fix_only_and_single(self):
        all_versions = {"vulnerable_all": True, "not_vulnerable": [],
                        "vulnerable_ranges": []}
        self.assertTrue(nginx_advisory_verdict("1.0.0", all_versions))
        fixed = {"vulnerable_all": True, "not_vulnerable": ["1.2.0"],
                 "vulnerable_ranges": []}
        self.assertTrue(nginx_advisory_verdict("1.1.0", fixed))
        self.assertFalse(nginx_advisory_verdict("1.2.0", fixed))
        self.assertFalse(nginx_advisory_verdict("1.3.0", fixed))
        single = {"vulnerable_all": False, "not_vulnerable": ["1.5.0"],
                  "vulnerable_ranges": [["1.0.0", "1.0.0"]]}
        self.assertTrue(nginx_advisory_verdict("1.0.0", single))
        self.assertFalse(nginx_advisory_verdict("1.0.1", single))
        self.assertIsNone(nginx_advisory_verdict("", record=single))
        self.assertIsNone(nginx_advisory_verdict("1.0.0", None))

    def test_fetch_vendor_nginx(self):
        doc = fetch_vendor_nginx(
            lambda url, headers: load_bytes("nginx_advisories.html"),
            base_url="https://nginx.example/advisories", now=10.0)
        self.assertEqual(doc["source"], "vendor_nginx")
        self.assertEqual(doc["count"], 2)
        self.assertEqual(doc["fetched_at"], 10.0)
        self.assertEqual(doc["source_url"], "https://nginx.example/advisories")
        with self.assertRaises(CveFeedError):
            fetch_vendor_nginx(lambda url, headers: b"<html>changed</html>")


class ApacheVendorTests(unittest.TestCase):
    def test_parse_apache_mixed_versions(self):
        records = parse_apache_advisories(load_json("apache_advisories.json"))
        self.assertEqual(sorted(records), ["CVE-2021-41773",
                                          "CVE-2026-56154",
                                          "CVE-2026-56155"])
        old = records["CVE-2021-41773"]
        self.assertIn("path traversal", old["title"])
        self.assertTrue(old["uncertain"])
        self.assertEqual(len(old["affected_ranges"]), 2)
        self.assertTrue(old["affected_ranges"][0]["uncertain"] is False)
        self.assertTrue(old["affected_ranges"][1]["uncertain"] is True)
        new = records["CVE-2026-56154"]
        self.assertEqual(new["title"],
                         "mod_rewrite use-after-free in Apache HTTP Server")
        self.assertEqual(new["advisory_url"],
                         "https://httpd.apache.org/security/vulnerabilities_24.html")
        self.assertFalse(new["uncertain"])
        rng = new["affected_ranges"][0]
        self.assertIsNone(rng["start"])
        self.assertEqual((rng["end"], rng["end_inclusive"]),
                         ("2.4.68", True))
        legacy = records["CVE-2026-56155"]
        rng = legacy["affected_ranges"][0]
        self.assertEqual((rng["start"], rng["end"], rng["end_inclusive"]),
                         ("2.4.0", "2.4.49", False))

    def test_apache_verdicts(self):
        records = parse_apache_advisories(load_json("apache_advisories.json"))
        old = records["CVE-2021-41773"]
        self.assertEqual(apache_advisory_verdict("2.4.48", old), (False, False))
        self.assertEqual(apache_advisory_verdict("2.4.49", old), (True, False))
        self.assertEqual(apache_advisory_verdict("2.4.50", old), (True, True))
        self.assertEqual(apache_advisory_verdict("2.4.51", old), (False, False))
        new = records["CVE-2026-56154"]
        self.assertEqual(apache_advisory_verdict("2.4.57", new), (True, False))
        self.assertEqual(apache_advisory_verdict("2.4.68", new), (True, False))
        self.assertEqual(apache_advisory_verdict("2.4.69", new), (False, False))
        self.assertEqual(apache_advisory_verdict("2.2.0", new), (True, False))
        legacy = records["CVE-2026-56155"]
        self.assertEqual(apache_advisory_verdict("2.3.0", legacy), (False, False))
        self.assertEqual(apache_advisory_verdict("2.4.48", legacy), (True, False))
        self.assertEqual(apache_advisory_verdict("2.4.49", legacy), (False, False))
        self.assertEqual(apache_advisory_verdict("", new), (None, False))
        self.assertEqual(apache_advisory_verdict("2.4.57", None), (None, False))

    def test_apache_bad_payloads_and_fetch(self):
        with self.assertRaises(CveFeedError):
            parse_apache_advisories("{bad json")
        with self.assertRaises(CveFeedError):
            parse_apache_advisories({"no": "list here"})
        self.assertEqual(parse_apache_advisories([]), {})
        with self.assertRaises(CveFeedError):
            fetch_vendor_apache(lambda url, headers: b"[]")
        doc = fetch_vendor_apache(
            lambda url, headers: json.dumps(
                load_json("apache_advisories.json")).encode("utf-8"),
            base_url="https://apache.example/vulns.json", now=30.0)
        self.assertEqual(doc["source"], "vendor_apache_httpd")
        self.assertEqual(doc["count"], 3)
        self.assertEqual(doc["fetched_at"], 30.0)


class HttpAndCacheTests(unittest.TestCase):
    def test_default_fetch_local_server_headers_and_retry(self):
        state = {"flaky": 0}

        def flaky(query):
            state["flaky"] += 1
            if state["flaky"] == 1:
                return 503, b"busy"
            return 200, b"ok"

        routes = {"ok": b'{"value": 1}', "flaky": flaky, "broken": (500, b"no")}
        with FeedHTTPServer(routes) as server:
            data = default_fetch(server.url("ok"), headers={"X-Test": "yes"})
            self.assertEqual(json.loads(data.decode("utf-8")), {"value": 1})
            first = server.requests_for("ok")[0]
            self.assertEqual(first["headers"].get("x-test"), "yes")
            self.assertIn("xhackguard-hostscan", first["headers"].get("user-agent", ""))

            sleeps = []
            data = default_fetch(server.url("flaky"), max_retries=1,
                                 sleep=sleeps.append)
            self.assertEqual(data, b"ok")
            self.assertEqual(len(sleeps), 1)
            self.assertEqual(len(server.requests_for("flaky")), 2)

            with self.assertRaises(CveFeedError) as ctx:
                default_fetch(server.url("broken"), sleep=lambda s: None)
            self.assertIn("HTTP 500", str(ctx.exception))
            self.assertEqual(len(server.requests_for("broken")), 1)

            with self.assertRaises(CveFeedError):
                default_fetch(server.url("missing"), sleep=lambda s: None)

    def test_cache_roundtrip_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = CveCache(tmp)
            doc = {"count": 1, "cves": [], "fetched_at": 1.0}
            cache.write_product(OPENSSH, doc)
            self.assertTrue((Path(tmp) / "nvd_openbsd_openssh.json").is_file())
            self.assertEqual(cache.read_product(OPENSSH), doc)
            cache.write_vendor("nginx", {"advisories": {}})
            self.assertTrue((Path(tmp) / "vendor_nginx.json").is_file())
            cache.write_kev({"vulnerabilities": {}})
            cache.write_epss({"entries": {}})
            self.assertEqual(cache.read_kev(), {"vulnerabilities": {}})
            self.assertEqual(cache.read_epss(), {"entries": {}})
            self.assertEqual(sorted(path.name for path in Path(tmp).iterdir()),
                             ["epss.json", "kev.json",
                              "nvd_openbsd_openssh.json", "vendor_nginx.json"])
            self.assertIsNone(cache.read_product(APACHE_HTTPD))
            (Path(tmp) / "kev.json").write_text("{broken", encoding="utf-8")
            with self.assertRaises(CveCacheError):
                cache.read_kev()


if __name__ == "__main__":
    unittest.main()
