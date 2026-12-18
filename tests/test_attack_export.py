"""Attack and patch blocks must survive every exporter."""

import html
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core.plugin_api import Finding, PluginResult, ScanReport, Severity  # noqa: E402
from reports import exporters  # noqa: E402

ATTACK = "Kirim kutip tunggal.\n  curl -s 'https://TARGET/a.php?p=x%27'"
PATCH = "Sebelum:\nid='$idx'\n\nSesudah:\n$stmt->bind_param('s', $id);"
XSS_ATTACK = "curl -s 'https://TARGET/a.php?q=<script>alert(1)</script>'"


def build(extra):
    finding = Finding(
        title="SQL injection", severity=Severity.CRITICAL, category="injection",
        file="app/a.php", line=22, evidence=">> 22 | mysqli_query($db, $sql)",
        description="d", impact="i", remediation="pakai prepare",
        cwe="CWE-89", confidence="high", plugin_id="injection.flows",
        tags=["sqli.php"], extra=dict(extra),
    )
    result = PluginResult(plugin_id="injection.flows",
                          plugin_name="Injection", findings=[finding])
    report = ScanReport(target="C:/work/app")
    report.results.append(result)
    report.files_scanned = 1
    return report


class RenderedTests(unittest.TestCase):
    def test_markdown_has_both_blocks(self):
        text = exporters.export_markdown(build({"attack": ATTACK, "patch": PATCH}))
        self.assertIn("**Attack method**", text)
        self.assertIn("**Patch**", text)
        self.assertIn("bind_param", text)
        self.assertLess(text.index("**Attack method**"), text.index("**Remediation**"))

    def test_html_has_both_blocks(self):
        doc = exporters.export_html(build({"attack": ATTACK, "patch": PATCH}))
        self.assertIn("Attack method", doc)
        self.assertIn('pre class="evidence patch"', doc)
        self.assertIn("bind_param", doc)

    def test_html_escapes_payload_markup(self):
        doc = exporters.export_html(build({"attack": XSS_ATTACK}))
        self.assertIn(html.escape(XSS_ATTACK), doc)
        self.assertNotIn("<script>alert", doc)

    def test_sarif_carries_attack_in_help_and_properties(self):
        data = json.loads(exporters.export_sarif(build({"attack": ATTACK, "patch": PATCH})))
        rule = data["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertIn("How to verify", rule["help"]["text"])
        props = data["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["attack"], ATTACK)
        self.assertEqual(props["patch"], PATCH)

    def test_json_exposes_both_fields(self):
        data = json.loads(exporters.export_json(build({"attack": ATTACK, "patch": PATCH})))
        flat = data["findings_flat"][0]
        self.assertEqual(flat["extra"]["attack"], ATTACK)
        self.assertEqual(flat["extra"]["patch"], PATCH)


class EmptyTests(unittest.TestCase):
    def test_markdown_omits_sections_when_empty(self):
        text = exporters.export_markdown(build({}))
        self.assertNotIn("**Attack method**", text)
        self.assertNotIn("**Patch**", text)

    def test_html_omits_sections_when_empty(self):
        doc = exporters.export_html(build({}))
        self.assertNotIn("Attack method", doc)
        self.assertNotIn("Patch</h4>", doc)

    def test_extra_none_is_survivable(self):
        report = build({})
        report.results[0].findings[0].extra = None
        self.assertIn("Checks run", exporters.export_markdown(report))


if __name__ == "__main__":
    unittest.main(verbosity=2)
