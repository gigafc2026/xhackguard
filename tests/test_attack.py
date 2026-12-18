"""Attack and patch text enrichment."""

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from core import attack  # noqa: E402
from core.plugin_api import Finding, Severity  # noqa: E402

TABLE = REPO / "data" / "attack_methods.json"


def make(sink, cwe="CWE-89", tag="sqli.php", file="app/x.php", extra=None, line=7):
    payload = {"sink": sink} if sink is not None else {}
    payload.update(extra or {})
    return Finding(
        title="t", severity=Severity.CRITICAL, category="injection",
        file=file, line=line, cwe=cwe, tags=[tag] if tag else [],
        extra=payload,
    )


class TableTests(unittest.TestCase):
    def test_table_parses(self):
        data = json.loads(TABLE.read_text(encoding="utf-8"))
        self.assertRegex(data["updated"], r"^\d{4}-\d{2}-\d{2}$")

    def test_every_class_has_method_and_patch(self):
        data = attack._load(TABLE)
        self.assertTrue(data.get("classes"))
        for name, block in data["classes"].items():
            with self.subTest(name=name):
                self.assertTrue(block.get("method"), "no method")
                self.assertTrue(block.get("payloads", {}).get("generic"), "no payload")
                self.assertTrue(block.get("patch", {}).get("generic"), "no patch")

    def test_payloads_use_the_param_placeholder(self):
        data = attack._load(TABLE)
        for name, block in data["classes"].items():
            for variant, items in block["payloads"].items():
                for item in items:
                    with self.subTest(cls=name, variant=variant):
                        self.assertIn("{param}", item)


class SourceTests(unittest.TestCase):
    def test_get_is_recognised(self):
        self.assertEqual(attack._source_of("$id = $_GET['p'];"), "GET")

    def test_cookie_is_recognised(self):
        self.assertEqual(attack._source_of("$m = $_COOKIE['members'];"), "COOKIE")

    def test_php_self_is_recognised(self):
        self.assertEqual(attack._source_of("$s = $_SERVER['PHP_SELF'];"), "SELF")

    def test_param_extracted(self):
        self.assertEqual(attack._param_of("$_GET['dataNomor']"), "dataNomor")
        self.assertEqual(attack._param_of('$_POST["transid"]'), "transid")

    def test_param_absent(self):
        self.assertEqual(attack._param_of("where id='$idx'"), "")


class QuoteTests(unittest.TestCase):
    def test_variable_in_a_literal_is_single_quoted(self):
        self.assertEqual(attack._is_quoted("where id='$idx'", "idx"), (True, False))

    def test_variable_outside_a_literal_is_bare(self):
        self.assertEqual(attack._is_quoted("balance-$jumlah", "jumlah"), (False, False))

    def test_array_key_quote_is_ignored(self):
        self.assertEqual(attack._is_quoted("$p = $_GET['p']", "p"), (False, False))

    def test_unknown_param_falls_back_to_the_pattern(self):
        self.assertEqual(attack._is_quoted("where id='$idx'", ""), (True, False))

    def test_plain_line_is_bare(self):
        self.assertEqual(attack._is_quoted("limit $batas,20", "batas"), (False, False))


class ResolveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        attack.reset_cache()

    def _write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_variable_is_traced_to_the_parameter(self):
        self._write("app/x.php",
                    "$p = $_GET['pasar'];\n"
                    "$r = mysqli_query($db, \"select 1 where id='$p'\");\n")
        f = make("$r = mysqli_query($db, \"select 1 where id='$p'\")", line=2)
        text, _ = attack.describe(f, root=self.root)
        self.assertIn("pasar=x'", text)

    def test_source_on_the_line_wins(self):
        self._write("app/x.php", "$r = mysqli_query($db, $_GET['id']);\n")
        f = make("$r = mysqli_query($db, $_GET['id'])", line=1)
        text, _ = attack.describe(f, root=self.root)
        self.assertIn("id=", text)

    def test_missing_file_is_not_fatal(self):
        f = make("$r = mysqli_query($db, \"id='$q'\")", file="app/none.php", line=9)
        text, _ = attack.describe(f, root=self.root)
        self.assertIn("PARAM", text)

    def test_no_root_uses_the_placeholder(self):
        f = make("$r = mysqli_query($db, \"id='$q'\")")
        text, _ = attack.describe(f)
        self.assertIn("PARAM", text)

    def test_unrelated_assignment_is_ignored(self):
        self._write("app/x.php", "$q = 5;\n$r = mysqli_query($db, \"id='$q'\");\n")
        f = make("$r = mysqli_query($db, \"id='$q'\")", line=2)
        text, _ = attack.describe(f, root=self.root)
        self.assertIn("PARAM", text)


class DescribeTests(unittest.TestCase):
    def test_quoted_get_uses_the_real_param(self):
        f = make("mysqli_query($db, \"select kode from t where id='$idx'\") "
                 "with $idx = $_GET['p']")
        text, _ = attack.describe(f)
        self.assertIn("p=x'", text)
        self.assertIn("curl", text)
        self.assertIn("AND 1=2", text)

    def test_cookie_source_uses_cookie_header(self):
        f = make("$cekmember = mysqli_query($db, \"select user from u where user='$members'\") "
                 "with $members = $_COOKIE['members']")
        text, _ = attack.describe(f)
        self.assertIn("-b '", text)
        self.assertIn("members=", text)

    def test_bare_value_has_no_stray_quote(self):
        f = make("mysqli_query($db, 'update u set balance=balance-$jumlah') "
                 "with $jumlah = $_POST['jumlah']")
        text, _ = attack.describe(f)
        self.assertIn("jumlah=1 AND 1=2", text)

    def test_php_patch_uses_prepare(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")")
        _, patch = attack.describe(f)
        self.assertIn("prepare", patch)
        self.assertIn("bind_param", patch)

    def test_non_php_gets_generic_patch(self):
        f = make("cur.execute(f'select 1 where id={i}')", file="app/x.py",
                 tag="sqli.python")
        _, patch = attack.describe(f)
        self.assertIn("%s", patch)

    def test_no_source_still_yields_generic_text(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")")
        text, _ = attack.describe(f)
        self.assertIn("PARAM", text)
        self.assertIn("belum terlihat", text)

    def test_missing_sink_is_not_fatal(self):
        f = make(None)
        text, _ = attack.describe(f)
        self.assertIn("PARAM", text)

    def test_unknown_class_is_quiet(self):
        f = make("x()", cwe="CWE-999", tag="lain")
        self.assertEqual(attack.describe(f), ("", ""))

    def test_tag_wins_over_cwe(self):
        f = make("system($x)", cwe="CWE-89", tag="cmdi.php")
        text, _ = attack.describe(f)
        self.assertIn(";id", text)


class EnrichTests(unittest.TestCase):
    def test_fills_both_fields(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\") "
                 "with $idx = $_GET['p']")
        self.assertTrue(attack.enrich(f))
        self.assertIn("curl", f.extra["attack"])
        self.assertIn("prepare", f.extra["patch"])

    def test_keeps_existing_text(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")",
                 extra={"attack": "milik plugin", "patch": "milik plugin"})
        self.assertFalse(attack.enrich(f))
        self.assertEqual(f.extra["attack"], "milik plugin")

    def test_partial_text_is_completed(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")",
                 extra={"attack": "milik plugin"})
        self.assertTrue(attack.enrich(f))
        self.assertEqual(f.extra["attack"], "milik plugin")
        self.assertIn("prepare", f.extra["patch"])

    def test_idempotent(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")")
        attack.enrich(f)
        first = f.extra["attack"]
        self.assertFalse(attack.enrich(f))
        self.assertEqual(f.extra["attack"], first)

    def test_extra_replaced_when_not_a_dict(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")")
        f.extra = None
        self.assertTrue(attack.enrich(f))
        self.assertIsInstance(f.extra, dict)

    def test_unknown_finding_unchanged(self):
        f = make("x()", cwe="CWE-999", tag="lain")
        self.assertFalse(attack.enrich(f))
        self.assertEqual(f.extra, {"sink": "x()"})

    def test_text_is_capped(self):
        f = make("mysqli_query($db, \"select 1 where id='$idx'\")")
        attack.enrich(f)
        self.assertLessEqual(len(f.extra["attack"]), attack.MAX_TEXT)

    def test_bulk_count(self):
        items = [make("mysqli_query($db, \"id='$idx'\")") for _ in range(3)]
        self.assertEqual(attack.enrich_all(items), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
