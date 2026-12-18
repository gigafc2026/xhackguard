"""Every verdict of the response comparator, including the boring ones."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core import response_diff, response_sig  # noqa: E402

PAGE = ("<html><body><h1>Item</h1><p>price 100</p><p>stock ready</p>"
        "<p>deskripsi produk lengkap di sini</p></body></html>")
OTHER_SHORT = ("<html><body><h1>Galeri</h1><p>harga kosong</p><p>stok habis</p>"
               "<p>keterangan lain sama sekali</p></body></html>")
OTHER_LONG = PAGE + "<p>" + ("kata " * 120) + "</p>"
SOFT = "<html><body><h1>Portal</h1><p>tidak ada</p></body></html>"
EDITED = PAGE.replace("price 100", "sqlstate syntax error")


class Fake:
    def __init__(self, status=200, text="", error="", blocked=False):
        self.status = status
        self.text = text
        self.error = error
        self.blocked = blocked
        self.url = ""


class CompareTests(unittest.TestCase):
    def test_identical(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, PAGE))
        self.assertEqual(diff.verdict, "identical")
        self.assertFalse(diff.interesting)

    def test_same_ignores_whitespace_noise(self):
        noisy = PAGE.replace("</p>", "</p>\n  ")
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, noisy))
        self.assertIn(diff.verdict, ("identical", "same"))
        self.assertFalse(diff.interesting)

    def test_structural_on_status_change(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(500, PAGE))
        self.assertEqual(diff.verdict, "structural")
        self.assertTrue(diff.status_changed)
        self.assertTrue(diff.interesting)

    def test_structural_on_length_jump(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, OTHER_LONG))
        self.assertEqual(diff.verdict, "structural")
        self.assertTrue(diff.interesting)

    def test_different_on_unrelated_page(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, OTHER_SHORT))
        self.assertEqual(diff.verdict, "different")
        self.assertTrue(diff.interesting)

    def test_soft_wins_over_different(self):
        soft = response_sig.Soft404(200, SOFT, "/missing")
        probe = Fake(200, SOFT + "<p>halaman lain</p>")
        diff = response_diff.compare(Fake(200, PAGE), probe, soft=soft)
        self.assertEqual(diff.verdict, "soft")
        self.assertFalse(diff.interesting)

    def test_blocked_probe_is_failed(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(0, "", blocked=True))
        self.assertEqual(diff.verdict, "failed")
        self.assertFalse(diff.interesting)

    def test_error_probe_is_failed(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(0, "", error="boom"))
        self.assertEqual(diff.verdict, "failed")
        self.assertFalse(diff.interesting)

    def test_missing_side_is_different(self):
        self.assertEqual(response_diff.compare(None, Fake(200, PAGE)).verdict,
                         "different")
        self.assertEqual(response_diff.compare(Fake(200, PAGE), None).verdict,
                         "different")


class TokenTests(unittest.TestCase):
    def test_new_tokens_are_reported(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, EDITED))
        self.assertIn("sqlstate", diff.new_tokens)
        self.assertNotIn("price", diff.new_tokens)

    def test_lost_tokens_are_reported(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, EDITED))
        self.assertIn("price", diff.lost_tokens)

    def test_tokens_only_in_helper(self):
        self.assertEqual(response_diff.tokens_only_in(Fake(200, EDITED), None), [])
        self.assertIn("sqlstate",
                      response_diff.tokens_only_in(Fake(200, EDITED), Fake(200, PAGE)))

    def test_describe_mentions_the_verdict(self):
        diff = response_diff.compare(Fake(200, PAGE), Fake(200, OTHER_SHORT))
        self.assertIn("verdict=different", diff.describe())


if __name__ == "__main__":
    unittest.main()
