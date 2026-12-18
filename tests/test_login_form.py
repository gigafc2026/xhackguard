"""Login form discovery tests.

The heuristics must be narrow: one named password field, an in-origin action and
a user field that can be derived from the markup. These tests pin both the hits
and the misses, because a false positive here submits credentials to the wrong
place.

Reachability is pinned too: a linked page must win over a guessed path, a guess
must still find an unlinked form, and the total number of fetches must stay
inside the documented ceilings.
"""

from __future__ import annotations

import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from poc import login_form  # noqa: E402
from tests.fixtures import poc_server, safe_server  # noqa: E402

SITE = "https://app.test/"

PLAIN = """<html><body>
<form method="post" action="/signin">
<input type="hidden" name="_token" value="tok999">
<input name="email">
<input type="password" name="password">
</form></body></html>"""

LOGIN_PLAIN = """<html><body>
<form method="post" action="/login">
<input name="user"><input type="password" name="password">
</form></body></html>"""

TWO_PASSWORDS = """<html><body>
<form method="post" action="/signin">
<input name="email">
<input type="password" name="password">
<input type="password" name="password2">
</form></body></html>"""

CROSS_ORIGIN = """<html><body>
<form method="post" action="https://example.org/login">
<input name="email"><input type="password" name="password">
</form></body></html>"""

CAPTCHA = """<html><body>
<form method="post" action="/captcha">
<input name="user"><input type="password" name="password">
<input name="kode_captcha"><img src="/captcha.png">
</form></body></html>"""

NO_PASSWORD = """<html><body>
<form method="post" action="/profile"><input name="email"></form>
</body></html>"""

META_CSRF = """<html><head>
<meta name="csrf-token" content="meta777">
</head><body>
<form method="post" action="/login">
<input type="hidden" name="_token" value="">
<input name="user"><input type="password" name="password">
</form></body></html>"""

LINKS = """<html><body>
<a href="/register">register</a>
<a href="/login">login</a>
<a href="/logout">logout</a>
</body></html>"""

LANDING_WITH_LINK = """<html><body>
<a href="/signin">sign in</a>
</body></html>"""

BARE = "<html><body>nothing here</body></html>"


class Fetch:
    """Stand-in for the engine's fetch callback, keyed by URL."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if url in self.pages:
            return self.pages[url]
        raise OSError("404")


class ParseTests(unittest.TestCase):
    def test_detects_plain_form(self):
        found = login_form.parse(PLAIN, SITE + "signin")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].user_field, "email")
        self.assertEqual(found[0].pass_field, "password")
        self.assertEqual(found[0].method, "post")
        self.assertEqual(found[0].action, SITE + "signin")

    def test_hidden_token_is_kept(self):
        found = login_form.parse(PLAIN, SITE + "signin")
        self.assertEqual(found[0].csrf_field, "_token")
        self.assertEqual(found[0].hidden.get("_token"), "tok999")

    def test_pairs_carry_credentials_and_token(self):
        found = login_form.parse(PLAIN, SITE + "signin")
        data = dict(found[0].pairs("alice", "s3cret"))
        self.assertEqual(data["email"], "alice")
        self.assertEqual(data["password"], "s3cret")
        self.assertEqual(data["_token"], "tok999")

    def test_two_password_fields_are_rejected(self):
        self.assertEqual(login_form.parse(TWO_PASSWORDS, SITE), [])

    def test_cross_origin_action_is_rejected(self):
        self.assertEqual(login_form.parse(CROSS_ORIGIN, SITE), [])

    def test_page_without_password_is_rejected(self):
        self.assertEqual(login_form.parse(NO_PASSWORD, SITE), [])

    def test_captcha_field_marks_the_form_manual(self):
        found = login_form.parse(CAPTCHA, SITE + "captcha")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].user_field, "user")
        self.assertEqual(found[0].captcha_fields, ("kode_captcha",))
        self.assertTrue(found[0].captcha_image)
        self.assertTrue(found[0].needs_manual)
        self.assertIn("manual", found[0].describe())

    def test_captcha_field_is_skipped_when_picking_the_user_field(self):
        html = ("<form method=\"post\" action=\"/x\">"
                "<input name=\"user\">"
                "<input name=\"kode_captcha\">"
                "<input type=\"password\" name=\"password\"></form>")
        found = login_form.parse(html, SITE + "x")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].user_field, "user")

    def test_meta_token_overrides_empty_hidden_field(self):
        found = login_form.parse(META_CSRF, SITE + "login")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].csrf_field, "_token")
        self.assertEqual(found[0].hidden.get("_token"), "meta777")

    def test_meta_token_creates_the_field_when_absent(self):
        html = ("<meta name=\"csrf-token\" content=\"meta888\">"
                "<form method=\"post\" action=\"/login\">"
                "<input name=\"user\">"
                "<input type=\"password\" name=\"password\"></form>")
        found = login_form.parse(html, SITE + "login")
        self.assertEqual(found[0].hidden.get("_token"), "meta888")


class LinkTests(unittest.TestCase):
    def test_login_link_is_found(self):
        links = login_form.login_links(LINKS, SITE)
        self.assertEqual(links, [SITE + "login"])

    def test_register_and_logout_are_skipped(self):
        links = login_form.login_links(LINKS, SITE)
        self.assertNotIn(SITE + "register", links)
        self.assertNotIn(SITE + "logout", links)

    def test_single_anchor_page_is_found(self):
        self.assertEqual(login_form.login_links(LANDING_WITH_LINK, SITE),
                         [SITE + "signin"])


class GuessTests(unittest.TestCase):
    def test_guess_reaches_an_unlinked_login_page(self):
        fetch = Fetch({SITE: BARE, SITE + "login": LOGIN_PLAIN})
        form = login_form.discover(fetch, SITE)
        self.assertIsNotNone(form)
        self.assertTrue(form.action.endswith("/login"))
        self.assertIn(SITE + "login", fetch.calls)

    def test_links_win_over_guesses(self):
        fetch = Fetch({SITE: LANDING_WITH_LINK,
                       SITE + "signin": PLAIN,
                       SITE + "login": LOGIN_PLAIN})
        form = login_form.discover(fetch, SITE)
        self.assertIsNotNone(form, "calls=" + repr(fetch.calls))
        self.assertEqual(form.source_url, SITE + "signin",
                         "calls=" + repr(fetch.calls))
        self.assertNotIn(SITE + "login", fetch.calls,
                         "calls=" + repr(fetch.calls))

    def test_the_landing_page_itself_wins(self):
        fetch = Fetch({SITE: PLAIN, SITE + "login": LOGIN_PLAIN})
        form = login_form.discover(fetch, SITE)
        self.assertEqual(form.source_url, SITE)
        self.assertEqual(len(fetch.calls), 1)

    def test_guessing_is_bounded(self):
        fetch = Fetch({SITE: BARE})
        self.assertIsNone(login_form.discover(fetch, SITE))
        self.assertLessEqual(len(fetch.calls),
                             login_form.MAX_PAGES + login_form.MAX_GUESSES)

    def test_no_duplicate_fetch_when_the_target_is_already_login(self):
        fetch = Fetch({SITE + "login": LOGIN_PLAIN})
        form = login_form.discover(fetch, SITE + "login")
        self.assertIsNotNone(form)
        self.assertEqual(fetch.calls.count(SITE + "login"), 1)


def _fetch(url, timeout=5.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.read().decode("utf-8", "replace")
        finally:
            exc.close()


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_discover_walks_from_landing_page_to_signin(self):
        form = login_form.discover(_fetch, self.url)
        self.assertIsNotNone(form, "no form discovered from the landing page")
        self.assertTrue(form.action.endswith("/signin"))
        self.assertEqual(form.user_field, "email")
        self.assertFalse(form.needs_manual)

    def test_discovered_form_submits_a_session(self):
        form = login_form.discover(_fetch, self.url)
        body = urllib.parse.urlencode(form.pairs("alice", "a")).encode()
        request = urllib.request.Request(form.action, data=body, method="POST")
        with urllib.request.urlopen(request, timeout=5) as resp:
            cookie = resp.headers.get("Set-Cookie") or ""
        self.assertIn("sid=alice", cookie)

    def test_limits_are_documented_numbers(self):
        self.assertEqual(login_form.MAX_PAGES, 3)
        self.assertEqual(login_form.MAX_GUESSES, 3)
        self.assertLessEqual(login_form.USER_WINDOW, 4)


class SafeServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = safe_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_well_behaved_page_yields_no_form(self):
        self.assertIsNone(login_form.discover(_fetch, self.url))

    def test_parse_of_safe_page_is_empty(self):
        self.assertEqual(login_form.parse(_fetch(self.url), self.url), [])


class EngineAutoLoginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = poc_server.start()
        from poc.registry import PocRegistry
        cls.registry = PocRegistry()
        cls.registry.discover()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_auto_login_establishes_a_session(self):
        from poc.engine import PocEngine, PocOptions

        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=30, crawl=False,
            auto_login=True, account_a="alice:a",
            plugin_ids=["poc.xss"]))
        detail = ("login=" + report.login + " source=" + report.login_source
                  + " errors=" + repr([r.error for r in report.results if not r.ok]))
        self.assertEqual(report.login_source, "discovered", detail)
        self.assertEqual(report.login, "ok", detail)

    def test_auto_login_without_account_only_discovers(self):
        from poc.engine import PocEngine, PocOptions

        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=30, crawl=False,
            auto_login=True, plugin_ids=["poc.xss"]))
        self.assertEqual(report.login, "")
        self.assertEqual(report.login_source, "discovered")

    def test_manual_login_url_wins_over_discovery(self):
        from poc.engine import PocEngine, PocOptions

        engine = PocEngine(self.registry)
        report = engine.run(PocOptions(
            url=self.url, rate=0, max_requests=30, crawl=False,
            auto_login=True, login_url=self.url + "login",
            login_fields=["user={user}", "pass={pass}"],
            account_a="alice:a", plugin_ids=["poc.xss"]))
        self.assertEqual(report.login_source, "manual")
        self.assertEqual(report.login, "ok")


if __name__ == "__main__":
    unittest.main()
