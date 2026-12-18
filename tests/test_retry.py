"""Retry on 429/503, and the budget rules around it."""

from __future__ import annotations

import http.server
import sys
import threading
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

from core.http_client import BudgetExceeded, HttpClient  # noqa: E402

HITS = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _bump(self):
        key = self.path.split("?")[0]
        HITS[key] = HITS.get(key, 0) + 1
        return HITS[key]

    def _send(self, status, body=b"x", retry_after=None):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if retry_after is not None:
            self.send_header("Retry-After", retry_after)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        hits = self._bump()
        if self.path.startswith("/flaky"):
            if hits <= 2:
                return self._send(503, retry_after="0.1")
            return self._send(200, b"ok")
        if self.path.startswith("/always"):
            return self._send(429, retry_after="0.1")
        return self._send(200, b"ok")

    def do_POST(self):
        self._bump()
        self.send_response(503)
        self.send_header("Content-Length", "0")
        self.end_headers()


class RetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        HITS.clear()

    def _client(self, **kw):
        kw.setdefault("rate", 0)
        kw.setdefault("max_requests", 20)
        client = HttpClient(**kw)
        self.addCleanup(client.close)
        return client

    def test_recovers_from_transient_503(self):
        client = self._client(retries=2)
        result = client.get(self.url + "/flaky")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.attempts, 3)
        self.assertEqual(client.retried, 2)

    def test_gives_up_after_the_retry_cap(self):
        client = self._client(retries=1)
        result = client.get(self.url + "/always")
        self.assertEqual(result.status, 429)
        self.assertEqual(result.attempts, 2)

    def test_retries_off(self):
        client = self._client(retries=0)
        result = client.get(self.url + "/always")
        self.assertEqual(result.attempts, 1)
        self.assertEqual(client.retried, 0)

    def test_post_is_not_retried(self):
        client = self._client(retries=2)
        result = client.post(self.url + "/flaky")
        self.assertEqual(result.status, 503)
        self.assertEqual(result.attempts, 1)

    def test_retries_are_not_charged_to_the_budget(self):
        client = self._client(retries=2)
        client.get(self.url + "/flaky")
        self.assertEqual(client.count, 1)

    def test_scope_narrows_and_restores(self):
        client = self._client(max_requests=10)
        client.push_budget(1)
        self.assertEqual(client.remaining, 1)
        client.get(self.url + "/ok")
        with self.assertRaises(BudgetExceeded):
            client.get(self.url + "/ok")
        client.pop_budget()
        self.assertEqual(client.max_requests, 10)
        self.assertEqual(client.get(self.url + "/ok").status, 200)

    def test_context_manager_restores_after_error(self):
        client = self._client(max_requests=10)
        with client.budget_scope(1):
            client.get(self.url + "/ok")
            with self.assertRaises(BudgetExceeded):
                client.get(self.url + "/ok")
        self.assertEqual(client.max_requests, 10)


if __name__ == "__main__":
    unittest.main()
