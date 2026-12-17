"""
Out-of-band listener
====================

Some bugs leave no trace in the response: the server fetches a URL, a browser
loads a script, the database calls out. The only proof is a connection that
arrives here.

Two backends share one interface:

* LocalOob - an HTTP listener started by the tool. Works when the target can
  reach this machine (same host, same LAN, VPN). Advertise a reachable address
  with --oob-host.
* PollOob - an external collector that exposes /_hits?token= as JSON, for
  targets that cannot reach you. Point --collab at it.

Run the listener standalone with: python -m poc.oob --port 8888
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Hit:
    token: str
    method: str
    path: str
    remote: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    ts: float = field(default_factory=time.time)


class Oob:
    """Interface every backend implements."""

    name = "oob"

    def start(self) -> str:
        raise NotImplementedError

    def stop(self) -> None:
        pass

    def new_token(self) -> str:
        return uuid.uuid4().hex[:12]

    def url_for(self, token: str, suffix: str = "") -> str:
        raise NotImplementedError

    def hits(self, token: str) -> List[Hit]:
        raise NotImplementedError

    def wait(self, token: str, timeout: float = 20.0) -> Optional[Hit]:
        deadline = time.monotonic() + max(1.0, timeout)
        while time.monotonic() < deadline:
            found = self.hits(token)
            if found:
                return found[0]
            time.sleep(0.4)
        return None


def _advertise(host: str) -> str:
    if host and host not in ("0.0.0.0", "::"):
        return host
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"


class LocalOob(Oob):
    name = "local"

    def __init__(self, host: str = "0.0.0.0", port: int = 0,
                 advertise: str = "", timeout: float = 20.0):
        self.bind_host = host
        self.port = port
        self.advertise = _advertise(advertise)
        self.timeout = timeout
        self._hits: Dict[str, List[Hit]] = {}
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    def start(self) -> str:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, body: bytes, status: int = 200):
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _record(self):
                parts = urllib.parse.urlsplit(self.path)
                token = parts.path.strip("/").split("/")[0]
                if token == "_hits":
                    return None
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(length, 4096)).decode(
                    "utf-8", "replace") if length else ""
                hit = Hit(token=token, method=self.command, path=self.path,
                          remote=self.client_address[0],
                          headers={k.lower(): v for k, v in self.headers.items()},
                          body=body)
                with outer._lock:
                    outer._hits.setdefault(token, []).append(hit)
                return hit

            def do_GET(self):
                if urllib.parse.urlsplit(self.path).path == "/_hits":
                    query = urllib.parse.parse_qs(
                        urllib.parse.urlsplit(self.path).query)
                    token = (query.get("token") or [""])[0]
                    with outer._lock:
                        data = [h.__dict__ for h in outer._hits.get(token, [])]
                    self._send(json.dumps(data).encode())
                    return
                self._record()
                self._send(b"ok")

            do_POST = do_GET
            do_PUT = do_GET

        self._server = http.server.ThreadingHTTPServer(
            (self.bind_host, self.port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None

    @property
    def base_url(self) -> str:
        return f"http://{self.advertise}:{self.port}"

    def url_for(self, token: str, suffix: str = "") -> str:
        tail = "/" + suffix.strip("/") if suffix else ""
        return f"{self.base_url}/{token}{tail}"

    def hits(self, token: str) -> List[Hit]:
        with self._lock:
            return list(self._hits.get(token, []))


class PollOob(Oob):
    """Collector elsewhere: GET {base}/_hits?token=... returns a JSON list."""

    name = "poll"

    def __init__(self, base: str, timeout: float = 20.0):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def start(self) -> str:
        return self.base

    def url_for(self, token: str, suffix: str = "") -> str:
        tail = "/" + suffix.strip("/") if suffix else ""
        return f"{self.base}/{token}{tail}"

    def hits(self, token: str) -> List[Hit]:
        url = f"{self.base}/_hits?token={urllib.parse.quote(token)}"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                raw = json.loads(resp.read(200_000).decode("utf-8", "replace"))
        except Exception:
            return []
        out: List[Hit] = []
        for item in raw if isinstance(raw, list) else []:
            if not isinstance(item, dict):
                continue
            out.append(Hit(token=str(item.get("token", token)),
                           method=str(item.get("method", "GET")),
                           path=str(item.get("path", "/")),
                           remote=str(item.get("remote", "")),
                           headers=item.get("headers") or {},
                           body=str(item.get("body", "")),
                           ts=float(item.get("ts") or time.time())))
        return out


def make_oob(poll_url: str = "", host: str = "0.0.0.0", port: int = 0,
             advertise: str = "", timeout: float = 20.0) -> Oob:
    if poll_url:
        return PollOob(poll_url, timeout=timeout)
    return LocalOob(host=host, port=port, advertise=advertise, timeout=timeout)


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m poc.oob", description="Standalone out-of-band collector")
    parser.add_argument("--port", type=int, default=8888)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--advertise", default="")
    args = parser.parse_args(argv)

    listener = LocalOob(host=args.host, port=args.port,
                        advertise=args.advertise)
    base = listener.start()
    print(f"listening on {base}")
    seen = 0
    try:
        while True:
            time.sleep(1)
            total = sum(len(v) for v in list(listener._hits.values()))
            if total != seen:
                seen = total
                for token, hits in list(listener._hits.items()):
                    for hit in hits:
                        print(f"[{token}] {hit.method} {hit.path} from {hit.remote}")
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        listener.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
