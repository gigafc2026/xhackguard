"""
Resume state
============

A run state file records which modules already finished, the findings they
produced, and a bounded response cache. With ``--resume`` a later run reuses
that instead of spending requests again, so an interrupted or iterated run
picks up where it stopped.

The file is plain JSON, written atomically. It holds no secrets beyond the
response bodies you already received, but it can contain authenticated HTML -
treat it like a report.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from core.http_client import HttpResult
from core.poc_api import PocFinding, Status
from core.plugin_api import Severity

STATE_VERSION = 1
MAX_CACHE_ENTRIES = 1500
MAX_CACHE_BODY = 96 * 1024


class StateError(Exception):
    pass


def finding_to_dict(finding: PocFinding) -> dict:
    return finding.to_dict()


def finding_from_dict(raw: dict) -> PocFinding:
    data = dict(raw)
    data["severity"] = Severity.parse(data.get("severity"))
    try:
        data["status"] = Status(data.get("status", "likely"))
    except ValueError:
        data["status"] = Status.LIKELY
    known = {f.name for f in dataclasses.fields(PocFinding)}
    return PocFinding(**{k: v for k, v in data.items() if k in known})


@dataclass
class RunState:
    path: Path
    target: str = ""
    completed: Dict[str, dict] = field(default_factory=dict)
    findings: List[dict] = field(default_factory=list)
    cache: Dict[str, dict] = field(default_factory=dict)

    # -- persistence ------------------------------------------------------- #
    @classmethod
    def load(cls, path: str | Path, target: str, force: bool = False) -> "RunState":
        path = Path(path)
        if not path.exists():
            return cls(path=path, target=target)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StateError(f"cannot read state file {path}: {exc}") from exc
        if raw.get("version") != STATE_VERSION:
            raise StateError(
                f"state file {path} has version {raw.get('version')}, "
                f"expected {STATE_VERSION}")
        stored_target = raw.get("target", "")
        if stored_target and stored_target != target and not force:
            raise StateError(
                f"state file belongs to {stored_target}, not {target} "
                f"(use --force to reuse it anyway)")
        return cls(path=path, target=target,
                   completed=raw.get("completed") or {},
                   findings=raw.get("findings") or [],
                   cache=raw.get("cache") or {})

    def save(self) -> None:
        self._trim_cache()
        payload = {
            "version": STATE_VERSION,
            "target": self.target,
            "updated": time.time(),
            "completed": self.completed,
            "findings": self.findings,
            "cache": self.cache,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, default=str),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    def _trim_cache(self) -> None:
        if len(self.cache) <= MAX_CACHE_ENTRIES:
            return
        ordered = sorted(self.cache.items(), key=lambda kv: kv[1].get("ts", 0))
        for key, _ in ordered[: len(self.cache) - MAX_CACHE_ENTRIES]:
            self.cache.pop(key, None)

    # -- modules ----------------------------------------------------------- #
    def is_done(self, plugin_id: str) -> bool:
        return plugin_id in self.completed

    def mark_done(self, plugin_id: str, findings: List[PocFinding],
                  requests: int) -> None:
        self.completed[plugin_id] = {"at": time.time(), "requests": requests}
        self.findings.extend(finding_to_dict(f) for f in findings)

    def restore_findings(self) -> List[PocFinding]:
        out = []
        for raw in self.findings:
            try:
                out.append(finding_from_dict(raw))
            except Exception:
                continue
        return out

    # -- response cache ---------------------------------------------------- #
    @staticmethod
    def cache_key(method: str, url: str, auth: str) -> str:
        import hashlib
        return hashlib.sha1(f"{method}|{url}|{auth}".encode()).hexdigest()

    def get_cached(self, key: str, ttl: float) -> Optional[HttpResult]:
        entry = self.cache.get(key)
        if not entry:
            return None
        if ttl > 0 and time.time() - entry.get("ts", 0) > ttl:
            self.cache.pop(key, None)
            return None
        try:
            body = base64.b64decode(entry.get("body", ""))
        except Exception:
            body = b""
        return HttpResult(
            url=entry.get("url", ""), method=entry.get("method", "GET"),
            status=entry.get("status", 0), reason=entry.get("reason", ""),
            headers=entry.get("headers") or {}, body=body,
            elapsed=0.0, cached=True)

    def put_cached(self, key: str, result: HttpResult) -> None:
        if len(result.body) > MAX_CACHE_BODY:
            return
        self.cache[key] = {
            "url": result.url, "method": result.method, "status": result.status,
            "reason": result.reason, "headers": result.headers,
            "body": base64.b64encode(result.body).decode(), "ts": time.time(),
        }
