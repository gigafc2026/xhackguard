"""Rate-limited TCP connect scanner with basic service detection."""

from __future__ import annotations

import errno
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List, Optional, Sequence

from .models import (
    CONFIDENCE_LOW,
    CONFIDENCE_NONE,
    HostResult,
    PortResult,
    ServiceInfo,
)
from .probes import detect_service
from .ratelimit import RateLimiter
from .scope import ResolvedHost

DEFAULT_RATE = 10.0
DEFAULT_JITTER = 0.0
DEFAULT_TIMEOUT = 2.0
DEFAULT_WORKERS = 8
MAX_WORKERS = 32
MAX_PORTS = 4096

DEFAULT_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 587,
    993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432,
    5900, 5985, 5986, 6379, 8000, 8080, 8081, 8443, 8888, 9000,
    9090, 9200, 11211, 27017,
)


class PortSpecError(Exception):
    """Bad port list or range."""


def parse_ports(spec) -> List[int]:
    """Parse ``22,80,8000-8010`` into a sorted, unique port list."""
    text = "" if spec is None else str(spec).strip()
    if not text:
        raise PortSpecError("port list is empty")
    ports = set()
    for token in text.split(","):
        part = token.strip()
        if not part:
            raise PortSpecError(f"empty port in list: {spec!r}")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2 or not all(p.strip().isdigit() for p in pieces):
                raise PortSpecError(f"invalid port range: {part}")
            start, end = int(pieces[0]), int(pieces[1])
            if start < 1 or end > 65535:
                raise PortSpecError(f"port out of range: {part}")
            if start > end:
                raise PortSpecError(f"reversed port range: {part}")
            if end - start + 1 > MAX_PORTS:
                raise PortSpecError(f"port range too large: {part} "
                                    f"(limit {MAX_PORTS})")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise PortSpecError(f"invalid port: {part}")
            port = int(part)
            if not 1 <= port <= 65535:
                raise PortSpecError(f"port out of range: {part}")
            ports.add(port)
        if len(ports) > MAX_PORTS:
            raise PortSpecError(f"too many ports (limit {MAX_PORTS})")
    return sorted(ports)


def _probe_port(ip: str, port: int, timeout: float, limiter) -> tuple:
    """One TCP connect check: ('open'|'closed'|'filtered', error_text)."""
    if limiter is not None:
        limiter.acquire()
    try:
        with socket.create_connection((ip, int(port)), timeout=timeout):
            return "open", ""
    except ConnectionRefusedError:
        return "closed", ""
    except (socket.timeout, TimeoutError):
        return "filtered", "timeout"
    except OSError as exc:
        refused = getattr(errno, "ECONNREFUSED", 111)
        if exc.errno in (refused, 111, 10061):
            return "closed", ""
        return "filtered", f"{type(exc).__name__}: {exc}"


class HostScanner:
    """Scan a set of resolved hosts and ports with one shared rate limiter."""

    def __init__(self, *, ports: Sequence[int], rate: float = DEFAULT_RATE,
                 jitter: float = DEFAULT_JITTER,
                 timeout: float = DEFAULT_TIMEOUT,
                 workers: int = DEFAULT_WORKERS, probe: bool = True,
                 limiter: Optional[RateLimiter] = None, detector=None,
                 on_open: Optional[Callable[[ResolvedHost, PortResult], None]] = None,
                 cancel_event: Optional[threading.Event] = None):
        self.ports = [int(port) for port in ports]
        if not self.ports:
            raise ValueError("no ports to scan")
        self.rate = float(rate)
        self.jitter = float(jitter)
        self.timeout = float(timeout)
        self.workers = max(1, int(workers))
        self.probe = bool(probe)
        self.limiter = limiter or RateLimiter(self.rate, jitter=self.jitter)
        self.detector = detector or detect_service
        self.on_open = on_open
        self._callback_lock = threading.Lock()
        self._cancel_event = cancel_event or threading.Event()

    @property
    def cancelled(self) -> bool:
        """True when cancellation was requested for this scan."""
        return self._cancel_event.is_set()

    def cancel(self) -> None:
        """Ask queued and running work to stop as soon as possible."""
        self._cancel_event.set()

    def _scan_port(self, host: ResolvedHost, port: int) -> tuple:
        if self._cancel_event.is_set():
            return "cancelled", "", None
        state, error = _probe_port(host.ip, port, self.timeout, self.limiter)
        if state != "open":
            return state, "", None
        if self._cancel_event.is_set():
            return "cancelled", "", None
        service = None
        if self.probe:
            try:
                service = self.detector(
                    host.ip, port, hostname=host.host, timeout=self.timeout,
                    limiter=self.limiter)
            except Exception as exc:  # defensive: keep the open port
                service = ServiceInfo(
                    name="unknown",
                    confidence=CONFIDENCE_LOW,
                    version_confidence=CONFIDENCE_NONE,
                    reason=f"service detection error: {type(exc).__name__}: {exc}",
                )
        return "open", "", PortResult(ip=host.ip, port=port, service=service)

    def scan(self, hosts: Sequence[ResolvedHost]) -> List[HostResult]:
        host_list = list(hosts)
        results = [HostResult(target=host.target, host=host.host, ip=host.ip)
                   for host in host_list]
        tasks = [(index, port) for index in range(len(host_list))
                 for port in self.ports]
        if not tasks:
            return results
        worker_count = max(1, min(self.workers, len(tasks)))
        errors_seen = [set() for _ in host_list]
        with ThreadPoolExecutor(max_workers=worker_count,
                                thread_name_prefix="hostscan") as pool:
            future_map = {}
            for index, port in tasks:
                future = pool.submit(self._scan_port, host_list[index], port)
                future_map[future] = (index, port)
            for future in as_completed(future_map):
                index, port = future_map[future]
                try:
                    state, error, port_result = future.result()
                except Exception as exc:  # pragma: no cover - defensive
                    state, error, port_result = (
                        "filtered", f"{type(exc).__name__}: {exc}", None)
                host_result = results[index]
                if state == "cancelled":
                    continue
                if state == "open":
                    if port_result is not None:
                        host_result.ports.append(port_result)
                        if self.on_open is not None:
                            with self._callback_lock:
                                self.on_open(host_list[index], port_result)
                elif state == "closed":
                    host_result.closed += 1
                else:
                    host_result.filtered += 1
                if error and error != "timeout":
                    message = f"{port}/tcp: {error}"
                    if message not in errors_seen[index]:
                        errors_seen[index].add(message)
                        host_result.errors.append(message)
        for host_result in results:
            host_result.ports.sort(key=lambda item: item.port)
        return results
