"""Host scope for the external host scanner.

A scope file decides which hosts and addresses a run may touch. It is checked
before any TCP connection is opened, and hostnames are resolved once so the
scanned addresses cannot drift outside scope.

File syntax, one rule per line::

    # comment
    203.0.113.10              single IPv4 or IPv6 address
    203.0.113.0/24            IPv4 or IPv6 CIDR
    vps.example.com           exact hostname
    *.example.com             hostname wildcard
    !203.0.113.5              deny (wins over any allow)

When a scope file is given it is authoritative: the target is not implicitly
allowed. Without a scope file, the scope contains only the target host, IP or
CIDR. An empty scope file is an error; a file with only deny rules allows the
explicit target except for the denied entries.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence

MAX_HOSTS_DEFAULT = 256
MAX_HOSTS_LIMIT = 4096

_HOSTNAME_RE = re.compile(r"^[a-z0-9_][a-z0-9_.-]*$")
_WILDCARD_RE = re.compile(r"^[a-z0-9*_.-]+$")


class HostScopeError(Exception):
    """Bad scope file, bad target, or a target that cannot be expanded."""


class ScopeViolation(Exception):
    """Target or address is outside the allowed scope."""


def _normalize_hostname(raw: str) -> str:
    host = str(raw or "").strip().lower().rstrip(".")
    if not host:
        raise HostScopeError("empty hostname")
    if len(host) > 253:
        raise HostScopeError("hostname is too long")
    if not _HOSTNAME_RE.fullmatch(host):
        raise HostScopeError(f"invalid hostname: {raw!r}")
    for label in host.split("."):
        if not label or len(label) > 63:
            raise HostScopeError(f"invalid hostname: {raw!r}")
        if label.startswith("-") or label.endswith("-"):
            raise HostScopeError(f"invalid hostname: {raw!r}")
    return host


def _parse_rule_pattern(pattern: str):
    text = pattern.strip()
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise HostScopeError(f"invalid CIDR {text!r}: {exc}") from None
        return "cidr", str(network), network, None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        return "ip", str(address), None, address
    host = text.lower().rstrip(".")
    if not host or len(host) > 253 or not _WILDCARD_RE.fullmatch(host):
        raise HostScopeError(
            f"invalid rule {pattern!r} (use IP, CIDR, hostname or *.domain)")
    if "*" in host:
        if any(not label for label in host.split(".")):
            raise HostScopeError(f"invalid wildcard host {pattern!r}")
        return "name", host, None, None
    return "name", _normalize_hostname(host), None, None


@dataclass(frozen=True)
class HostRule:
    raw: str
    deny: bool
    kind: str  # "ip", "cidr" or "name"
    value: str
    network: object = field(default=None, compare=False)
    address: object = field(default=None, compare=False)

    def matches(self, host: str, ip_obj) -> bool:
        if self.kind == "name":
            return fnmatch.fnmatchcase(host.lower(), self.value)
        if ip_obj is None:
            return False
        if self.kind == "ip":
            return ip_obj == self.address
        if self.kind == "cidr":
            return (ip_obj.version == self.network.version
                    and ip_obj in self.network)
        return False


class HostScope:
    def __init__(self, allow: Sequence[HostRule] = (),
                 deny: Sequence[HostRule] = (), source: str = "<inline>"):
        self.allow: List[HostRule] = list(allow)
        self.deny: List[HostRule] = list(deny)
        self.source = source

    # -- construction ------------------------------------------------------ #
    @classmethod
    def parse(cls, lines: Iterable[str], source: str = "<inline>") -> "HostScope":
        allow: List[HostRule] = []
        deny: List[HostRule] = []
        for number, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            is_deny = line.startswith("!")
            body = line[1:].strip() if is_deny else line
            if not body:
                raise HostScopeError(f"{source}:{number}: empty deny rule")
            try:
                kind, value, network, address = _parse_rule_pattern(body)
            except HostScopeError as exc:
                raise HostScopeError(f"{source}:{number}: {exc}") from None
            rule = HostRule(raw=line, deny=is_deny, kind=kind, value=value,
                            network=network, address=address)
            (deny if is_deny else allow).append(rule)
        if not allow and not deny:
            raise HostScopeError(f"{source}: no scope rules found")
        return cls(allow, deny, source=source)

    @classmethod
    def from_file(cls, path) -> "HostScope":
        target = Path(path)
        if not target.is_file():
            raise HostScopeError(f"scope file not found: {target}")
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise HostScopeError(f"cannot read scope file {target}: {exc}") from None
        return cls.parse(text.splitlines(), source=str(target))

    @classmethod
    def for_target(cls, target: str) -> "HostScope":
        """Scope that permits exactly the target host, IP or CIDR."""
        spec = classify_target(target)
        if spec.kind == "cidr":
            rule = HostRule(raw=spec.value, deny=False, kind="cidr",
                            value=spec.value, network=spec.network)
        elif spec.kind == "ip":
            rule = HostRule(raw=spec.value, deny=False, kind="ip",
                            value=spec.value, address=spec.address)
        else:
            rule = HostRule(raw=spec.value, deny=False, kind="name",
                            value=spec.value)
        return cls(allow=[rule], source="<target only>")

    # -- evaluation -------------------------------------------------------- #
    def allows(self, host: str, ips: Iterable[str] = ()) -> bool:
        host_low = str(host or "").strip().lower().rstrip(".")
        ip_objs = []
        for item in ips or ():
            try:
                if isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                    ip_objs.append(item)
                else:
                    ip_objs.append(ipaddress.ip_address(str(item)))
            except ValueError:
                continue
        candidates = ip_objs or [None]
        for rule in self.deny:
            if any(rule.matches(host_low, ip_obj) for ip_obj in candidates):
                return False
        if not self.allow:
            return True
        for rule in self.allow:
            if any(rule.matches(host_low, ip_obj) for ip_obj in candidates):
                return True
        return False

    # -- reporting --------------------------------------------------------- #
    @property
    def is_open(self) -> bool:
        return not self.allow and not self.deny

    def describe(self) -> str:
        if self.is_open:
            return "open (no rules)"
        return (f"{len(self.allow)} allow / {len(self.deny)} deny rule(s) "
                f"from {self.source}")

    def rules_text(self) -> List[str]:
        return [rule.raw for rule in self.allow] + [rule.raw for rule in self.deny]


# --------------------------------------------------------------------------- #
# Target classification and expansion
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TargetSpec:
    raw: str
    kind: str  # "ip", "cidr" or "host"
    value: str
    network: object = field(default=None, compare=False)
    address: object = field(default=None, compare=False)


@dataclass(frozen=True)
class ResolvedHost:
    target: str
    host: str
    ip: str


@dataclass
class Expansion:
    target: str
    hosts: List[ResolvedHost] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)


def classify_target(target: str) -> TargetSpec:
    text = str(target or "").strip()
    if not text:
        raise HostScopeError("target is empty")
    if "://" in text:
        raise HostScopeError(
            "target must be a hostname, IP or CIDR, not a URL")
    if any(ch.isspace() for ch in text):
        raise HostScopeError("target must be one hostname, IP or CIDR")
    if "," in text:
        raise HostScopeError("scan one target per run")
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise HostScopeError(f"invalid CIDR target: {text!r}") from None
        return TargetSpec(raw=text, kind="cidr", value=str(network),
                          network=network)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        return TargetSpec(raw=text, kind="ip", value=str(address),
                          address=address)
    if "*" in text or "?" in text:
        raise HostScopeError(
            "target must be a concrete hostname or IP (wildcards belong in a "
            "scope file)")
    try:
        host = _normalize_hostname(text)
    except HostScopeError as exc:
        raise HostScopeError(f"invalid target: {exc}") from None
    return TargetSpec(raw=text, kind="host", value=host)


def default_resolver(host: str) -> List[str]:
    """Resolve a hostname to unique IPv4/IPv6 addresses."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    found: List[str] = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip = str(sockaddr[0])
        if ip not in found:
            found.append(ip)
    return found


def expand_target(target: str, scope: HostScope,
                  max_hosts: int = MAX_HOSTS_DEFAULT,
                  resolver=None) -> Expansion:
    """Turn a hostname, IP or CIDR into the in-scope addresses to scan."""
    if not isinstance(max_hosts, int) or not 1 <= max_hosts <= MAX_HOSTS_LIMIT:
        raise HostScopeError(
            f"max hosts must be between 1 and {MAX_HOSTS_LIMIT}")
    spec = classify_target(target)
    expansion = Expansion(target=spec.value)

    if spec.kind == "ip":
        ip_text = spec.value
        if not scope.allows(ip_text, [ip_text]):
            raise ScopeViolation(f"out of scope: {ip_text}")
        expansion.hosts.append(
            ResolvedHost(target=ip_text, host=ip_text, ip=ip_text))
        return expansion

    if spec.kind == "cidr":
        network = spec.network
        exclude_edges = network.version == 4 and network.prefixlen <= 30
        usable = network.num_addresses - (2 if exclude_edges else 0)
        if usable > max_hosts:
            raise HostScopeError(
                f"target {network} has {usable} usable addresses, above "
                f"--hostscan-max-hosts {max_hosts}")
        if network.num_addresses > max_hosts + 2:
            raise HostScopeError(
                f"target {network} is too large for --hostscan-max-hosts "
                f"{max_hosts}")
        for ip_obj in network.hosts():
            ip_text = str(ip_obj)
            if scope.allows(ip_text, [ip_text]):
                expansion.hosts.append(
                    ResolvedHost(target=ip_text, host=ip_text, ip=ip_text))
            else:
                expansion.skipped.append(ip_text)
        if not expansion.hosts:
            raise ScopeViolation(
                f"no address in {network} is allowed by scope")
        return expansion

    host = spec.value
    resolve = resolver or default_resolver
    try:
        raw_ips = resolve(host)
    except (OSError, UnicodeError) as exc:
        raise HostScopeError(f"cannot resolve {host}: {exc}") from None
    cleaned: List[str] = []
    for item in raw_ips or []:
        try:
            ip_text = str(ipaddress.ip_address(str(item)))
        except ValueError:
            continue
        if ip_text not in cleaned:
            cleaned.append(ip_text)
    if not cleaned:
        raise HostScopeError(f"{host} did not resolve to any address")
    if len(cleaned) > max_hosts:
        raise HostScopeError(
            f"{host} resolved to {len(cleaned)} addresses, above "
            f"--hostscan-max-hosts {max_hosts}")
    for ip_text in cleaned:
        if scope.allows(host, [ip_text]):
            expansion.hosts.append(
                ResolvedHost(target=host, host=host, ip=ip_text))
        else:
            expansion.skipped.append(ip_text)
    if not expansion.hosts:
        raise ScopeViolation(
            f"out of scope: {host} ({', '.join(cleaned)})")
    return expansion
