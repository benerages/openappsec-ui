"""Who sent something, and whether that counts.

Somebody who wants to attack can make requests look like ordinary use, so an address alone is worth nothing: a sender
has to use the site as visitors do, and all that belongs to one customer of a provider is one network. The rules follow
those by which the agent decides who teaches it (docs/behaviour/learning.md there, "Who teaches"), as far as the events
and the access logs can tell."""

from __future__ import annotations

import functools
import ipaddress
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field

from ..web.display import attack_types
from .records import Record, Traffic

# nobody outside can have one of these, so each stands for itself
_PRIVATE = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "fc00::/7", "fe80::/10")
]
MANY_KINDS = 5  # of attacks from one sender in several fields
MANY_KINDS_IN_ONE = 6  # in one field: a text about programs has several at once
MANY_FIELDS = 5  # with findings
MANY_PATHS = 2  # that are a finding themselves
FEW_REFUSED = 10  # pages that are not there, as any browser asks for some
REFUSED_SHARE = 4  # beyond that, there have to be so many times as many answers


@functools.lru_cache(maxsize=65536)
def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(text.strip().partition("%")[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


@functools.lru_cache(maxsize=65536)
def sender_of(text: str) -> str:
    """An address in IPv4, or the first 64 bits of one in IPv6: one machine can have all of these."""
    address = _address(text)
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.ip_network((int(address) >> 64 << 64, 64)))
    return str(address) if address else text


@functools.lru_cache(maxsize=65536)
def network_of(text: str) -> str:
    """What one customer can easily have: a /24 of IPv4, a /48 of IPv6."""
    address = _address(text.partition("/")[0])
    if address is None:
        return text
    if any(address.version == n.version and address in n for n in _PRIVATE):
        return sender_of(str(address))
    length = 24 if address.version == 4 else 48
    return str(ipaddress.ip_network((address, length), strict=False))


@functools.lru_cache(maxsize=65536)
def is_among(text: str, networks: tuple[str, ...]) -> bool:
    address = _address(text)
    for network in networks:
        try:
            if address is not None and address in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:  # the value of a header, which the events do not show
            continue
    return False


@dataclass
class Sender:
    answered: int = 0
    refused: int = 0
    blocked: int = 0
    rules: bool = False
    never_ordinary: bool = False
    paths: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    fields: set[tuple[str, str]] = field(default_factory=set)

    @property
    def is_scanner(self) -> bool:
        missing = max(0, self.refused - self.blocked)  # a request that is blocked is an answer with 403 too
        return (
            self.rules
            or self.never_ordinary
            or len(self.kinds) >= (MANY_KINDS if len(self.fields) > 1 else MANY_KINDS_IN_ONE)
            or len(self.paths) >= MANY_PATHS
            or len(self.fields) >= MANY_FIELDS
            or (missing > FEW_REFUSED and missing * REFUSED_SHARE > self.answered)
        )


@dataclass
class Visits:
    """The use of one site by a sender."""

    answered: int = 0
    flagged: int = 0  # of these
    days: set[str] = field(default_factory=set)


class Senders:
    """All senders of the period. One that scans anywhere counts nowhere, and with it its whole network. `logs`: the
    name of each site in the access logs."""

    def __init__(
        self, records: Iterable[Record], traffic: Traffic, logs: Mapping[str, str], attackers: Collection[str]
    ) -> None:
        self._logs = logs
        self._all: dict[str, Sender] = {}
        self._visits: dict[tuple[str, str], Visits] = {}
        self._fields: dict[tuple[str, str], set[tuple[str, str]]] = {}
        for site, uses in traffic.items():
            for address, use in uses.items():
                key = sender_of(address)
                sender = self._all.setdefault(key, Sender())
                answered = use.requests - use.refused - use.failed
                sender.answered += answered
                sender.refused += use.refused
                visits = self._visits.setdefault((site, key), Visits())
                visits.answered += answered
                visits.days |= use.days
        for r in records:
            key = sender_of(r.source)
            sender = self._all.setdefault(key, Sender())
            if r.action == "Prevent":
                sender.blocked += r.count
            if r.is_limit:
                continue
            sender.rules |= bool(r.signature)
            sender.never_ordinary |= bool(r.never_ordinary)
            sender.kinds.update(attack_types(r.types))
            if r.action != "Prevent" and (used := self._visits.get((logs.get(r.site, ""), key))):
                used.flagged += r.count
            if not r.field and r.place == "url":
                sender.paths.add(r.path)
            place = (r.base_field, "" if r.field else r.path)
            sender.fields.add(place)
            self._fields.setdefault((r.site, key), set()).add(place)
        self._bad = {network_of(key) for key, sender in self._all.items() if sender.is_scanner} | set(attackers)

    def is_scanner(self, source: str) -> bool:
        return network_of(source) in self._bad

    def use(self, site: str, source: str) -> Visits | None:
        """What the access log says about a sender at a site."""
        return self._visits.get((self._logs.get(site, ""), sender_of(source)))

    def is_visitor(self, site: str, source: str) -> bool:
        """Somebody who opens several pages besides what was flagged."""
        use = self.use(site, source)
        n = len(self._fields.get((site, sender_of(source)), ()))
        return use is not None and use.answered - use.flagged >= 3 + n * (n + 1) // 2
