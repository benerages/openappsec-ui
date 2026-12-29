"""Fields that look like ordinary use although the agent finds an attack in them.

The questions are those of the tuning of oas-learnd (docs/learnd/tuning.md there): a field of a path, reported from
several sources, with a finding that blocks. It differs where the answer becomes a button: it takes three networks
and three days instead of a number of events, senders who scan do not count, and only fields are suggested."""

from __future__ import annotations

import functools
import hashlib
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass

from ..exception_builder import every_spelling, path_readings, regex_literal
from ..log_secrets import MASKED
from ..protection import Protection
from ..web.display import attack_types
from .records import Record
from .senders import Senders, is_among, network_of

NETWORKS = 3  # that have to report a field, as for the agent
DAYS = 3
TRUSTED_DAYS = 2  # for an address that the operator trusts
LONGEST = 300  # of a path or a name in an exception
SAME = 3  # so many places that differ in one word are one
EXAMPLES = 3
_BLOCKS = {"critical": ("Critical",), "high": ("Critical", "High"), "medium": ("Critical", "High", "Medium")}
_TOKENS = (  # what stands for one of many things of a kind
    (re.compile(r"[0-9]+"), "[0-9]+", "<number>"),
    (re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"), "[0-9a-fA-F-]{36}", "<id>"),
    (re.compile(r"(?=.*[0-9])[0-9a-fA-F]{16,}"), "[0-9a-fA-F]{16,}", "<id>"),
)
_ANY = ("[^/]+", "<any>")
type Parts = tuple[tuple[str, str], ...]  # of a path: pattern, and how it is shown


@dataclass
class Suggestion:
    key: str
    host: str  # the rule of the policy
    site: str
    route: str
    field: str
    places: list[str]  # where the field is: body, url parameter, ...
    types: list[str]
    days: int
    networks: list[str]
    requests: int
    blocked: int
    critical: int
    others: int  # scanners that sent something to the same field
    strangers: int  # senders who did hardly anything else
    trusted: bool  # only addresses that the operator trusts
    warnings: list[str]
    conditions: dict[str, list[str]]
    examples: list[int]  # ids of events
    counted: set[int]  # ids of the senders that count
    paths: list[str]
    let_through: int  # reported requests that would have passed with the exception, whoever sent them

    @property
    def probable(self) -> bool:
        """Nothing speaks against a false alarm."""
        return not self.warnings

    @property
    def senders(self) -> int:
        return len(self.networks)


class _Place:
    """What was reported about one field of one path."""

    def __init__(self, parts: Parts) -> None:
        self.parts = parts
        self.records: list[Record] = []

    def add(self, other: _Place) -> None:
        self.records += other.records


@functools.lru_cache(maxsize=65536)
def _parts(path: str) -> Parts | None:
    """None for a path that is no safe condition: it can mean another place than it says."""
    if not path.startswith("/") or len(path) > LONGEST or MASKED in path or path_readings(path) != (path,):
        return None
    if re.search(r"(?i)[\\;\x00-\x1f]|%(?:2[ef5]|5c|[01])", path):  # signs that a server may read as others
        return None
    return tuple(_part(segment) for segment in path[1:].split("/"))


def _name(r: Record) -> str:
    """The pattern for the name of a field. The agent shows the only field of a form in small letters."""
    return ("(?i)" if r.only_field else "") + f"^{regex_literal(r.field)}$"


def _part(segment: str) -> tuple[str, str]:
    for shape, pattern, shown in _TOKENS:
        if shape.fullmatch(segment):
            return pattern, shown
    return regex_literal(segment), segment


def would_block(confidence: str) -> tuple[str, ...]:
    """The severities that a site blocks."""
    return _BLOCKS.get(confidence, _BLOCKS["critical"])


def suggest(
    records: Iterable[Record],
    senders: Senders,
    protection: Mapping[str, Protection],
    logs: Mapping[str, str],
    decided: Collection[str],
    covered: Callable[[Record], bool],
) -> list[Suggestion]:
    """`logs`: the sites that are known, with their names in the access logs."""
    places: dict[tuple[str, str, str], dict[Parts, _Place]] = {}
    for r in records:
        # a host that no site has is what somebody wrote into a request
        if r.signature or r.is_limit or not r.field or r.site not in logs or r.host not in protection:
            continue
        if len(r.field) > LONGEST or MASKED in r.field or covered(r):
            continue
        parts = _parts(r.path)
        if parts is not None:
            of_field = places.setdefault((r.host, r.site, r.base_field), {})
            of_field.setdefault(parts, _Place(parts)).records.append(r)
    found = []
    for (host, site, name), by_path in places.items():
        judge = _Judge(host, site, name, senders, protection[host])
        left = []
        for place in by_path.values():
            if suggestion := judge.of(place):
                found.append(suggestion)
            else:
                left.append(place)
        found += [s for place in _alike(left) if (s := judge.of(place))]
    return sorted((s for s in found if s.key not in decided), key=lambda s: (not s.probable, -s.requests, s.key))


def _alike(places: list[_Place]) -> list[_Place]:
    """Places that differ in one word only, put together. Something else in the path has to be the same."""
    groups: dict[tuple[int, Parts], list[_Place]] = {}
    for place in places:
        for n in range(len(place.parts)):
            rest = place.parts[:n] + place.parts[n + 1 :]
            if place.parts[n][1] and any(shown for _pattern, shown in rest):
                groups.setdefault((n, rest), []).append(place)
    found, used = [], set()
    for (n, rest), group in sorted(groups.items(), key=lambda item: -len(item[1])):
        group = [place for place in group if id(place) not in used]
        if len(group) >= SAME:
            used |= {id(place) for place in group}
            together = _Place((*rest[:n], _ANY, *rest[n:]))
            for place in group:
                together.add(place)
            found.append(together)
    return found


class _Judge:
    def __init__(self, host: str, site: str, name: str, senders: Senders, protection: Protection) -> None:
        self.host, self.site, self.name = host, site, name
        self.senders = senders
        self.trusted = tuple(protection.sources)
        self.blocks = would_block(protection.confidence)

    def of(self, place: _Place) -> Suggestion | None:
        blocking = [r for r in place.records if r.severity in self.blocks]
        honest = [r for r in blocking if not self.senders.is_scanner(r.source)]
        # with another way to write the address, or without a log, nobody would be a visitor
        known = any(self.senders.use(self.site, r.source) for r in blocking)
        counted = [r for r in honest if self.senders.is_visitor(self.site, r.source)] if known else honest
        trusted = False
        if not self._enough(counted, NETWORKS, DAYS):
            counted = [r for r in honest if is_among(r.source, self.trusted)] if self.trusted else []
            trusted = True
            if not self._enough(counted, 1, TRUSTED_DAYS):
                return None
        networks = {network_of(r.source) for r in counted}
        scanners = {network_of(r.source) for r in place.records if self.senders.is_scanner(r.source)}
        strangers = {network_of(r.source) for r in honest} - networks
        critical = sum(r.count for r in place.records if r.severity == "Critical")
        returned = {
            network_of(r.source)
            for r in counted
            if (use := self.senders.use(self.site, r.source)) and len(use.days) > 1
        }
        warnings = []
        if critical:
            warnings.append(
                f"{critical} of these findings {'is' if critical == 1 else 'are'} critical: the agent is sure that "
                "this is an attack. Look at each example before you decide."
            )
        if scanners:
            who = "1 scanner" if len(scanners) == 1 else f"{len(scanners)} scanners"
            warnings.append(f"{who} sent something to this field too. Their attacks there would pass as well.")
        if not known:
            warnings.append(
                "There is no access log of these senders, so nobody can tell whether they are visitors of the site."
            )
        elif trusted:
            warnings.append("Only addresses that you trust sent this. Others may use the field differently.")
        elif len(returned) < 2:
            warnings.append("Hardly any of these senders came back on another day.")
        if len(strangers) > len(networks):
            warnings.append(f"{len(strangers)} more senders did hardly anything else at this site.")
        paths = sorted({r.path for r in counted})
        same = len(paths) == 1  # a number that never changes stays as it is
        if _ANY in place.parts and not same:
            warnings.append("The path changes, so the exception is for any word at that place.")
        pattern = "/".join(regex_literal(s) if same else p for s, p in self._both(paths[0], place.parts))
        return Suggestion(
            key=self._key(place.parts),
            host=self.host,
            site=self.site,
            route=paths[0] if same else "/" + "/".join(shown for _pattern, shown in place.parts),
            field=self.name,
            places=sorted({r.place for r in counted if r.place}),
            types=sorted({kind for r in counted for kind in attack_types(r.types)}),
            days=len({r.day for r in counted}),
            networks=sorted(networks),
            requests=sum(r.count for r in counted),
            blocked=sum(r.count for r in counted if r.action == "Prevent"),
            critical=critical,
            others=len(scanners),
            strangers=len(strangers),
            trusted=trusted,
            warnings=warnings,
            conditions={
                "hostName": [every_spelling(self.site)],
                "url": [f"^/{pattern}$"],
                "paramName": sorted({_name(r) for r in counted}),
            },
            examples=_examples(place.records, counted),
            counted={r.latest_id for r in counted},
            paths=paths,
            let_through=sum(r.count for r in blocking),
        )

    @staticmethod
    def _both(path: str, parts: Parts) -> Iterable[tuple[str, str]]:
        return zip(path[1:].split("/"), (pattern for pattern, _shown in parts), strict=True)

    @staticmethod
    def _enough(records: list[Record], networks: int, days: int) -> bool:
        return len({network_of(r.source) for r in records}) >= networks and len({r.day for r in records}) >= days

    def _key(self, parts: Parts) -> str:
        path = "/".join(pattern for pattern, _shown in parts)
        return hashlib.sha256("\0".join((self.host, self.site, self.name, path)).encode()).hexdigest()[:32]


def _examples(everything: list[Record], counted: list[Record]) -> list[int]:
    """Events of different senders, first a critical one of somebody who does not count: that would pass as well. Then
    those who count, with what is critical first: it has to be seen."""
    ids = {r.latest_id for r in counted}
    others = [r for r in everything if r.severity == "Critical" and r.latest_id not in ids]
    found = {network_of(r.source): r.latest_id for r in sorted(others, key=lambda r: r.latest_id)[-1:]}
    for r in sorted(counted, key=lambda r: (r.severity != "Critical", -r.latest_id)):
        found.setdefault(network_of(r.source), r.latest_id)
    return list(found.values())[: EXAMPLES + bool(others)]
