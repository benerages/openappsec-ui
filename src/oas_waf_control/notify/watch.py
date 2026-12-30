"""What happens on the server, and when it is worth a message.

A look changes nothing: it gives the messages and what has to be remembered, and the caller stores both in one step. So a
restart neither repeats a message nor forgets the end of what it has announced. What has not lasted long enough yet is
only in memory, and its time begins again after a restart."""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from ..db import WINDOW_MINUTES, Store
from ..policy import name_matches
from ..protection_state import EXAMINED, inspection
from ..site_health import NGINX_GONE, Answers, stored
from ..timefmt import parse_agent_time
from ..trusted import PRIVATE
from .prefs import FLOOR, common_of
from .texts import OTHER, SITE_OFFLINE, Message

STATE = "notify_watch"
LASTS = 60  # seconds until the protection counts as gone
WINDOW = timedelta(minutes=WINDOW_MINUTES)
HISTORY = timedelta(days=14)
PAUSE = 30 * 60  # seconds without a new reason until an attack is over
AGAIN = 30 * 60  # seconds at least between two messages about the same attack
AGAIN_ANYWAY = 24 * 3600
GROWN = 10  # times as many blocked requests as in the window that was told last
USUAL_FOR = 3600  # seconds that "usual" is not counted again

OWN_AGAIN = 24 * 3600  # the same address at the same site
OWN_PAUSE = 3600  # any address at the same site
SEEN_FOR = 12 * 3600  # as long as a session
REPEATED = 3  # blocked requests of somebody who came regularly
REGULAR_DAYS, REGULAR_GOOD, REGULAR_SHARE = 3, 20, 0.8
MOST_ASKED = 50  # addresses whose past is looked up in one look

SITE_DOWN = 5 * 60
SITE_FRESH = 3600
CERT_SHARE, CERT_MOST = 0.2, 21 * 24 * 3600  # late: a fifth of its life is left, but at most three weeks
CERT_OLD = 30 * 24 * 3600  # nobody uses one that ended so long ago
DOWN = "down"
REFUSED = "refused"

Certificate = tuple[str, tuple[str, ...], float, float]  # name, sites, from, until


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _times(value: Any) -> dict[str, float]:
    return {k: float(v) for k, v in _dict(value).items() if isinstance(v, int | float)}


def _is_private(address: str) -> bool:
    try:
        found = ipaddress.ip_address(address)
        return found.is_loopback or any(found.version == n.version and found in n for n in PRIVATE)
    except ValueError:
        return False


def _utc(at: float) -> datetime:
    return datetime.fromtimestamp(at, UTC)


@dataclass
class _Told:
    """What was announced and is not over, or must not be said again."""

    gone: dict[str, dict[str, Any]] = field(default_factory=dict)  # down or refused -> since, why
    # start, last, sites; of the last message: told (when), blocked, named (sites)
    attack: dict[str, Any] = field(default_factory=dict)
    own: dict[str, float] = field(default_factory=dict)  # "site address" -> when
    own_sites: dict[str, float] = field(default_factory=dict)
    sites: dict[str, float] = field(default_factory=dict)  # site -> since when it does not answer
    certificates: dict[str, str] = field(default_factory=dict)  # name -> its end and what was said
    version: str = ""

    @classmethod
    def load(cls, text: str | None) -> _Told:
        try:
            data = _dict(json.loads(text or "{}"))
        except (ValueError, RecursionError):
            data = {}
        attack = _dict(data.get("attack"))
        if attack:  # an earlier version did not store what was told last
            attack = {"told": attack.get("start"), "blocked": 0, "named": attack.get("sites")} | attack
        lists = all(isinstance(attack.get(k), list) for k in ("sites", "named"))
        if not (lists and {"start", "last", "told", "blocked"} <= _times(attack).keys()):
            attack = {}
        return cls(
            {k: _dict(v) for k, v in _dict(data.get("gone")).items() if "since" in _times(v)},
            attack,
            _times(data.get("own")),
            _times(data.get("own_sites")),
            _times(data.get("sites")),
            {k: v for k, v in _dict(data.get("certificates")).items() if isinstance(v, str)},
            str(data.get("version") or ""),
        )

    def dump(self) -> str:
        return json.dumps(vars(self))


class Watcher:
    """`sites`: the names that are known here. `trusted`: whether an address is in the list of trusted ones. `newest`: a
    newer version, if there is one. `seen`: addresses of signed-in users, with the time. `no_sites`: the names, in lower
    case, whose answers are kept although they are no sites; asked only if one of them failed."""

    def __init__(
        self,
        store: Store,
        *,
        sites: Callable[[], Iterable[str]],
        trusted: Callable[[str], bool],
        newest: Callable[[], str],
        certificates: Callable[[], Iterable[Certificate]],
        seen: Mapping[str, float],
        no_sites: Callable[[Mapping[str, Answers]], Collection[str]] = lambda answers: (),
    ) -> None:
        self._store, self._sites, self._trusted, self._newest = store, sites, trusted, newest
        self._certificates, self._seen, self._no_sites = certificates, seen, no_sites
        self._pending: dict[str, float] = {}  # down or refused -> since when
        self._usual: dict[str, tuple[float, int]] = {}  # site -> when it was counted, and the number

    def look(self, now: datetime) -> tuple[list[Message], str]:
        told = _Told.load(self._store.get_state(STATE))
        at = now.timestamp()
        found = [
            *self._protection(told, now, at),
            *self._attack(told, now, at),
            *self._own(told, now, at),
            *self._answers(told, at),
            *self._late_certificates(told, at),
            *self._version(told, at),
        ]
        return found, told.dump()

    def down(self) -> list[str]:
        """The sites that were said not to answer."""
        return sorted(_Told.load(self._store.get_state(STATE)).sites)

    # the protection
    def _protection(self, told: _Told, now: datetime, at: float) -> Iterable[Message]:
        whole = inspection(self._store, now)
        reasons = {a.key.removeprefix("alarm-") for a in whole.alarms if a.level == "bad"}
        down = next(iter(sorted(reasons - {REFUSED})), "")
        for what, why, is_over in (
            (DOWN, down, whole.state == EXAMINED),
            (REFUSED, REFUSED if REFUSED in reasons else "", REFUSED not in reasons),
        ):
            before = told.gone.get(what)
            if before is not None:
                if is_over:
                    del told.gone[what]
                    since = float(before["since"])
                    key = f"gone:{what}:{int(since)}"
                    yield Message("gone", "end", f"{key}:end", at, "/agent", why=str(before.get("why")), since=since)
                continue
            if not why:
                self._pending.pop(what, None)
                continue
            since = self._pending.setdefault(what, at)
            if at - since >= LASTS:
                del self._pending[what]
                told.gone[what] = {"since": since, "why": why}
                yield Message("gone", "begin", f"gone:{what}:{int(since)}:begin", at, "/agent", why=why, since=since)

    # a larger attack
    def _usual_at(self, site: str, now: datetime, at: float) -> int:
        counted = self._usual.get(site)
        if counted is None or at - counted[0] > USUAL_FOR:
            self._usual = {s: c for s, c in self._usual.items() if at - c[0] <= USUAL_FOR}
            counted = self._usual[site] = (at, self._store.usual_events(site, now - HISTORY, now - WINDOW))
        return max(FLOOR, counted[1])

    def namer(self) -> Callable[[str], str]:
        """The name of a site for the one that was asked for. What a visitor made up is not repeated."""
        known = {name.lower() for name in self._sites()}
        patterns = [name for name in known if "*" in name or name.startswith(".")]
        cache: dict[str, str] = {}

        def named(host: str) -> str:
            if host not in cache:
                name = host.lower()
                pattern = next((p for p in patterns if name_matches(p, name)), OTHER)
                cache[host] = name if name in known else pattern
            return cache[host]

        return named

    def _attack(self, told: _Told, now: datetime, at: float) -> Iterable[Message]:
        named, common = self.namer(), common_of(self._store)
        by_site: dict[str, list[tuple]] = {}
        for row in self._store.attack_counts(now - WINDOW, now):
            by_site.setdefault(named(row[0]), []).append(row)
        hit = []
        for site, rows in by_site.items():
            rule, events = common.rule_of(site), sum(r[3] for r in rows)
            if len({r[1] for r in rows}) >= rule.senders:
                hit.append(site)
            elif events >= rule.events and events >= rule.factor * self._usual_at(rows[0][0], now, at):
                hit.append(site)
        attack = told.attack
        if hit:
            first = min(r[5] for site in hit for r in by_site[site])
            began = parse_agent_time(first)
            before = set(attack.get("sites", ()))
            sites = sorted(before | set(hit))
            rows = [r for site in hit for r in by_site[site]]
            blocked = sum(r[4] for r in rows)
            now_told = {"told": at, "blocked": blocked, "named": sites}
            start = attack.get("start", began.timestamp() if began else at)
            told.attack = now_told | attack | {"start": start, "last": at, "sites": sites}
            again = bool(attack) and self._is_worth_more(attack, set(hit), blocked, at)
            if again:
                told.attack |= now_told
                yield self._about(rows, told.attack, "news", at)
            if again or set(hit) - before:  # the queue leaves out those who have it
                yield self._about(rows, told.attack, "begin", at)
        elif attack and at - attack["last"] >= PAUSE:
            told.attack = {}
            rows = self._store.attack_counts(_utc(attack["start"]), _utc(attack["last"]))
            yield self._about([r for r in rows if named(r[0]) in attack["sites"]], attack, "end", at)

    @staticmethod
    def _is_worth_more(attack: Mapping[str, Any], hit: set[str], blocked: int, at: float) -> bool:
        """Whether an attack that goes on is worth one more message."""
        since = at - attack["told"]
        grown = blocked >= GROWN * max(FLOOR, attack["blocked"])
        return since >= AGAIN and (grown or bool(hit - set(attack["named"])) or since >= AGAIN_ANYWAY)

    @staticmethod
    def _about(rows: list[tuple], attack: Mapping[str, Any], state: str, at: float) -> Message:
        senders, kinds = Counter[str](), Counter[str]()
        for _site, sender, kind, n, _blocked, _first in rows:
            senders[sender] += n
            kinds[kind] += n
        busiest = tuple(senders.most_common(20))
        sites = tuple(attack["sites"])
        chosen = [("site", site) for site in sites if "*" not in site and not site.startswith(".")][:20]
        return Message(
            "attack",
            state,
            f"attack:{int(attack['start'])}:{state}" + (f"-{int(at)}" if state == "news" else ""),
            at,
            "/events?" + urlencode([("view", "list"), *(chosen if len(chosen) == len(sites) else [])]),
            sites=sites,
            kind=kinds.most_common(1)[0][0] if kinds else "",
            count=sum(senders.values()),
            blocked=sum(r[4] for r in rows),
            senders=len(senders),
            addresses=busiest,
            internal=bool(busiest) and _is_private(busiest[0][0]),
            since=float(attack["start"]),
            until=float(attack["last"]),
        )

    # somebody of our own
    def _own(self, told: _Told, now: datetime, at: float) -> Iterable[Message]:
        told.own = {k: t for k, t in told.own.items() if at - t < OWN_AGAIN}
        told.own_sites = {k: t for k, t in told.own_sites.items() if at - t < OWN_PAUSE}
        named = self.namer()
        rows = sorted(self._store.blocked_clients(now - WINDOW), key=lambda r: -r[2])
        asked, found = 0, dict[str, list[tuple[str, tuple]]]()
        for row in rows:
            host, ip, blocked = row[:3]
            site = named(host)
            if site == OTHER or f"{site} {ip}" in told.own or site in told.own_sites:
                continue
            if self._trusted(ip):
                why = "trusted"
            elif at - self._seen.get(ip, 0) < SEEN_FOR:
                why = "signed-in"
            elif blocked >= REPEATED and asked < MOST_ASKED:
                asked += 1
                if not self._came_regularly(host, ip, now):
                    continue
                why = "regular"
            else:
                continue
            found.setdefault(site, []).append((why, row))
        for site, clients in found.items():
            told.own_sites[site] = at
            told.own |= {f"{site} {row[1]}": at for _why, row in clients}
            why = min((w for w, _row in clients), key=("trusted", "signed-in", "regular").index)
            newest = max((row for _why, row in clients), key=lambda r: r[3])
            when = parse_agent_time(newest[5])
            yield Message(
                "own",
                "news",
                f"own:{site}:{int(at)}",
                when.timestamp() if when else at,
                f"/events/{newest[3]}",
                sites=(site,),
                kind=newest[4],
                count=sum(row[2] for _why, row in clients),
                blocked=sum(row[2] for _why, row in clients),
                senders=len(clients),
                addresses=tuple((row[1], row[2]) for _why, row in clients[:20]),
                why=why,
            )

    def _came_regularly(self, host: str, ip: str, now: datetime) -> bool:
        """The last hours do not count: there the blocked requests are."""
        days, good, requests = self._store.good_days(host.lower(), ip, now - HISTORY, now - timedelta(hours=2))
        return days >= REGULAR_DAYS and good >= REGULAR_GOOD and good >= REGULAR_SHARE * requests

    # sites, certificates, versions
    def _answers(self, told: _Told, at: float) -> Iterable[Message]:
        found = stored(self._store)
        if told.sites or any(a.failed for a in found.values()):
            left_out = self._no_sites(found)
            found = {site: a for site, a in found.items() if site.lower() not in left_out}
        for site, a in found.items():
            since = told.sites.get(site)
            if since is not None:
                if not a.failed:
                    del told.sites[site]
                    path = "/sites"
                    yield Message("site", "end", f"site:{site}:{int(since)}:end", at, path, sites=(site,), since=since)
                continue
            is_away = a.status == 503 and (DOWN in told.gone or DOWN in self._pending)  # said by the protection
            lasted = a.failed > 1 and a.failed_last - a.failed_first >= SITE_DOWN and at - a.failed_last <= SITE_FRESH
            if lasted and not is_away:
                since = told.sites[site] = float(a.failed_first)
                yield Message(
                    "site",
                    "begin",
                    f"site:{site}:{int(since)}:begin",
                    at,
                    "/sites",
                    sites=(site,),
                    since=since,
                    why=SITE_OFFLINE if a.status == NGINX_GONE else "",
                )
        told.sites = {site: since for site, since in told.sites.items() if site in found}

    def _late_certificates(self, told: _Told, at: float) -> Iterable[Message]:
        certificates = list(self._certificates())
        for name, sites, start, end in certificates:
            left = end - at
            if left > min(CERT_SHARE * (end - start), CERT_MOST) or left < -CERT_OLD:
                continue
            said = f"{int(end)}:{'ended' if left <= 0 else 'late'}"
            if told.certificates.get(name) == said:
                continue
            told.certificates[name] = said
            yield Message(
                "certificate", "news", f"certificate:{name}:{said}", at, "/sites", sites=sites, name=name, until=end
            )
        names = {c[0] for c in certificates}
        if names:  # an empty list can also be a folder that cannot be read now
            told.certificates = {n: s for n, s in told.certificates.items() if n in names}

    def _version(self, told: _Told, at: float) -> Iterable[Message]:
        newest = self._newest()
        if newest and newest != told.version:
            told.version = newest
            yield Message("version", "news", f"version:{newest}", at, "/settings/version", name=newest)
