"""Whether another program may be behind a site now. What was ordinary for the one before does not count for it, so a
person is asked when the address changes to which nginx sends the requests of a site.

Only what the files say plainly counts. A name of a site has places, such as / and /api, each with its addresses."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from .nginx_syntax import ParseError, Statement, parse
from .proxy_hosts.text import server_names

if TYPE_CHECKING:
    from .db import Store

type Places = Mapping[str, Sequence[str]]
type Groups = Mapping[str, list[str]]  # name of an upstream block -> its servers

NO_GROUPS: Groups = MappingProxyType({})
STATE = "programs"  # of the table "state": name -> what is known about it, as JSON
KEPT = 90 * 24 * 3600  # of a site that is not there any more
MOST_NAMES = 5000

_LOCK = threading.Lock()
_VARIABLE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")
_SAME_PATH = re.compile(r"\$\{?(?:request_uri|uri|document_uri)\b.*", re.DOTALL)  # the request goes on as it came


# --- the files of nginx -----------------------------------------------------------------------------------


def _all(statements: Iterable[Statement], name: str) -> Iterable[Statement]:
    for s in statements:
        if s.values[0] == name:
            yield s
        else:
            yield from _all(s.children, name)


def _variables(server: Statement) -> dict[str, str]:
    """Those that have one value in the whole block."""
    found: dict[str, set[str]] = {}
    for s in _all(server.children, "set"):
        if len(s.values) == 3:
            found.setdefault(s.values[1].lstrip("$"), set()).add(s.values[2])
    return {name: next(iter(values)) for name, values in found.items() if len(values) == 1}


def _resolved(address: str, variables: Mapping[str, str]) -> str:
    """ "" if it cannot be told."""
    for _ in range(5):  # a variable can name another one
        address = _SAME_PATH.sub("", address)
        if "$" not in address:
            return address if "://" in address else ""
        address = _VARIABLE.sub(lambda m: variables.get(m[1] or m[2], m[0]), address)
    return ""


def _servers(address: str, upstreams: Mapping[str, list[str]]) -> list[str]:
    """The address, or that of each server of the group that it names."""
    scheme, _, rest = address.partition("://")
    name = re.split(r"[/:]", rest, maxsplit=1)[0]
    return [f"{scheme}://{one}{rest[len(name) :]}" for one in upstreams.get(name.lower(), [])] or [address]


def _sign_in(server: Statement) -> set[str]:
    """The places that nginx asks whether somebody is signed in. They belong to another program."""
    places = [s.values[1:] for s in _all(server.children, "location") if len(s.values) > 1]
    found = set()
    for asked in _all(server.children, "auth_request"):
        address = asked.values[-1]
        fitting = [p for p in places if (address == p[-1] if p[0] == "=" else address.startswith(p[-1]))]
        best = max(fitting, key=lambda place: (len(place[-1]), place[0] == "="), default=["/"])
        if best[-1] != "/":  # that is the site itself
            found.add(" ".join(best))
    return found


def _walk(
    statements: Iterable[Statement], place: str, variables: Mapping[str, str], upstreams: Mapping[str, list[str]]
) -> Iterable[tuple[str, str]]:
    for s in statements:
        if s.values[0] == "proxy_pass" and len(s.values) == 2:
            address = _resolved(s.values[1], variables)
            yield from ((place, one) for one in (_servers(address, upstreams) if address else [""]))
        else:
            is_place = s.values[0] == "location"
            if is_place and any(one.values == ["internal"] for one in s.children):
                continue  # not for visitors
            yield from _walk(s.children, " ".join(s.values[1:]) if is_place else place, variables, upstreams)


def _groups(top: Iterable[Statement]) -> dict[str, list[str]]:
    return {
        s.values[1].lower(): [one.values[1] for one in s.children if one.values[0] == "server" and len(one.values) > 1]
        for s in _all(top, "upstream")
        if len(s.values) == 2
    }


def groups(text: str) -> dict[str, list[str]]:
    """The upstream blocks of a file. The other files can name them too."""
    try:
        return _groups(parse(text))
    except ParseError:
        return {}


def of_site(host: str, upstream: str, in_server: str, in_location: str, shared: Groups = NO_GROUPS) -> Places:
    """The same as of_text() for a site of the form, with its own lines."""
    text = f"server {{\nserver_name {host};\n{in_server}\nlocation / {{\n{in_location}\n}}\n}}"
    return {**of_text(text, shared).get(host.lower(), {}), "/": _servers(upstream, shared)}


def of_text(text: str, shared: Groups = NO_GROUPS) -> dict[str, dict[str, list[str]]]:
    """Name of a site -> its places -> their addresses, as far as the files say them without a doubt. `shared`: the
    upstream blocks of all files."""
    try:
        top = parse(text)
    except ParseError:
        return {}
    upstreams = {**shared, **_groups(top)}
    found: dict[str, dict[str, list[str]]] = {}
    for server in _all(top, "server"):
        sign_in = _sign_in(server)
        for name in server_names(text[server.start : server.end]):
            for place, address in _walk(server.children, "", _variables(server), upstreams):
                if place in sign_in:
                    continue
                addresses = found.setdefault(name, {}).setdefault(place, [])
                if address not in addresses:
                    addresses.append(address)
    known = {name: {p: a for p, a in places.items() if "" not in a} for name, places in found.items()}
    return {name: places for name, places in known.items() if places}


def merged(all_places: Iterable[Mapping[str, Places]]) -> dict[str, dict[str, list[str]]]:
    """Several files can have blocks for the same name."""
    found: dict[str, dict[str, list[str]]] = {}
    for one in all_places:
        for name, places in one.items():
            mine = found.setdefault(name, {})
            for place, addresses in places.items():
                mine[place] = list(dict.fromkeys([*mine.get(place, []), *addresses]))
    return found


# --- another program ----------------------------------------------------------------------------------------


def _target(address: str) -> str:
    """Host and path, without the scheme and the port."""
    rest = address.partition("://")[2] or address
    if rest.startswith("unix:"):
        socket, _, path = rest.removeprefix("unix:").partition(":")
        return f"unix:{socket}{path.rstrip('/')}"
    try:
        parts = urlsplit(f"//{rest}")
        host, path = (parts.hostname or "").rstrip("."), parts.path.rstrip("/")
    except ValueError:
        return rest
    try:
        ip = ipaddress.ip_address(host)
        host = "localhost" if ip.is_loopback else str(ip)
    except ValueError:
        pass
    return host + path


def is_another(old: Places, new: Places) -> bool:
    """Whether a place that both have goes somewhere else now. One more server beside the old one is none, and neither
    is another port of the same address."""
    return any(
        old[place] and new[place] and not set(map(_target, old[place])) & set(map(_target, new[place]))
        for place in old.keys() & new.keys()
    )


@dataclass(frozen=True)
class Question:
    names: tuple[str, ...]
    place: str  # the first one that changed
    old: str
    new: str
    mark: str  # of this change


def _said(old: Places, new: Places) -> tuple[str, str, str]:
    """The first place that changed, and its addresses."""
    place = next(p for p in sorted(old.keys() & new.keys()) if is_another({p: old[p]}, {p: new[p]}))
    return place, ", ".join(old[place]), ", ".join(new[place])


def _known(store: Store) -> dict[str, Any]:
    try:
        known = json.loads(store.get_state(STATE) or "{}")
    except ValueError:
        return {}
    return known if isinstance(known, dict) else {}


def look(store: Store, sites: Mapping[str, Places], now: float | None = None) -> set[str]:
    """Compare the sites with what they were the last time. The names about which there is a new question. A place that
    is not there now, such as during maintenance, is compared once it is there again."""
    now = time.time() if now is None else now
    asked = set()
    with _LOCK:
        known = _known(store)
        before = json.dumps(known)
        for name, places in sites.items():
            entry = known.setdefault(name, {"now": places}) if len(known) < MOST_NAMES else known.get(name)
            if entry is None:
                continue
            entry.pop("away", None)
            new = {**entry["now"], **places}
            if is_another(entry["now"], new):
                asked.add(name)
                entry["was"] = {**entry["now"], **entry.get("was", {})}
            if "was" in entry and not is_another(entry["was"], new):
                del entry["was"]  # it is the one of before again
                asked.discard(name)
            entry["now"] = new
        for name in [name for name in known if name not in sites]:
            if now - known[name].setdefault("away", now) > KEPT:
                del known[name]
        if json.dumps(known) != before:
            store.set_state(STATE, json.dumps(known))
    return asked


def questions(store: Store) -> list[Question]:
    """What nobody has answered yet. Names that changed alike are one question."""
    found: dict[str, list[str]] = {}
    said = {}
    for name, entry in sorted(_known(store).items()):
        if "was" in entry and "away" not in entry:
            mark = hashlib.sha256(json.dumps([entry["was"], entry["now"]], sort_keys=True).encode()).hexdigest()[:16]
            found.setdefault(mark, []).append(name)
            said[mark] = _said(entry["was"], entry["now"])
    return [Question(tuple(names), *said[mark], mark) for mark, names in found.items()]


def names(store: Store) -> set[str]:
    """The sites that are there now."""
    return {name for name, entry in _known(store).items() if "away" not in entry}


def _drop(store: Store, names: Collection[str], key: str) -> None:
    with _LOCK:
        known = _known(store)
        for name in names:
            if key:
                known.get(name, {}).pop(key, None)
            else:
                known.pop(name, None)
        store.set_state(STATE, json.dumps(known))


def is_asked(store: Store, names: Collection[str], mark: str) -> bool:
    """Not any more, for example, if the address has changed again."""
    return any(q.mark == mark and set(names) == set(q.names) for q in questions(store))


def settle(store: Store, names: Collection[str]) -> None:
    """There is nothing more to ask about their last change."""
    _drop(store, names, "was")


def forget(store: Store, names: Collection[str]) -> None:
    """These sites were removed."""
    if set(names) & _known(store).keys():
        _drop(store, names, "")
