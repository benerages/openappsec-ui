"""How far an exception reaches, in plain words. The short form, the full one, the list and the message after saving all
take their words from here. What stands here is what oas-agent does, see docs/behaviour/exceptions.md there."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import NamedTuple

import regex

from .events import Event
from .exception_builder import FIELDS, MATCH_TIMEOUT_SECONDS, NARROW_KEYS, PARAM_KEYS, default_condition_text
from .field_names import normalised_path, stands_for_numbers, visible
from .policy import DEFAULT_HOST, PolicyException, asset_of
from .web.display import readable

SHOWN = 80  # so much of a text stands in a sentence


class Quoted(NamedTuple):
    """A text from a request or a pattern."""

    text: str


type Words = tuple[str | Quoted, ...]


@dataclass(frozen=True)
class Seen:
    """What else the events say about the parameter of an event, at the same site."""

    in_bodies: bool = False
    critical: bool = False  # on the same path


@dataclass(frozen=True)
class Doubt:
    """Something that has to be confirmed before the exception is saved."""

    text: Words
    key: str  # of this text for this exception, so that nothing else is confirmed with it


@dataclass(frozen=True)
class Width:
    passes: Words
    who: Words
    notes: tuple[Words, ...]  # what a name covers too
    doubts: tuple[Doubt, ...]
    exact: tuple[tuple[str, tuple[str, ...]], ...]


def plain(words: Words) -> str:
    return "".join(one if isinstance(one, str) else one.text for one in words)


def _shown(text: str) -> Quoted:
    text = visible(text)
    return Quoted(text if len(text) <= SHOWN else text[:SHOWN] + "…")


def _is_literal(pattern: str) -> bool:
    return readable(pattern) != pattern


_LIKE_NAME = "a parameter like"
_EDGES = re.compile("^ +| +$")  # nobody sees them
_ANY = {_LIKE_NAME: "any parameter", "paths like": "any path", "sites like": "any site"}


def _listed(patterns: Iterable[str], like: str) -> list[str | Quoted]:
    """a or b; `like` stands before a pattern that is for more than one text."""
    out: list[str | Quoted] = []
    for pattern in patterns:
        out += [" or "] if out else []
        if pattern == "^.*$" and like in _ANY:
            out.append(_ANY[like])
            continue
        if like == _LIKE_NAME and _is_literal(pattern):
            out.append(_shown(_EDGES.sub(lambda blanks: "‹U+0020›" * len(blanks[0]), readable(pattern))))
            continue
        out += [_shown(readable(pattern))] if _is_literal(pattern) else [f"{like} ", _shown(pattern)]
    return out


def _place(exc: PolicyException) -> list[str | Quoted]:
    """to /path on the site"""
    paths = _listed(exc.conditions.get("url", ()), "paths like")
    if names := exc.conditions.get("hostName"):
        sites = _listed(names, "sites like")
        # a rule for one scheme or port decides for no other
        if {asset_of(rule) for rule in exc.hosts} == set(map(readable, names)) and not set(exc.hosts) & set(
            map(asset_of, exc.hosts)
        ):
            sites = _listed((f"^{re.escape(rule)}$" for rule in exc.hosts), "")
    elif DEFAULT_HOST in exc.hosts:
        sites = ["every site"]
    else:
        sites = _listed((f"^{re.escape(host)}$" for host in exc.hosts), "") or ["no site"]
    return [" to ", *paths, " on ", *sites] if paths else [" to ", *sites]


# Paths that a pattern for any text matches, and where in a pattern the beginning of a text can be a /
_PATHS = ("/", "/a", "/a/b", "/search", "/_num")
_BEGINS_WITH_SLASH = re.compile(r"(?:^|[|^(\[:)])\\?/")


def _names_paths(pattern: str, exc: PolicyException) -> bool:
    """Whether the pattern for a name can match the path of a request that the exception is about."""
    urls = exc.conditions.get("url", [])
    paths = {normalised_path(readable(url)) for url in urls}
    is_exact = bool(urls) and all(map(_is_literal, urls))
    if _is_literal(pattern) and is_exact:
        return readable(pattern) in paths
    if _BEGINS_WITH_SLASH.search(pattern):
        return True
    try:
        compiled = regex.compile(pattern)
        texts = paths if is_exact else {*paths, *_PATHS}
        return any(compiled.fullmatch(text, timeout=MATCH_TIMEOUT_SECONDS) for text in texts)
    except (regex.error, ValueError, TimeoutError):
        return True  # cannot tell


NAMELESS = "a body without names"


def is_body(pattern: str, exc: PolicyException) -> bool:
    """Whether it is the name of a body without names: the agent calls that, and the path, by the path."""
    return pattern.startswith("^/") and _is_literal(pattern) and _names_paths(pattern, exc)


def _numbers(patterns: Iterable[str], exc: PolicyException) -> bool:
    return any(stands_for_numbers(p.replace("\\", "")) and not is_body(p, exc) for p in patterns)


_NOT_ANY_MORE = " is not checked any more"
_STILL = " Rules, countries and the request limit still count."
_STILL_BEFORE = " Countries and the request limit still count."  # the agent asks them before it looks for a field
_PATH_TOO: Words = ("It also counts for the path itself and for a body without parameter names.",)
_NUMBERS_TOO: Words = ("_num in the name stands for every number there.",)


def _skipped(exc: PolicyException) -> Words:
    names, values, rules = (exc.conditions.get(key, []) for key in ("paramName", "paramValue", "protectionName"))
    place = _place(exc)
    bodies = [name for name in names if is_body(name, exc)]
    named = _listed([name for name in names if name not in bodies], "a parameter like")
    where = [*(["as ", *named] if named else []), *([" or "] if named and bodies else [])]
    body = "in a body without parameter names"
    if bodies:
        where += [f"{body}, as the path or as a parameter named like it" if values else body]
    if rules:
        into = [" in ", *(named or []), *([" or "] if named and bodies else [])] if names else []
        into += ["a body without parameter names, the path or a parameter named like it"] if bodies else []
        texts = [" in the text ", *_listed(values, "like")] if values else []
        return (
            *("What the rule ", *_listed(rules, "like"), " finds", *into, *texts),
            *(" in requests", *place, " is ignored."),
        )
    if values:
        text = ("The text ", *_listed(values, "like"), _NOT_ANY_MORE)
        return (*text, *([" when it is sent ", *where] if names else [", wherever it is sent"]), *place, ".", _STILL)
    if names:
        path_too = " Neither is this path itself, nor a parameter named like it." if bodies else ""
        return ("Whatever is sent ", *where, *place, _NOT_ANY_MORE, ", attacks included.", path_too, _STILL)
    return ("Nothing that is sent", *place, " is checked for attacks any more.", _STILL)


def _with(exc: PolicyException) -> list[str | Quoted]:
    """The conditions on the content, for the actions that are about whole requests."""
    names, values, rules = (exc.conditions.get(key, []) for key in ("paramName", "paramValue", "protectionName"))
    return [
        *([" with the parameter ", *_listed(names, "like")] if names else []),
        *([" with the text ", *_listed(values, "like")] if values else []),
        *([" with a finding of the rule ", *_listed(rules, "like")] if rules else []),
    ]


def _passes(exc: PolicyException) -> Words:
    if exc.action == "skip":
        return _skipped(exc)
    if exc.action == "accept":
        rest = "attacks in other parameters included" if PARAM_KEYS & exc.conditions.keys() else "attacks included"
        still = _STILL_BEFORE if NARROW_KEYS & exc.conditions.keys() else ""
        return ("Every request", *_place(exc), *_with(exc), f" passes, {rest}.", still)
    if exc.action == "suppressLog":
        end = " are not recorded any more. Whether they are blocked does not change."
        return ("Requests", *_place(exc), *_with(exc), end)
    if exc.action == "drop":
        return ("Every request", *_place(exc), *_with(exc), " is blocked, harmless ones included.")
    return ("What it does is set in the file with the protection settings.",)


def _who(exc: PolicyException) -> Words:
    sources = _listed((f"^{re.escape(one)}$" for one in exc.conditions.get("sourceIp", ())), "")
    countries = _listed((f"^{re.escape(one)}$" for one in exc.conditions.get("countryCode", ())), "")
    if not sources and not countries:
        return ("This counts for everybody.",)
    from_there = ["visitors from ", *countries] if countries else []
    return ("This counts only for ", *sources, *([" and "] if sources and countries else []), *from_there, ".")


def _exact(exc: PolicyException) -> tuple[tuple[str, tuple[str, ...]], ...]:
    labels = {key: label for key, label, _getter in FIELDS}
    found = [(labels.get(key, key), tuple(values)) for key, values in exc.conditions.items()]
    names = exc.conditions.get("paramName", []) if exc.action in ("skip", "accept") else []
    if not all(is_body(name, exc) for name in names):  # that one is a place itself
        found.append(("Place", ("URL, body, headers and cookies, with every method",)))
    return tuple(found)


def _place_doubt(exc: PolicyException, event: Event, seen: Seen) -> Words | None:
    names = exc.conditions.get("paramName")
    if not names or not event.matched_parameter:
        return None
    if event.matched_location in ("header", "cookie") or event.matched_location.startswith("referer"):
        found = "the referer" if event.matched_location.startswith("referer") else f"a {event.matched_location}"
        return (
            *(f"It was found in {found}, but it also counts for a parameter ", *_listed(names, "like")),
            " in the URL and in the body, with every method.",
        )
    if seen.in_bodies and event.matched_location != "body":
        return (
            *("This site also gets ", *_listed(names, "like")),
            " in bodies: the exception counts for every place and every method.",
        )
    return None


def _in_front(exc: PolicyException, event: Event) -> Words | None:
    """The agent can know a visitor by a header, but a condition on the address is about the connection."""
    try:
        visitor = ipaddress.ip_address(str(json.loads(event.raw)["eventData"]["httpSourceId"]))
        sender = ipaddress.ip_address(event.source_ip)
        networks = [ipaddress.ip_network(one, strict=False) for one in exc.conditions.get("sourceIp", ())]
    except (ValueError, TypeError, KeyError, RecursionError):
        return None
    if (getattr(visitor, "ipv4_mapped", None) or visitor) == sender or not any(sender in one for one in networks):
        return None
    return (
        _shown(event.source_ip),
        " is a server in front of this one: the exception counts for everybody who comes through it.",
    )


def _doubts(exc: PolicyException, event: Event | None, seen: Seen) -> Iterable[Words]:
    if exc.action not in ("skip", "accept"):
        return
    names = exc.conditions.get("paramName", [])
    own = default_condition_text(event, "paramName") if event else ""
    if any(_names_paths(name, exc) for name in names if name != own):
        yield _PATH_TOO
    if _numbers(names, exc):
        yield _NUMBERS_TOO
    if event is None:
        return
    if place := _place_doubt(exc, event, seen):
        yield place
    if in_front := _in_front(exc, event):
        yield in_front
    looked = "was rated Critical. I have looked at it, and it is a false alarm."
    if event.severity == "Critical":
        yield (f"The finding {looked}",)
    elif (
        seen.critical
        and names
        and not (exc.action == "skip" and {"paramValue", "protectionName"} & exc.conditions.keys())
    ):
        yield (f"Another finding in this parameter {looked}",)


def _key(exc: PolicyException, text: Words) -> str:
    about = json.dumps([exc.action, exc.hosts, exc.conditions, plain(text)], sort_keys=True, default=list)
    return hashlib.sha256(about.encode("utf-8", "replace")).hexdigest()[:24]


def width(exc: PolicyException, event: Event | None = None, seen: Seen | None = None) -> Width:
    """`event`: the one that the exception is made from."""
    names = exc.conditions.get("paramName", []) if exc.action in ("skip", "accept") else []
    passes = _passes(exc)
    notes = [_NUMBERS_TOO] if _numbers(names, exc) else []
    is_said = "without parameter names" in plain(passes)
    if not is_said and any(_names_paths(name, exc) for name in names):
        notes.insert(0, _PATH_TOO)
    return Width(
        passes=passes,
        who=_who(exc),
        notes=tuple(notes),
        doubts=tuple(Doubt(text, _key(exc, text)) for text in _doubts(exc, event, seen or Seen())),
        exact=_exact(exc),
    )


def open_doubts(doubts: Sequence[Doubt], confirmed: Iterable[str]) -> list[Doubt]:
    done = set(confirmed)
    return [doubt for doubt in doubts if doubt.key not in done]
