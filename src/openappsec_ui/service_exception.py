"""Exceptions for one free-text field on one route of a service, made from its profile.

The profile comes from an AI and the paths and names in events from clients, so neither may widen what an
exception lets through: it always names the site, the route and the field as the agent reported it. There
is no list of these exceptions. One is known by the form of its conditions, and the policy stays the only
place that decides."""

from __future__ import annotations

import re
import time
from collections.abc import Collection, Iterable
from dataclasses import dataclass

from .db import EventGroup
from .exception_builder import ANY_CASE, MatchBudget, path_matches, regex_literal
from .policy import DEFAULT_HOST, PolicyException, rules_for_host, rules_with_own_exceptions
from .service_profile import PLACE, Profile, free_text, has_fixed_part, leaf, without

# The agent compares the path as the client wrote it. Applications and proxies resolve "..", "//" and
# escapes in different ways, so a path with any of them could reach another route: none of them matches.
GUARD = r"(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*(?://|[;#\\]|%2[eEfF35]|%5[cC]|%3[bBfF]|%0))"
MAX_PARAM = 200
CHECK_SECONDS = 2.0  # for comparing a route with all others of a profile

_KEYS = {"hostName", "url", "paramName"}
_BY_DANGER = ("code", "html", "markdown", "text")  # is_free_text leaves out files
_PLACES = re.compile(f"({PLACE.pattern})")


@dataclass(frozen=True)
class Offer:
    """What may be allowed for a field on a route, or why it may not."""

    route: str
    param: str  # as the agent reports it
    type: str = ""  # of the field in the profile
    urls: tuple[str, ...] = ()  # one pattern per prefix that events were seen under
    groups: tuple[EventGroup, ...] = ()  # the events the conditions match
    also: tuple[str, ...] = ()  # other routes with this field that the patterns may reach
    refused: str = ""


def url_pattern(path: str, case_sensitive: bool) -> str:
    """The regular expression for the paths of a route."""
    parts = []
    for part in _PLACES.split(path):
        if PLACE.fullmatch(part):
            parts.append(".+" if part.endswith("*}") else "[^/]+")
        else:
            parts.append(regex_literal(part))
    return ("" if case_sensitive else ANY_CASE) + "^" + GUARD + "".join(parts) + "$"


def _below(prefix: str, path: str, case_sensitive: bool) -> str | None:
    """`without`, keeping the path as it is written."""
    if case_sensitive:
        return without(prefix, path)
    rest = without(prefix.lower(), path.lower())  # both are ASCII, see service_profile
    return None if rest is None else path[len(prefix) :] or "/"


def _inner(route: str, prefixes: tuple[str, ...], case_sensitive: bool) -> set[str]:
    """The route without each prefix of the service that it is written with."""
    return {rest for prefix in prefixes if (rest := _below(prefix, route, case_sensitive)) is not None}


def spellings(route: str, outer: str, prefixes: tuple[str, ...], case_sensitive: bool) -> list[str]:
    """The route under every prefix a client may use: `outer` is where this installation runs the
    service, `prefixes` are part of the service. The longest first."""
    inner = {
        route,
        *(prefix + path for prefix in prefixes for path in {route, *_inner(route, prefixes, case_sensitive)}),
    }
    found = {outer + path for path in inner}
    if outer:  # a profile may have it in its routes
        found |= {path for path in inner if _below(outer, path, case_sensitive) is not None}
    return sorted(found, key=lambda path: (-len(path), path))


def _parts_meet(a: str, b: str) -> bool:
    ours, theirs = PLACE.split(a), PLACE.split(b)
    if len(ours) == 1 and len(theirs) == 1:
        return a == b
    starts, ends = (ours[0], theirs[0]), (ours[-1], theirs[-1])
    return (starts[0].startswith(starts[1]) or starts[1].startswith(starts[0])) and (
        ends[0].endswith(ends[1]) or ends[1].endswith(ends[0])
    )


def may_meet(a: str, b: str) -> bool:
    """Whether some path may belong to both routes. True if in doubt."""
    ours, theirs = a[1:].split("/"), b[1:].split("/")
    # row by row: whether the first i parts of a and the first j parts of b can be the same text
    row = [True] + [False] * len(theirs)
    for part in ours:
        wide = "*}" in part
        new = [False]
        for j, other in enumerate(theirs):
            fits = wide or "*}" in other or _parts_meet(part, other)
            new.append(
                (row[j] and fits)
                or (wide and new[j])  # {name*} takes one more part of the other route
                or ("*}" in other and row[j + 1])
            )
        row = new
    return row[-1]


def _host(site: str) -> str:
    return "^" + regex_literal(site) + "$"


def _param(name: str) -> str:
    return "^" + regex_literal(name) + "$"


def conditions(site: str, param: str, urls: Iterable[str]) -> dict[str, list[str]]:
    return {"hostName": [_host(site)], "url": list(urls), "paramName": [_param(param)]}


def make_offer(
    profile: Profile,
    outer: str,
    site: str,
    route: str,
    param: str,
    groups: Iterable[EventGroup],
    seconds: float = CHECK_SECONDS,
) -> Offer:
    """What may be allowed for the field `param` on a route. `outer`: the prefix of this installation;
    `groups`: events of the site, also those that have nothing to do with it."""
    found = next((r for r in profile.routes if r.path == route), None)
    if found is None or (route, leaf(param).casefold()) not in free_text(profile):
        return Offer(route, param, refused="The profile has no such free-text field on this route.")

    # the exception applies to every method, and the type may differ from one to another
    types = {f.type for f in profile.fields if (f.path, leaf(f.name).casefold()) == (route, leaf(param).casefold())}
    kind = next(kind for kind in _BY_DANGER if kind in types)

    def refuse(why: str) -> Offer:
        return Offer(route, param, kind, refused=why)

    if len(param) > MAX_PARAM or not param.isprintable():
        return refuse("The name of the field is too long or has characters that cannot be shown.")

    if found.admin:
        return refuse("This is an admin route. Its fields always stay protected.")
    if not all(has_fixed_part(path) for path in {route, *_inner(route, profile.prefixes, profile.case_sensitive)}):
        return refuse("The route has no fixed part, so an exception would apply almost everywhere.")
    if route.count("*}") > 1:
        return refuse("The route has more than one part that stands for any path, so it cannot be limited well.")

    budget = MatchBudget()
    paths = spellings(route, outer, profile.prefixes, profile.case_sensitive)
    candidates = [(path, url_pattern(path, profile.case_sensitive)) for path in paths]
    covered, used = [], {}
    for group in groups:
        if group.matched_parameter != param or group.http_host != site:
            continue
        for path, pattern in candidates:
            if path_matches(pattern, group.path, budget):
                covered.append(group)
                used[path] = pattern
                break
    if not covered:
        return refuse("No event of this field has a path that an exception for this route would match.")

    name = leaf(param).casefold()
    admin = {r.path for r in profile.routes if r.admin}  # whatever their fields are: the profile may lack some
    same = [f.path for f in profile.fields if leaf(f.name).casefold() == name and f.path != route]
    also = _reached(profile, outer, list(used), dict.fromkeys([*admin, *same]), seconds)
    if also is None:
        return refuse("The profile is too large to check which other routes the exception would reach.")
    if reached := sorted(admin.intersection(also)):
        return refuse(f"The exception could also reach an admin route: {reached[0]}")
    return Offer(route, param, kind, tuple(sorted(used.values())), tuple(covered), tuple(also))


def _reached(profile: Profile, outer: str, used: list[str], routes: Iterable[str], seconds: float) -> list[str] | None:
    """Those of `routes` that share paths with the routes in `used`; None if that takes too long."""
    deadline = time.monotonic() + seconds
    fold = str if profile.case_sensitive else str.casefold
    mine = [fold(path) for path in used]
    found = []
    for route in routes:
        for path in spellings(route, outer, profile.prefixes, profile.case_sensitive):
            if time.monotonic() > deadline:
                return None
            if any(may_meet(own, fold(path)) for own in mine):
                found.append(route)
                break
    return found


# in the policy


def deciding_rule(rule_names: Iterable[str], site: str, seen: Iterable[str]) -> str | None:
    """The rule that decides for the site. If several wildcard rules fit, one that events name (`seen`).
    None if a path of the site has a rule of its own: then no single rule decides."""
    names = list(rule_names)
    if any("/" in name and rules_for_host([name.partition("/")[0]], site) for name in names):
        return None
    rules = rules_for_host(names, site)
    return next((rule for rule in seen if rule in rules), next(iter(rules), DEFAULT_HOST))


def active(wanted: dict[str, list[str]], rule: str, exceptions: Collection[PolicyException]) -> PolicyException | None:
    """The exception that already lets through what `wanted` would, at the rule that decides for the
    site. `exceptions`: all of the policy."""
    place = rule if rule in rules_with_own_exceptions(exceptions) else DEFAULT_HOST
    for exc in exceptions:
        if (
            exc.action == "skip"
            and place in exc.hosts
            and exc.conditions.keys() == wanted.keys()
            and all(set(values) <= set(exc.conditions[key]) for key, values in wanted.items())
        ):
            return exc
    return None


def _bare(pattern: str) -> str:
    return pattern.removeprefix(ANY_CASE)


def from_profile(site: str, exceptions: Iterable[PolicyException]) -> list[PolicyException]:
    """The exceptions of a site that were made here, going by their form."""
    return [
        exc
        for exc in exceptions
        if exc.action == "skip"
        and exc.conditions.keys() == _KEYS
        and exc.conditions["hostName"] == [_host(site)]
        and len(exc.conditions["paramName"]) == 1
        and exc.conditions["paramName"] == [_param(shown_param(exc))]
        and exc.conditions["url"]
        and all(_bare(url).startswith("^" + GUARD) for url in exc.conditions["url"])
    ]


def shown_param(exc: PolicyException) -> str:
    """The name of the field an exception of from_profile is for."""
    return re.sub(r"\\(.)", r"\1", exc.conditions["paramName"][0].removeprefix("^").removesuffix("$"))


def is_gone(exc: PolicyException, profile: Profile, outer: str) -> bool:
    """Whether the profile no longer has the field an exception of from_profile was made for."""
    name = leaf(shown_param(exc)).casefold()
    urls = {_bare(url) for url in exc.conditions["url"]}
    admin = {route.path for route in profile.routes if route.admin}
    return not any(
        urls <= {url_pattern(path, True) for path in spellings(route, outer, profile.prefixes, profile.case_sensitive)}
        for route, field in free_text(profile)
        if field == name and route not in admin
    )
