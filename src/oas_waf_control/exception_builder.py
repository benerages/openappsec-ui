"""Build a policy exception from a security event and the fields the user picked.

All conditions of an exception have to match, each with one of its values. How oas-agent reads them is in
docs/behaviour/exceptions.md of its repository: patterns stand for the whole value, sourceIp takes an
address or a network.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import re
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote

import regex

from .attack_names import attack_names
from .events import Event
from .exception_limits import END, METHOD, PLACE, check_limits, has_ended, place_of
from .field_names import REPLACED, hidden_sign, is_cut, normalised_name, normalised_path, why_not_offered
from .log_secrets import MASKED
from .pattern import problem
from .policy import (
    DEFAULT_HOST,
    PolicyException,
    RulePlace,
    asset_of,
    rule_for_host,
    rules_for_host,
    rules_with_own_exceptions,
)

# skip: what is found in the matching parameters is ignored (in the whole request without a condition on one),
# or with protectionName what these rules find; accept: the whole request passes once every condition matches,
# also an attack in another parameter; drop: every matching request is blocked.
OFFERED_ACTIONS = ("skip", "accept", "suppressLog", "drop")
ACTION_LABELS = {
    "skip": "Allow only the finding",
    "accept": "Allow whole request",
    "suppressLog": "Do not record",
    "drop": "Always block",
}
PARAM_KEYS: frozenset[str] = frozenset({"paramName", "paramValue"})
NARROW_KEYS = PARAM_KEYS | {"protectionName", PLACE}  # with one of these, Skip leaves the rest of the request inspected


def sent_value(e: Event) -> str:
    """The value of the parameter. If a form has a single one, the event has all of the form."""
    start = e.matched_parameter.lower() + "="
    if e.matched_location == "body" and e.matched_parameter and e.matched_sample.lower().startswith(start):
        return e.matched_sample[len(start) :]
    return e.matched_sample


def has_whole_value(e: Event) -> bool:
    """Whether a condition on the value can match: the event has all of it, and nothing in it was hidden."""
    return bool(sent_value(e)) and not is_cut(e.matched_sample) and MASKED not in e.matched_sample


def name_of_body(e: Event) -> str:
    """The name that the agent gives to a body without names: the path. Empty for every other finding, and for a path
    that can be read in two ways or that the event does not show as it is."""
    if e.matched_location != "body" or e.matched_parameter or not e.path.startswith("/") or MASKED in e.path:
        return ""
    if hidden_sign(e.path) or is_cut(e.path):
        return ""
    return normalised_path(e.path) if path_readings(e.path) == (e.path,) else ""


FIELDS: list[tuple[str, str, Callable[[Event], str]]] = [
    ("hostName", "Site", lambda e: e.http_host),
    ("url", "Path", lambda e: e.path),
    ("paramName", "Parameter", lambda e: e.matched_parameter),
    ("paramValue", "Value", sent_value),
    ("protectionName", "Rule", lambda e: e.signature),
    ("sourceIp", "Address", lambda e: e.source_ip),
    ("countryCode", "Country", lambda e: e.country),
]
# the keys that not every version of OAS WAF reads, see exception_limits.py; an end is not in an event
LIMIT_FIELDS: list[tuple[str, str, Callable[[Event], str]]] = [
    (METHOD, "Method", lambda e: e.method),
    (PLACE, "Place", place_of),
    (END, "End", lambda e: ""),
]
ALL_FIELDS = [*FIELDS, *LIMIT_FIELDS]
_GETTERS = {key: getter for key, _label, getter in ALL_FIELDS}

REGEX_KEYS: frozenset[str] = frozenset({"hostName", "url", "paramName", "paramValue", "protectionName"})
# ISO 3166-1, and XK for Kosovo as in the databases. The agent refuses any other code.
COUNTRIES = frozenset(
    re.findall(
        "..",
        "ADAEAFAGAIALAMAOAQARASATAUAWAXAZBABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZCACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ"
        "DEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRGAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILIMINIOIQIRISITJEJMJOJP"
        "KEKGKHKIKMKNKPKRKWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENFNGNINLNONPNRNUNZOM"
        "PAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORSRURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZTCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ"
        "UAUGUMUSUYUZVAVCVEVGVIVNVUWFWSXKYEYTZAZMZW",
    )
)

_META = set("\\.^$|?*+()[]{}")
_LINE_ESCAPES = {
    "\n": r"\n",
    "\r": r"\r",
    "\x0b": r"\x0b",
    "\x0c": r"\x0c",
    "\x1c": r"\x1c",
    "\x1d": r"\x1d",
    "\x1e": r"\x1e",
    "\x85": r"\x85",
}
_NAME_MAX = 60


def regex_literal(value: str) -> str:
    """Escape regex metacharacters and line breaks; other characters stay as they are."""
    out = []
    for c in value:
        if c in _LINE_ESCAPES:
            out.append(_LINE_ESCAPES[c])
        elif c in _META:
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def _path_pattern(path: str) -> str:
    """Like regex_literal, for a path of an event: the agent compares the path as it came. Where it has ***, a
    credential was left out, so anything up to the next slash matches there. U+FFFD stands for up to three bytes that
    are no text."""
    parts = (".{1,3}".join(map(regex_literal, part.split(REPLACED))) for part in path.split(MASKED))
    return "[^/]*".join(parts)


def _slug(text: str, limit: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    slug = slug[:limit].rstrip("-")
    return slug or "event"


def default_condition_text(e: Event, key: str, *, placed: bool = False) -> str:
    """Default form text for one condition key derived from the event, one value per line. `placed`: the exception names
    the place too, so a body without names needs no name."""
    getter = _GETTERS.get(key)
    if getter is None:
        raise ValueError(f"unknown field: {key}")
    value = getter(e)
    if key == "paramName":
        value = "" if why_not_offered(value) else value or ("" if placed else name_of_body(e))
    if not value or key == "paramValue" and is_cut(e.matched_sample):
        return ""
    if key not in REGEX_KEYS:
        return value
    if key == "url":  # some paths have two readings, and one of the patterns has to match each of them
        whole = value
        if is_cut(value):  # the rest can be anything, and half of an escape stands for nothing
            whole = re.sub("%[0-9A-Fa-f]?$", "", value)
        ends = {value: ".*$"} if is_cut(value) else {}
        readings = path_readings(value) or (value,)
        return "\n".join("^" + _path_pattern(whole if p == value else p) + ends.get(p, "$") for p in readings)
    return "^" + regex_literal(value) + "$"


# hostName is compared with the header as the client wrote it: App.Example.com, app.example.com:8443 and
# app.example.com. are the same site.
ANY_CASE = "(?i)"
_ANY_SPELLING_END = r"\.?(:[0-9]*)?$"


def every_spelling(site: str) -> str:
    """The pattern for every way to write this host name in a request."""
    return ANY_CASE + "^" + regex_literal(site) + _ANY_SPELLING_END


def any_name_of(rule: str) -> str:
    """The pattern for the names of the sites that a rule is for."""
    name = RulePlace.of(rule).name
    any_below = r"(.*\.)?" if name.startswith(".") else ""
    return every_spelling(name.removeprefix(".")).replace(r"\*", ".*").replace("^", "^" + any_below, 1)


def one_spelling(pattern: str) -> str:
    """The pattern for the plain name instead of one by every_spelling."""
    if pattern.startswith(ANY_CASE + "^") and pattern.endswith(_ANY_SPELLING_END):
        name = pattern[len(ANY_CASE) + 1 : -len(_ANY_SPELLING_END)]
        if re.fullmatch(r"(?:\\\.|[A-Za-z0-9_-])+", name):
            return f"^{name}$"
    return pattern


def rules_of_event(e: Event, rule_names: Collection[str]) -> list[str]:
    """The rules of the policy that an exception from this event belongs to. An event names its rule without scheme and
    port, so there can be more than one; the default if there is none. A site can have got a rule of its own since."""
    try:
        named = json.loads(e.raw)["eventData"]["ruleName"]
    except (ValueError, TypeError, KeyError, RecursionError):
        named = ""
    if named in rule_names and named != DEFAULT_HOST and asset_of(named) == e.host:
        return [named]
    if e.host != DEFAULT_HOST and (found := [rule for rule in rule_names if asset_of(rule) == e.host]):
        return found
    now = rule_for_host(rule_names, e.http_host)
    return [now if not RulePlace.of(now).port else DEFAULT_HOST]


def exception_name(text: str, now: datetime, taken: Collection[str] = ()) -> str:
    """A name for a new exception that none in `taken` has."""
    prefix = f"ui-{now:%Y%m%d-%H%M%S}-"
    name = prefix + _slug(text, _NAME_MAX - len(prefix))
    counter = 1
    while name in taken:
        counter += 1
        suffix = f"-{counter}"
        name = prefix + _slug(text, _NAME_MAX - len(prefix) - len(suffix)) + suffix
    return name


def build_exception(
    e: Event,
    selected: set[str],
    action: str,
    comment: str,
    now: datetime,
    *,
    taken: Collection[str] = (),
    overrides: Mapping[str, list[str]] | None = None,
) -> PolicyException:
    labels = {key: label for key, label, _getter in ALL_FIELDS}
    unknown = set(selected) - set(labels)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    if action not in OFFERED_ACTIONS:
        raise ValueError(f"action not offered: {action}")
    if not selected:
        raise ValueError("select at least one field")

    raw_conditions: dict[str, list[str]] = {}
    for key in labels:
        if key not in selected:
            continue
        if overrides is not None and key in overrides:
            lines = [v for v in overrides[key] if v.strip()]
            if not lines:
                raise ValueError(f"{labels[key]} is ticked but has no value.")
            raw_conditions[key] = overrides[key]
            continue
        text = default_condition_text(e, key, placed=PLACE in selected)
        if text:
            raw_conditions[key] = text.split("\n")
        elif key == "paramName" and (why := why_not_offered(e.matched_parameter)):
            raise ValueError(f"No exception is offered for this parameter. {why}")

    conditions = validate_conditions(raw_conditions) if raw_conditions else {}

    return PolicyException(
        name=exception_name(e.incident_type, now, taken),
        action=action,
        comment=comment,
        conditions=conditions,
        hosts=[e.host or "Any"],
    )


def default_action(e: Event, selected: Collection[str]) -> str:
    """Skip when the exception names the event's parameter, its value, its place or the rule that was found, so only that
    is ignored; Allow otherwise, since there is nothing to skip."""
    used = {
        key for key, _label, getter in ALL_FIELDS if key in selected and (getter(e) or default_condition_text(e, key))
    }
    return "skip" if used & NARROW_KEYS else "accept"


def allows_whole_request(exc: PolicyException) -> bool:
    """An Allow exception with a condition on a parameter or a place: it lets the whole request through as
    soon as there is such a one, also an attack in another parameter."""
    return exc.action == "accept" and any(key in PARAM_KEYS or key == PLACE for key in exc.conditions)


def blocks_ui(exc: PolicyException, ui_host: str, rule_names: Iterable[str] | None = None) -> bool:
    """A Drop exception that could also hit this UI's own requests: attached to the default
    rule or to the rule that decides for the UI's host (its own, or a wildcard rule such as
    *.example.com, see policy.rules_for_host), without a host condition that leaves the UI's host
    out. Saving it could lock the UI out of the page that would undo it. Without `rule_names` (the
    rules of the policy), every attached rule that stands for the UI's host counts."""
    if exc.action != "drop" or not ui_host:
        return False
    deciding = rules_for_host(exc.hosts if rule_names is None else rule_names, ui_host)
    if DEFAULT_HOST not in exc.hosts and not set(deciding) & set(exc.hosts):
        return False
    patterns = exc.conditions.get("hostName")
    if not patterns:
        return True
    for pattern in patterns:
        compiled = _compiled(pattern)
        if compiled is None:
            return True  # cannot tell: better refuse
        try:
            if compiled.fullmatch(ui_host, timeout=MATCH_TIMEOUT_SECONDS) is not None:
                return True
        except TimeoutError:
            return True
    return False


def has_netmask(value: str) -> bool:
    """A network like 192.0.2.0/255.255.255.0. The agent reads only the form with /24."""
    return "." in value.partition("/")[2]


def validate_conditions(conditions: dict[str, list[str]]) -> dict[str, list[str]]:
    """Conditions entered by hand, cleaned up: blank values and empty keys dropped, addresses
    trimmed; regular expressions are kept as entered.

    Raises ValueError for unknown keys, when no value is left, and for a value that the agent refuses: it
    would refuse the whole policy with it.
    """
    known = [key for key, _label, _getter in ALL_FIELDS]
    unknown = sorted(set(conditions) - set(known))
    if unknown:
        raise ValueError(f"unknown condition(s): {', '.join(unknown)}")
    cleaned: dict[str, list[str]] = {}
    for key in known:
        # blank lines are dropped; a regex is kept verbatim, since " admin " and "admin" differ
        values = [v if key in REGEX_KEYS else v.strip() for v in conditions.get(key, []) if v.strip()]
        for number, value in enumerate(values):
            if key == "sourceIp":
                try:
                    if "%" in value:  # fe80::1%eth0: the zone means something on one machine only
                        raise ValueError(value)
                    network = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    raise ValueError(f"not an IP address or network: {value}") from None
                if has_netmask(value) or "/" in value:
                    values[number] = str(network)
            elif key == "countryCode":
                if value.upper() not in COUNTRIES:
                    raise ValueError(f"not a country code of two letters: {value}")
                values[number] = value.upper()
            elif key in REGEX_KEYS:
                try:  # with the module that matches events too: a pattern it cannot read would cover none
                    regex.compile(value)
                except (regex.error, ValueError) as err:
                    raise ValueError(f"not a valid regular expression: {value} ({err})") from None
                if key == "paramName" and (sign := hidden_sign(value)):
                    raise ValueError(f"the name of a parameter has a sign that cannot be seen: {sign}")
                if why := problem(value):
                    raise ValueError(f"{value}: {why}")
        if values:
            cleaned[key] = values
    if not cleaned:
        raise ValueError("Enter at least one value.")
    check_limits(cleaned)
    return cleaned


# Matching only marks events as covered, so it must stay cheap whatever a policy pattern
# looks like: a pattern such as ^(a|aa)+$ against a crafted path backtracks for ages in re.
# A page shares one budget across all its events, so that many costly patterns cannot add up.
MATCH_TIMEOUT_SECONDS = 0.05
PAGE_MATCH_BUDGET_SECONDS = 0.5


class MatchBudget:
    """Total time that all matching for one page (or one form) may take."""

    def __init__(self, seconds: float = PAGE_MATCH_BUDGET_SECONDS) -> None:
        self._deadline = time.monotonic() + seconds
        self.undecided = False  # a pattern took too long and counted as no match

    def remaining(self) -> float:
        return self._deadline - time.monotonic()

    @property
    def exhausted(self) -> bool:
        return self.remaining() <= 0

    @property
    def incomplete(self) -> bool:
        """Some match could not be decided: an event may be covered without a marker."""
        return self.undecided or self.exhausted


# More than the patterns of any policy: all events are compared with the same patterns in the same
# order, so a cache that is too small would never hold the next one.
@functools.lru_cache(maxsize=8192)
def _compiled(pattern: str) -> regex.Pattern | None:
    try:
        return regex.compile(pattern)
    except (regex.error, ValueError):
        return None


_SEMICOLON = re.compile(";|%3b", re.IGNORECASE)
_PARAMETER = re.compile(r"[A-Za-z0-9_*-]*=")


@functools.lru_cache(maxsize=8192)
def path_readings(path: str) -> tuple[str, ...]:
    """What the agent compares a condition on the path with, unless the exception is a block; all of it has to
    match. Nothing if the path has a segment "." or "..": it stands for another place than the text says."""
    if any(part.partition(";")[0] in (".", "..") for part in re.split(r"[/\\\\]", unquote(path, "latin-1"))):
        return ()
    first, semicolon, rest = path.partition(";")
    if semicolon and re.search(r"[/\\\\%]", rest):
        as_sent: tuple[str, ...] = (path, first)
    else:
        as_sent = (first,) if _PARAMETER.match(rest) else (path,)
    # nginx decodes the path, and then an escaped semicolon is one like any other
    if (found := _SEMICOLON.search(path)) and found[0] != ";":
        rest = unquote(path[found.end() :], "latin-1")
        if re.search(r"[/\\\\%]", rest) or "?" not in rest and _PARAMETER.match(rest):
            return tuple(dict.fromkeys((*as_sent, path[: found.start()])))
    return as_sent


def _value_matches(key: str, pattern: str, value: str, budget: MatchBudget) -> bool:
    if budget.exhausted:
        return False  # out of time: no compiling, no matching, the event stays unmarked
    if key == "sourceIp":
        if has_netmask(pattern):
            return False
        try:
            return ipaddress.ip_address(value.strip()) in ipaddress.ip_network(pattern.strip(), strict=False)
        except ValueError:
            return pattern.strip() == value.strip()
    if key == "countryCode":
        return pattern.upper() == value.upper()
    if key in (METHOD, PLACE):
        return bool(value) and pattern == value
    compiled = _compiled(pattern)
    timeout = min(MATCH_TIMEOUT_SECONDS, budget.remaining())  # compiling may have used time too
    if compiled is None or timeout <= 0:
        return False
    try:
        return compiled.fullmatch(value, timeout=timeout) is not None
    except TimeoutError:
        budget.undecided = True
        return False  # too costly to tell: show the event as open rather than covered


def _names(e: Event) -> tuple[str, ...]:
    """What the agent compares a condition on the name with."""
    own = e.matched_parameter
    if not own and e.matched_location in ("url", "body"):
        return own, normalised_path(e.path)
    return own, normalised_name(own)


def path_matches(pattern: str, path: str, budget: MatchBudget) -> bool:
    """Whether an exception with this `url` applies to the path as the agent reports it."""
    return _value_matches("url", pattern, path, budget)


_OF_A_GROUP = frozenset({"hostName", "url", "paramName", PLACE})


class Matcher:
    """All exceptions of the policy as they are compared with many events. An event is compared only
    with those the agent uses for its rule: the rule's own, or the default rule's if it has none. A
    condition is compared only once with each value: the events of a group have most values in common."""

    KNOWN = 200_000  # results kept; events come group by group, so older ones are hardly needed

    def __init__(self, exceptions: Iterable[PolicyException], budget: MatchBudget) -> None:
        self.budget = budget
        exceptions = list(exceptions)
        self._own = set(map(asset_of, rules_with_own_exceptions(exceptions)))
        self._default: list = []  # (exception, conditions)
        self._by_host: dict[str, list] = {}
        self._known: dict[tuple[str, tuple[str, ...], str], bool] = {}
        self._left: dict[tuple[str, ...], list] = {}  # what the events of a group have in common -> see _candidates
        for exc in exceptions:
            conditions = self._conditions(exc)
            if conditions is None:
                continue
            if DEFAULT_HOST in exc.hosts:
                self._default.append((exc, conditions))
            for host in set(map(asset_of, exc.hosts)):
                self._by_host.setdefault(host, []).append((exc, conditions))

    @staticmethod
    def _conditions(exc: PolicyException) -> list[tuple[str, Callable[[Event], str], tuple[str, ...]]] | None:
        """What must match, None if nothing can. An exception that has ended is one of those."""
        if not exc.conditions or not _GETTERS.keys() >= exc.conditions.keys() or has_ended(exc):
            return None
        return [(key, _GETTERS[key], tuple(values)) for key, values in exc.conditions.items() if key != END]

    def _for(self, host: str) -> list:
        return self._by_host.get(host, []) if host in self._own else self._default

    def _condition(self, exc: PolicyException, key: str, patterns: tuple[str, ...], value: str) -> bool:
        if key in ("hostName", "protectionName", "countryCode") and not value:
            return False  # the event has none
        if key == "url" and exc.action != "drop":
            readings = path_readings(value)
            return bool(readings) and all(self._matches(key, patterns, reading) for reading in readings)
        return self._matches(key, patterns, value)

    def _of_group(
        self, exc: PolicyException, key: str, patterns: tuple[str, ...], get: Callable[[Event], str], e: Event
    ) -> bool:
        if key == "paramName":
            names = (e.matched_parameter,) if PLACE in exc.conditions else dict.fromkeys(_names(e))
            return any(self._matches(key, patterns, name) for name in names)
        return self._condition(exc, key, patterns, get(e))

    def _matches(self, key: str, patterns: tuple[str, ...], value: str) -> bool:
        asked = (key, patterns, value)
        known = self._known.get(asked)
        if known is None:
            known = any(_value_matches(key, p, value, self.budget) for p in patterns)
            if len(self._known) >= self.KNOWN:
                self._known.clear()
            # also if a pattern took too long: the budget remembers that not all was decided
            self._known[asked] = known
        return known

    def _candidates(self, e: Event) -> list:
        """The exceptions that match in what all events of a group have in common, with their other conditions."""
        group = (e.host, e.http_host, e.path, e.matched_parameter, e.matched_location)
        if (left := self._left.get(group)) is not None:
            return left
        left = []
        for exc, conditions in self._for(e.host):
            if self.budget.exhausted:
                return left  # not all of them: the next event asks again
            if all(self._of_group(exc, k, patterns, get, e) for k, get, patterns in conditions if k in _OF_A_GROUP):
                left.append((exc, [one for one in conditions if one[0] not in _OF_A_GROUP]))
        if len(self._left) >= self.KNOWN // 10:
            self._left.clear()
        self._left[group] = left
        return left

    def covering(self, e: Event) -> list[PolicyException]:
        """The exceptions that match the event. Once the budget is spent, nothing more is checked:
        the event then shows as open rather than covered."""
        found = []
        for exc, conditions in self._candidates(e):
            if self.budget.exhausted:
                break
            if (
                exc.action == "skip"
                and "protectionName" not in exc.conditions
                and (e.signature or e.by_country_or_limit)
            ):
                continue  # it leaves out what the engine finds; rules, countries and limits still count
            if all(self._condition(exc, key, patterns, getter(e)) for key, getter, patterns in conditions):
                found.append(exc)
        return found


def matches(e: Event, exc: PolicyException, budget: MatchBudget | None = None) -> bool:
    """Whether the exception is meant for this event and the agent would apply it, as far as the
    UI can tell.

    The exception must be attached to the event's rule or to the default rule (whether the rule has
    others of its own, which would keep the default rule's out, only Matcher can tell), and every
    condition must match (any of its values). Conditions on keys the UI does not know, and
    an exception without conditions, count as no match: better to show a group as open
    than as covered.
    """
    return bool(Matcher([exc], budget or MatchBudget()).covering(e))


def covering(e: Event, exceptions: Iterable[PolicyException], budget: MatchBudget | None = None) -> list[str]:
    """Names of the exceptions that match the event, see Matcher."""
    return [exc.name for exc in Matcher(exceptions, budget or MatchBudget()).covering(e)]


@dataclass(frozen=True)
class ConditionSuggestion:
    """A suggested generalized condition derived from similar stored events."""

    field: str
    value: str
    summary: str
    explanation: str
    matched_count: int
    event_count: int
    examples: tuple[str, ...]
    broad: bool = False


_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_DIGITS_RE = re.compile(r"[0-9]+")
_HEX_LOWER_RE = re.compile(r"[0-9a-f]{8,}")
_HEX_ANY_RE = re.compile(r"[0-9a-fA-F]{8,}")


def _segment_wildcard(values: set[str]) -> tuple[str, str]:
    """(regex token, human placeholder) for a path segment that varies across similar events."""
    if all(_DIGITS_RE.fullmatch(v) for v in values):
        return "[0-9]+", "<number>"
    if all(_UUID_RE.fullmatch(v) for v in values):
        return "[0-9a-fA-F-]+", "<UUID>"
    if all(_HEX_LOWER_RE.fullmatch(v) for v in values):
        return "[0-9a-f]+", "<hex ID>"
    if all(_HEX_ANY_RE.fullmatch(v) for v in values):
        return "[0-9a-fA-F]+", "<hex ID>"
    return "[^/]+", "<segment>"


def _examples(items: list[str], current: str, limit: int = 4) -> tuple[str, ...]:
    ordered = [current] + [item for item in items if item != current]
    return tuple(ordered[:limit])


def _similarity_context(e: Event) -> str:
    site = e.http_host or e.host or "this host"
    if e.matched_parameter:
        return f"on {site} with parameter {e.matched_parameter}"
    if e.incident_type:
        return f"on {site} with attack type {attack_names(e.incident_type)}"
    return f"on {site}"


def _build_segment_suggestion(
    e: Event,
    target_segs: list[str],
    cohort: list[tuple[str, int, list[str]]],
    all_paths: list[tuple[str, int]],
) -> tuple[ConditionSuggestion, frozenset[str]] | None:
    if len(cohort) < 2:
        return None
    parts: list[str] = []
    human_parts: list[str] = []
    varying = 0
    fixed_non_empty = 0
    for idx, seg in enumerate(target_segs):
        vals = {segs[idx] for _p, _c, segs in cohort}
        if len(vals) == 1:
            parts.append(_path_pattern(seg))
            human_parts.append(seg)
            if seg:
                fixed_non_empty += 1
        else:
            if "" in vals:
                return None  # do not mix trailing slashes / empty segments into [^/]+
            token, placeholder = _segment_wildcard(vals)
            parts.append(token)
            human_parts.append(placeholder)
            varying += 1
    if varying == 0 or fixed_non_empty == 0:
        return None
    pattern = "^/" + "/".join(parts) + "$"
    compiled = _compiled(pattern)
    if compiled is None or compiled.fullmatch(e.path, timeout=MATCH_TIMEOUT_SECONDS) is None:
        return None
    matched = [(p, c) for p, c in all_paths if compiled.fullmatch(p, timeout=MATCH_TIMEOUT_SECONDS) is not None]
    if len(matched) < 2:
        return None
    matched_paths = [p for p, _c in matched]
    human_path = "/" + "/".join(human_parts)
    broad = fixed_non_empty == 1
    ctx = _similarity_context(e)
    n_paths = len(matched)
    n_events = sum(c for _p, c in matched)
    explanation = (
        f"Matches {human_path} — keeps the fixed parts of the URL and allows any changing segment "
        f"in the placeholder{'s' if varying > 1 else ''}. "
        f"Counts for {n_paths} similar paths ({n_events} {'event' if n_events == 1 else 'events'}) {ctx}."
    )
    if broad:
        explanation += " Broad pattern: only the first path segment stays fixed."
    return (
        ConditionSuggestion(
            field="url",
            value=pattern,
            summary=f"Match {human_path}",
            explanation=explanation,
            matched_count=n_paths,
            event_count=n_events,
            examples=_examples(matched_paths, e.path),
            broad=broad,
        ),
        frozenset(matched_paths),
    )


def suggest_url_patterns(
    e: Event,
    path_counts: Iterable[tuple[str, int]],
    *,
    limit: int = 3,
) -> list[ConditionSuggestion]:
    """Suggest generalized URL regexes when similar events hit multiple paths on the same host.

    Candidates are ordered from narrowest to broadest and deduplicated: a broader suggestion is
    kept only when it covers at least one additional observed path.
    """
    if not e.path or not e.path.startswith("/"):
        return []
    merged: dict[str, int] = {}
    for path, count in path_counts:
        if path and path.startswith("/"):
            merged[path] = merged.get(path, 0) + max(count, 1)
    if e.path not in merged:
        merged[e.path] = 1
    if len(merged) < 2:
        return []

    all_paths = list(merged.items())
    target_segs = e.path.split("/")[1:]
    if not target_segs or not target_segs[0]:
        return []

    candidates: list[tuple[ConditionSuggestion, frozenset[str]]] = []

    # 1. Fixed-depth segment wildcarding (e.g. /api/containers/<hex ID>/logs/stream)
    same_depth = [
        (p, c, segs)
        for p, c in all_paths
        if len(segs := p.split("/")[1:]) == len(target_segs) and segs[0] == target_segs[0]
    ]
    if len(same_depth) >= 2:
        diff_1 = [item for item in same_depth if sum(a != b for a, b in zip(item[2], target_segs, strict=True)) <= 1]
        cand = _build_segment_suggestion(e, target_segs, diff_1, all_paths)
        if cand is not None:
            candidates.append(cand)
        max_diff = max(1, len(target_segs) // 2)
        if max_diff > 1:
            diff_multi = [
                item
                for item in same_depth
                if sum(a != b for a, b in zip(item[2], target_segs, strict=True)) <= max_diff
            ]
            if len(diff_multi) > len(diff_1):
                cand = _build_segment_suggestion(e, target_segs, diff_multi, all_paths)
                if cand is not None:
                    candidates.append(cand)

    # 2. Common directory prefix wildcard (e.g. ^/org/repo/_edit/.*$) for variable-depth paths.
    # Compared by segment, without a regular expression per prefix: a path from outside can have
    # thousands. Only a prefix where another path joins can cover more than the narrower ones.
    ctx = _similarity_context(e)
    shared: dict[str, int] = {}  # path -> longest prefix it has in common with the event's, in segments
    for p, _c in all_paths:
        segs = p.split("/")[1:]
        n = 0
        while n < min(len(segs), len(target_segs)) - 1 and segs[n] == target_segs[n] and segs[n]:
            n += 1
        shared[p] = n
    for prefix_len in sorted({n for p, n in shared.items() if n and p != e.path}, reverse=True):
        prefix_segs = target_segs[:prefix_len]
        # "." matches no line break
        matched = [
            (p, c)
            for p, c in all_paths
            if shared[p] >= prefix_len and "\n" not in "/".join(p.split("/")[prefix_len + 1 :])
        ]
        if len(matched) < 2 or e.path not in dict(matched):
            continue
        pattern = "^/" + "/".join(_path_pattern(s) for s in prefix_segs) + "/.*$"
        matched_paths = [p for p, _c in matched]
        prefix_display = "/" + "/".join(prefix_segs) + "/"
        n_paths = len(matched)
        n_events = sum(c for _p, c in matched)
        broad = prefix_len == 1
        explanation = (
            f"Matches any URL under {prefix_display} (at any depth), instead of only this single file or path. "
            f"Counts for {n_paths} similar paths ({n_events} {'event' if n_events == 1 else 'events'}) {ctx}."
        )
        if broad:
            explanation += f" Broad pattern: counts for everything under {prefix_display}."
        candidates.append(
            (
                ConditionSuggestion(
                    field="url",
                    value=pattern,
                    summary=f"Any path under {prefix_display}",
                    explanation=explanation,
                    matched_count=n_paths,
                    event_count=n_events,
                    examples=_examples(matched_paths, e.path),
                    broad=broad,
                ),
                frozenset(matched_paths),
            )
        )

    # Deduplicate: keep a broader candidate only if it covers paths not covered by narrower ones.
    kept: list[ConditionSuggestion] = []
    seen_values: set[str] = set()
    covered: set[str] = set()
    for suggestion, matched_set in candidates:
        if suggestion.value in seen_values:
            continue
        if matched_set <= covered:
            continue
        seen_values.add(suggestion.value)
        covered |= matched_set
        kept.append(suggestion)

    if len(kept) <= limit:
        return kept
    # Keep the narrowest suggestions plus the broadest one that covers the most paths.
    return [*kept[: limit - 1], kept[-1]]


def suggest_param_patterns(
    e: Event,
    param_counts: Iterable[tuple[str, int]],
    *,
    max_params: int = 5,
) -> list[ConditionSuggestion]:
    """Suggest combining exact parameter names when several parameters triggered on the same path."""
    if not e.matched_parameter or not e.path or why_not_offered(e.matched_parameter):
        return []
    merged: dict[str, int] = {}
    for param, count in param_counts:
        if param and not why_not_offered(param):
            merged[param] = merged.get(param, 0) + max(count, 1)
    if e.matched_parameter not in merged:
        merged[e.matched_parameter] = 1
    if not (2 <= len(merged) <= max_params):
        return []
    ordered = [e.matched_parameter] + [p for p in merged if p != e.matched_parameter]
    value = "\n".join("^" + regex_literal(p) + "$" for p in ordered)
    n_events = sum(merged.values())
    site = e.http_host or e.host or "this host"
    names = ", ".join(ordered)
    return [
        ConditionSuggestion(
            field="paramName",
            value=value,
            summary=f"All {len(ordered)} parameters seen on this path",
            explanation=(
                f"Matches any of these exact parameter names ({names}) on {e.path} — one regex per line. "
                f"Counts for {len(ordered)} parameters ({n_events} {'event' if n_events == 1 else 'events'}) on {site}."
            ),
            matched_count=len(ordered),
            event_count=n_events,
            examples=tuple(ordered),
            broad=False,
        )
    ]
