"""Build a policy exception from a security event and the fields the user picked.

How the agent matches exception values was tested against agent 1.1.38, see
docs/agent-behavior.md: hostName, url, paramName and paramValue are matched as
a regular expression against the whole value, sourceIp takes an address or a
CIDR range.
"""

from __future__ import annotations

import functools
import ipaddress
import re
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime

import regex

from .events import Event
from .log_secrets import MASKED
from .policy import DEFAULT_HOST, PolicyException, rules_for_host, rules_with_own_exceptions

# skip: only the matched parameters are not inspected (the whole request without a parameter
# condition); accept: the whole request passes once every condition matches, also an attack in
# another parameter; drop: every matching request is blocked. See docs/agent-behavior.md.
OFFERED_ACTIONS = ("skip", "accept", "suppressLog", "drop")
ACTION_LABELS = {
    "skip": "Skip inspection",
    "accept": "Allow",
    "suppressLog": "Stop logging only",
    "drop": "Drop",
}
PARAM_KEYS: frozenset[str] = frozenset({"paramName", "paramValue"})

FIELDS: list[tuple[str, str, Callable[[Event], str]]] = [
    ("hostName", "Host", lambda e: e.http_host),
    ("url", "URL", lambda e: e.path),
    ("paramName", "Parameter", lambda e: e.matched_parameter),
    ("paramValue", "Value", lambda e: e.matched_sample),
    ("sourceIp", "Source IP", lambda e: e.source_ip),
]

REGEX_KEYS: frozenset[str] = frozenset({"hostName", "url", "paramName", "paramValue"})

# With these effects the agent reads only the first two fields of an exception, in its own order, and
# the first two values of a field. It drops the rest without a word, so a third field makes the
# exception apply to more requests than it says. Skip reads everything. See docs/agent-behavior.md.
LIMITED_ACTIONS = frozenset({"accept", "suppressLog", "drop"})
AGENT_READS = 2
AGENT_ORDER = (
    "countryCode",
    "countryName",
    "hostName",
    "paramName",
    "paramValue",
    "protectionName",
    "sourceIdentifier",
    "sourceIp",
    "url",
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
    """Like regex_literal, for a path of an event. Where it has ***, a credential was left out: the
    agent compares the path as it came, so anything up to the next slash matches there."""
    return "[^/]*".join(map(regex_literal, path.split(MASKED)))


def _slug(text: str, limit: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    slug = slug[:limit].rstrip("-")
    return slug or "event"


def default_condition_text(e: Event, key: str) -> str:
    """Default form text for one condition key derived from the event."""
    getters = {k: getter for k, _label, getter in FIELDS}
    getter = getters.get(key)
    if getter is None:
        raise ValueError(f"unknown field: {key}")
    value = getter(e)
    if not value:
        return ""
    if key not in REGEX_KEYS:
        return value
    return "^" + (_path_pattern(value) if key == "url" else regex_literal(value)) + "$"


# nginx and the agent's rules take App.Example.com, app.example.com:443, app.example.com: and
# app.example.com. for the same site, but hostName is compared with the header as the client wrote
# it. An exception that lets something through may miss those; a block must not.
_LABEL = r"[A-Za-z0-9_-]+"
_HOST_NAME = (  # one host name as a person writes it, and as a pattern; an unescaped dot in one is a wildcard
    re.compile(rf"((?:{_LABEL}\.)*{_LABEL})\.?(?::[0-9]*)?"),
    re.compile(rf"(?:\(\?i\))?\^?((?:{_LABEL}\\\.)*{_LABEL})(?:\\\.)?(?::[0-9]*)?\$?"),
)
ANY_CASE = "(?i)"
ANY_SPELLING_END = r"\.?(:[0-9]*)?$"
_COVERS_THE_END = re.compile(r"(.*)(?:\\\.\?\((?:\?:)?:(?:\[0-9\]|\\d)\*\)\?|(?<!\\)\.\*)\$?", re.DOTALL)
# what may stand before that: names, wildcards and groups of them. Anything else, such as a port or a
# look-ahead, may ask for one spelling after all.
_NAMES = re.compile(
    r"\^?(?:[A-Za-z0-9_.*+?{},|)-]|\\[.dw-]"
    r"|\[\^(?:\\.|[^\]\\])+\]|\[(?!\^)(?:\\[.dw-]|[^\]\\:])+\]|\((?:\?:|(?!\?)))*"
)
# a number right after a wildcard, which may stand for the colon
_ENDS_IN_A_PORT = re.compile(r"(?<!\\)[.\]][*+?]?\(?(?:[0-9]|\\d|\[0-9\])+[*+?]?\)?$")
_ANY_HOST = frozenset({".*", "^.*$", "^.*", ".*$", ".+", "^.+$", "^.+", ".+$"})


def any_spelling(pattern: str) -> str:
    """For a pattern that is one host name: the pattern for every way to write that name in a
    request. Another pattern stays as it is."""
    for form in _HOST_NAME:
        if plain := form.fullmatch(pattern):
            return ANY_CASE + "^" + regex_literal(plain.group(1).replace("\\", "")) + ANY_SPELLING_END
    return pattern


def one_spelling(pattern: str) -> str:
    """The way back, for a pattern any_spelling has written."""
    if pattern.startswith(ANY_CASE + "^") and pattern.endswith(ANY_SPELLING_END):
        exact = pattern[len(ANY_CASE) : -len(ANY_SPELLING_END)] + "$"
        if any_spelling(exact) == pattern:
            return exact
    return pattern


def for_action(action: str, conditions: dict[str, list[str]], before: str = "") -> dict[str, list[str]]:
    """The conditions as they are saved: a block names its hosts in every spelling. An exception
    that was a block (`before`) and now lets something through gets the exact names back."""
    if "hostName" not in conditions or (action != "drop" and before != "drop"):
        return conditions
    change = any_spelling if action == "drop" else one_spelling
    return {**conditions, "hostName": [change(p) for p in conditions["hostName"]]}


def _has_alternatives(pattern: str) -> bool:
    """Whether the pattern has a "|" outside of groups."""
    depth = 0
    for part in re.findall(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|.", pattern, re.DOTALL):
        depth += (part == "(") - (part == ")")
        if part == "|" and depth == 0:
            return True
    return False


def _names_every_spelling(pattern: str) -> bool:
    if pattern in _ANY_HOST:
        return True
    form = _COVERS_THE_END.fullmatch(pattern.removeprefix(ANY_CASE)) if pattern.startswith(ANY_CASE) else None
    return (
        form is not None
        and _NAMES.fullmatch(form[1]) is not None
        and not _ENDS_IN_A_PORT.search(form[1])
        and not _has_alternatives(pattern)
    )


def avoidable(exc: PolicyException) -> bool:
    """Whether a client may get around this block by writing the host name differently, as far as
    the form of the patterns tells."""
    return exc.action == "drop" and not all(map(_names_every_spelling, exc.conditions.get("hostName", [])))


def overlooked_fields(exc: PolicyException) -> list[str]:
    """The conditions the agent ignores: the exception applies whether they match or not."""
    if exc.action not in LIMITED_ACTIONS:
        return []
    keys = [k for k in AGENT_ORDER if exc.conditions.get(k)]
    return keys[AGENT_READS:]


def overlooked_values(exc: PolicyException) -> dict[str, list[str]]:
    """Values the agent ignores in the conditions it does read: the exception does not apply to them."""
    if exc.action not in LIMITED_ACTIONS:
        return {}
    ignored = overlooked_fields(exc)
    return {
        key: values[AGENT_READS:]
        for key, values in exc.conditions.items()
        if len(values) > AGENT_READS and key not in ignored
    }


def as_applied(exc: PolicyException) -> PolicyException:
    """The exception with only what the agent reads of it."""
    if exc.action not in LIMITED_ACTIONS:
        return exc
    ignored = overlooked_fields(exc)
    return replace(
        exc, conditions={key: values[:AGENT_READS] for key, values in exc.conditions.items() if key not in ignored}
    )


def field_names(keys: Iterable[str]) -> str:
    labels = {key: label for key, label, _getter in FIELDS}
    names = [labels.get(key, key) for key in keys]
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def fewer_values_hint(keys: Collection[str]) -> str:
    """How to write more than two values so that the agent reads them."""
    hints = ["Write several patterns as one, for example ^/(a|b|c)$."] if set(keys) & REGEX_KEYS else []
    if "sourceIp" in keys:
        hints.append("Use a network that contains the addresses.")
    return " ".join(hints)


def _check_agent_reads_all(action: str, conditions: dict[str, list[str]]) -> None:
    """Refuse what the agent would read differently from how it is written."""
    exc = PolicyException(name="", action=action, comment="", conditions=conditions, hosts=[])
    label = ACTION_LABELS.get(action, action)
    instead = " Or choose Skip inspection, which checks all of them." if action == "accept" else ""
    if ignored := overlooked_fields(exc):
        raise ValueError(
            f"With the effect {label} the agent checks only two fields and would ignore {field_names(ignored)}, so the "
            "exception would apply to more requests than it says. Leave out a field; Host is not needed if the "
            f"exception is attached to the site's own rule.{instead}"
        )
    if lost := overlooked_values(exc):
        raise ValueError(
            f"With the effect {label} the agent reads only the first two values of {field_names(lost)} "
            f"and would ignore the rest. {fewer_values_hint(lost)}{instead}"
        )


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
    getters = {key: getter for key, _label, getter in FIELDS}
    labels = {key: label for key, label, _getter in FIELDS}
    unknown = set(selected) - set(getters)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    if action not in OFFERED_ACTIONS:
        raise ValueError(f"action not offered: {action}")
    if not selected:
        raise ValueError("select at least one field")

    raw_conditions: dict[str, list[str]] = {}
    for key, _label, _getter in FIELDS:
        if key not in selected:
            continue
        if overrides is not None and key in overrides:
            lines = [v for v in overrides[key] if v.strip()]
            if not lines:
                raise ValueError(f"{labels[key]} is checked but has no value.")
            raw_conditions[key] = overrides[key]
            continue
        text = default_condition_text(e, key)
        if text:
            raw_conditions[key] = [text]

    conditions = for_action(action, validate_conditions(raw_conditions, action)) if raw_conditions else {}

    return PolicyException(
        name=exception_name(e.incident_type, now, taken),
        action=action,
        comment=comment,
        conditions=conditions,
        hosts=[e.host or "Any"],
    )


def default_action(e: Event, selected: Collection[str]) -> str:
    """Skip when the exception names the event's parameter or its value, so only that
    parameter goes uninspected; Allow otherwise, since there is no parameter to skip. With more
    fields than the agent reads for Allow also Skip, which lets the same requests through."""
    used = {key for key, _label, getter in FIELDS if key in selected and getter(e)}
    return "skip" if used & PARAM_KEYS or len(used) > AGENT_READS else "accept"


def allows_whole_request(exc: PolicyException) -> bool:
    """An Allow exception with a parameter condition: it lets the whole request through as
    soon as such a parameter is present, also an attack in another parameter."""
    return exc.action == "accept" and any(key in PARAM_KEYS for key in exc.conditions)


def blocks_ui(exc: PolicyException, ui_host: str, rule_names: Iterable[str] | None = None) -> bool:
    """A Drop exception that could also hit this UI's own requests: attached to the default
    rule or to the rule that decides for the UI's host (its own, or a wildcard rule such as
    *.example.com, see policy.rules_for_host), without a host condition that leaves the UI's host
    out. Saving it could lock the UI out of the page that would undo it. Without `rule_names` (the
    rules of the policy), every attached rule that stands for the UI's host counts."""
    if exc.action != "drop" or not ui_host:
        return False
    exc = as_applied(exc)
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
    """A network like 192.0.2.0/255.255.255.0. The agent is known to read /24 only."""
    return "." in value.partition("/")[2]


def validate_conditions(conditions: dict[str, list[str]], action: str = "") -> dict[str, list[str]]:
    """Conditions entered by hand, cleaned up: blank values and empty keys dropped, addresses
    trimmed; regular expressions are kept as entered.

    Raises ValueError for unknown keys, invalid addresses, regular expressions that do not
    compile, when no value is left, and for more than the agent reads with this action. Patterns are
    compiled with the `regex` module that also matches them against events (see _compiled); it is only a
    sanity check, the agent uses its own regex engine.
    """
    known = [key for key, _label, _getter in FIELDS]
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
                    network = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    raise ValueError(f"not an IP address or network: {value}") from None
                if has_netmask(value):
                    values[number] = str(network)
            elif key in REGEX_KEYS:
                try:  # with the module that matches events too: a pattern it cannot read would cover none
                    regex.compile(value)
                except (regex.error, ValueError) as err:
                    raise ValueError(f"not a valid regular expression: {value} ({err})") from None
        if values:
            cleaned[key] = values
    if not cleaned:
        raise ValueError("Enter at least one value.")
    _check_agent_reads_all(action, cleaned)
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
    compiled = _compiled(pattern)
    timeout = min(MATCH_TIMEOUT_SECONDS, budget.remaining())  # compiling may have used time too
    if compiled is None or timeout <= 0:
        return False
    try:
        return compiled.fullmatch(value, timeout=timeout) is not None
    except TimeoutError:
        budget.undecided = True
        return False  # too costly to tell: show the event as open rather than covered


def path_matches(pattern: str, path: str, budget: MatchBudget) -> bool:
    """Whether an exception with this `url` applies to the path as the agent reports it."""
    return _value_matches("url", pattern, path, budget)


class Matcher:
    """All exceptions of the policy as they are compared with many events. An event is compared only
    with those the agent uses for its rule: the rule's own, or the default rule's if it has none. A
    condition is compared only once with each value: the events of a group have most values in common."""

    KNOWN = 200_000  # results kept; events come group by group, so older ones are hardly needed

    def __init__(self, exceptions: Iterable[PolicyException], budget: MatchBudget) -> None:
        self.budget = budget
        exceptions = list(exceptions)
        self._own = rules_with_own_exceptions(exceptions)
        self._default = []  # (exception, conditions)
        self._by_host: dict[str, list] = {}
        self._known: dict[tuple[str, tuple[str, ...], str], bool] = {}
        for exc in exceptions:
            conditions = self._conditions(exc)
            if conditions is None:
                continue
            if DEFAULT_HOST in exc.hosts:
                self._default.append((exc, conditions))
            for host in set(exc.hosts):
                self._by_host.setdefault(host, []).append((exc, conditions))

    @staticmethod
    def _conditions(exc: PolicyException) -> list[tuple[str, Callable[[Event], str], tuple[str, ...]]] | None:
        """What must match, None if nothing can."""
        getters = {key: getter for key, _label, getter in FIELDS}
        if not exc.conditions or not getters.keys() >= exc.conditions.keys():
            return None
        lost = overlooked_values(exc)
        return [
            (key, getters[key], tuple(values[:AGENT_READS] if key in lost else values))
            for key, values in exc.conditions.items()
        ]

    def _for(self, host: str) -> list:
        return self._by_host.get(host, []) if host in self._own else self._default

    def _condition(self, key: str, patterns: tuple[str, ...], value: str) -> bool:
        if key == "hostName" and not value:
            return False  # the agent got no host name (HTTP/3): no pattern matches
        asked = (key, patterns, value)
        known = self._known.get(asked)
        if known is None:
            known = any(_value_matches(key, p, value, self.budget) for p in patterns)
            if len(self._known) >= self.KNOWN:
                self._known.clear()
            # also if a pattern took too long: the budget remembers that not all was decided
            self._known[asked] = known
        return known

    def covering(self, e: Event) -> list[PolicyException]:
        """The exceptions that match the event. Once the budget is spent, nothing more is checked:
        the event then shows as open rather than covered."""
        found = []
        for exc, conditions in self._for(e.host):
            if self.budget.exhausted:
                break
            if all(self._condition(key, patterns, getter(e)) for key, getter, patterns in conditions):
                found.append(exc)
        return found


def matches(e: Event, exc: PolicyException, budget: MatchBudget | None = None) -> bool:
    """Whether the exception is meant for this event and the agent would apply it, as far as the
    UI can tell. For events the agent applies it to by mistake, see reaching.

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


def reaching(e: Event, exceptions: Iterable[PolicyException], budget: MatchBudget | None = None) -> list[str]:
    """Names of the exceptions (`exceptions`: all of the policy) the agent applies to this event
    although a condition it ignores does not match. A condition that could not be decided, or on a field the UI does not know, does
    not count."""
    budget = budget or MatchBudget()
    exceptions = list(exceptions)
    rule = e.host if e.host in rules_with_own_exceptions(exceptions) else DEFAULT_HOST
    getters = {key: getter for key, _label, getter in FIELDS}

    def misses(key: str, patterns: list[str]) -> bool:
        check = MatchBudget(budget.remaining())  # of its own, to see whether this one was decided
        matched = any(_value_matches(key, p, getters[key](e), check) for p in patterns)
        return not matched and not check.incomplete

    return [
        exc.name
        for exc in exceptions
        if rule in exc.hosts
        and (ignored := [key for key in overlooked_fields(exc) if key in getters])
        and matches(e, as_applied(exc), budget)
        and any(misses(key, exc.conditions[key]) for key in ignored)
    ]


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
        return f"on {site} with attack type {e.incident_type}"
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
        f"Covers {n_paths} similar paths ({n_events} {'event' if n_events == 1 else 'events'}) {ctx}."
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
            f"Covers {n_paths} similar paths ({n_events} {'event' if n_events == 1 else 'events'}) {ctx}."
        )
        if broad:
            explanation += f" Broad pattern: covers everything under {prefix_display}."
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
    if not e.matched_parameter or not e.path:
        return []
    merged: dict[str, int] = {}
    for param, count in param_counts:
        if param:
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
                f"Covers {len(ordered)} parameters ({n_events} {'event' if n_events == 1 else 'events'}) on {site}."
            ),
            matched_count=len(ordered),
            event_count=n_events,
            examples=tuple(ordered),
            broad=False,
        )
    ]
