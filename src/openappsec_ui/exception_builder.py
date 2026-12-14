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

import regex
from collections.abc import Callable, Collection, Iterable
from datetime import datetime

from .events import Event
from .policy import DEFAULT_HOST, PolicyException

# skip: only the matched parameters are not inspected (the whole request without a parameter
# condition); accept: the whole request passes once every condition matches, also an attack in
# another parameter; drop: every matching request is blocked. See docs/agent-behavior.md.
OFFERED_ACTIONS = ("skip", "accept", "suppressLog", "drop")
PARAM_KEYS: frozenset[str] = frozenset({"paramName", "paramValue"})

FIELDS: list[tuple[str, str, Callable[[Event], str]]] = [
    ("hostName", "Host", lambda e: e.http_host),
    ("url", "URL", lambda e: e.path),
    ("paramName", "Parameter", lambda e: e.matched_parameter),
    ("paramValue", "Value", lambda e: e.matched_sample),
    ("sourceIp", "Source IP", lambda e: e.source_ip),
]

REGEX_KEYS: frozenset[str] = frozenset({"hostName", "url", "paramName", "paramValue"})

_META = set("\\.^$|?*+()[]{}")
_NAME_MAX = 60


def regex_literal(value: str) -> str:
    """Escape regex metacharacters only; other characters stay as they are."""
    return "".join("\\" + c if c in _META else c for c in value)


def _slug(text: str, limit: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    slug = slug[:limit].rstrip("-")
    return slug or "event"


def build_exception(
    e: Event, selected: set[str], action: str, comment: str, now: datetime, *,
    taken: Collection[str] = (),
) -> PolicyException:
    getters = {key: getter for key, _label, getter in FIELDS}
    unknown = set(selected) - set(getters)
    if unknown:
        raise ValueError(f"unknown field(s): {', '.join(sorted(unknown))}")
    if action not in OFFERED_ACTIONS:
        raise ValueError(f"action not offered: {action}")
    if not selected:
        raise ValueError("select at least one field")

    conditions: dict[str, list[str]] = {}
    for key, _label, getter in FIELDS:
        if key not in selected:
            continue
        value = getter(e)
        if not value:
            continue
        if key in REGEX_KEYS:
            value = "^" + regex_literal(value) + "$"
        conditions[key] = [value]

    prefix = f"ui-{now:%Y%m%d-%H%M%S}-"
    name = prefix + _slug(e.incident_type, _NAME_MAX - len(prefix))
    counter = 1
    while name in taken:
        counter += 1
        suffix = f"-{counter}"
        name = prefix + _slug(e.incident_type, _NAME_MAX - len(prefix) - len(suffix)) + suffix
    return PolicyException(
        name=name,
        action=action,
        comment=comment,
        conditions=conditions,
        hosts=[e.host or "Any"],
    )


def default_action(e: Event, selected: Collection[str]) -> str:
    """Skip when the exception names the event's parameter or its value, so only that
    parameter goes uninspected; Allow otherwise, since there is no parameter to skip."""
    names_parameter = ("paramName" in selected and e.matched_parameter) or \
        ("paramValue" in selected and e.matched_sample)
    return "skip" if names_parameter else "accept"


def allows_whole_request(exc: PolicyException) -> bool:
    """An Allow exception with a parameter condition: it lets the whole request through as
    soon as such a parameter is present, also an attack in another parameter."""
    return exc.action == "accept" and any(key in PARAM_KEYS for key in exc.conditions)


def blocks_ui(exc: PolicyException, ui_host: str) -> bool:
    """A Drop exception that could also hit this UI's own requests: attached to the default
    rule or to the UI's rule, without a host condition that leaves the UI's host out. Saving
    it could lock the UI out of the page that would undo it."""
    if exc.action != "drop" or not ui_host:
        return False
    if DEFAULT_HOST not in exc.hosts and ui_host not in exc.hosts:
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


def validate_conditions(conditions: dict[str, list[str]]) -> dict[str, list[str]]:
    """Conditions entered by hand, cleaned up: blank values and empty keys dropped, addresses
    trimmed; regular expressions are kept as entered.

    Raises ValueError for unknown keys, invalid addresses, regular expressions that do not
    compile, and when no value is left. Python's re is only a sanity check: the agent uses
    its own regex engine.
    """
    known = [key for key, _label, _getter in FIELDS]
    unknown = sorted(set(conditions) - set(known))
    if unknown:
        raise ValueError(f"unknown condition(s): {', '.join(unknown)}")
    cleaned: dict[str, list[str]] = {}
    for key in known:
        # blank lines are dropped; a regex is kept verbatim, since " admin " and "admin" differ
        values = [v if key in REGEX_KEYS else v.strip() for v in conditions.get(key, []) if v.strip()]
        for value in values:
            if key == "sourceIp":
                try:
                    ipaddress.ip_network(value, strict=False)
                except ValueError:
                    raise ValueError(f"not an IP address or network: {value}") from None
            elif key in REGEX_KEYS:
                try:
                    re.compile(value)
                except re.error as err:
                    raise ValueError(f"not a valid regular expression: {value} ({err})") from None
        if values:
            cleaned[key] = values
    if not cleaned:
        raise ValueError("Enter at least one value.")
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


@functools.lru_cache(maxsize=512)
def _compiled(pattern: str) -> regex.Pattern | None:
    try:
        return regex.compile(pattern)
    except (regex.error, ValueError):
        return None


def _value_matches(key: str, pattern: str, value: str, budget: MatchBudget) -> bool:
    if budget.exhausted:
        return False  # out of time: no compiling, no matching, the event stays unmarked
    if key == "sourceIp":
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


def matches(e: Event, exc: PolicyException, budget: MatchBudget | None = None) -> bool:
    """Whether the agent would apply the exception to this event, as far as the UI can tell.

    The exception must be attached to the event's rule or to the default rule, and every
    condition must match (any of its values). Conditions on keys the UI does not know, and
    an exception without conditions, count as no match: better to show a group as open
    than as covered.
    """
    if DEFAULT_HOST not in exc.hosts and e.host not in exc.hosts:
        return False
    if not exc.conditions:
        return False
    budget = budget or MatchBudget()
    getters = {key: getter for key, _label, getter in FIELDS}
    getters["hostName"] = lambda ev: ev.http_host or ev.host
    for key, patterns in exc.conditions.items():
        getter = getters.get(key)
        if getter is None:
            return False
        value = getter(e)
        if not any(_value_matches(key, p, value, budget) for p in patterns):
            return False
    return True


def covering(e: Event, exceptions: Iterable[PolicyException], budget: MatchBudget | None = None) -> list[str]:
    """Names of the exceptions that match the event. Once the budget is spent, nothing more
    is checked: the event then shows as open rather than covered."""
    budget = budget or MatchBudget()
    names = []
    for exc in exceptions:
        if budget.exhausted:
            break
        if matches(e, exc, budget):
            names.append(exc.name)
    return names
