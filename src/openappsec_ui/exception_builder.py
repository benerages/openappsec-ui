"""Build a policy exception from a security event and the fields the user picked.

How the agent matches exception values was tested against agent 1.1.38, see
docs/agent-behavior.md: hostName, url, paramName and paramValue are matched as
a regular expression against the whole value, sourceIp takes an address or a
CIDR range.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Collection
from datetime import datetime

from .events import Event
from .policy import PolicyException

OFFERED_ACTIONS = ("accept", "suppressLog")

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
