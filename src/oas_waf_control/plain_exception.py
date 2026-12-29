"""An exception from plain words, for somebody who knows what should pass before OAS WAF has seen it."""

from __future__ import annotations

import re
from collections.abc import Collection
from datetime import datetime

from .exception_builder import OFFERED_ACTIONS, every_spelling, exception_name, regex_literal, validate_conditions
from .policy import DEFAULT_HOST, PolicyException
from .switching import HOST_NAME


def _text(value: str) -> str:
    """The pattern for a text in which * stands for any other text."""
    return "^" + ".*".join(regex_literal(part) for part in value.split("*")) + "$"


def _path(value: str) -> str:
    if not value.startswith("/"):
        raise ValueError(f"a path begins with /: {value}")
    if re.search(r"[?#\s]", value):
        raise ValueError(f"enter the path without the part after ? or #: {value}")
    if not value.strip("/*"):
        raise ValueError("this is every path; leave the field empty and name a parameter or an address")
    return _text(value)


def build_plain(
    *,
    action: str,
    site: str,
    path: str,
    parameter: str,
    rule: str,
    address: str,
    comment: str,
    rules: Collection[str],
    now: datetime,
    taken: Collection[str] = (),
) -> PolicyException:
    """ValueError with what is wrong. A site's own rule takes the exception if there is one; for another site it goes
    to the default rule, limited to its name."""
    if action not in OFFERED_ACTIONS:
        raise ValueError("choose an effect")
    site, path, parameter = site.strip().lower(), path.strip(), parameter.strip()
    conditions: dict[str, list[str]] = {}
    if path:
        conditions["url"] = [_path(path)]
    if parameter:
        conditions["paramName"] = [_text(parameter)]
    if rule := rule.strip():
        conditions["protectionName"] = [_text(rule)]
    if addresses := [one for one in re.split(r"[\s,;]+", address) if one]:
        conditions["sourceIp"] = addresses
    if not conditions:
        raise ValueError("enter a path, a parameter or an address, or a rule")
    conditions = validate_conditions(conditions)
    host = next((rule for rule in rules if rule != DEFAULT_HOST and rule.strip().lower().rstrip(".") == site), "")
    if site and not host:
        if not HOST_NAME.fullmatch(site) or "*" in site:
            raise ValueError(f"not the name of a site: {site}")
        conditions = {"hostName": [every_spelling(site)], **conditions}
    words = " ".join(filter(None, (path, parameter, rule))) or addresses[0]
    return PolicyException(
        exception_name(words, now, taken), action, " ".join(comment.split()), conditions, [host or DEFAULT_HOST]
    )
