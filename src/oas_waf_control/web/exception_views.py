"""What the event pages show about exceptions: the ones that cover an event, the short form for a
new one, and the way back to the event list. Shared by the event and exception pages."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from fastapi import HTTPException, Request

from ..app_state import state
from ..db import Store, StoredEvent
from ..events import Event, exception_id
from ..exception_builder import (
    ACTION_LABELS,
    MatchBudget,
    Matcher,
    blocks_ui,
    build_exception,
    default_action,
    default_condition_text,
    has_whole_value,
    name_of_body,
    path_readings,
    rules_of_event,
    suggest_url_patterns,
)
from ..exception_limits import METHOD, PLACE, PLACES, place_of
from ..exception_width import NAMELESS, Seen, Width, plain, width
from ..field_names import normalised_path, why_not_offered
from ..policy import DEFAULT_HOST, PolicyException, asset_of, rules_left_out
from ..policy_changes import exception_title
from ..protection import ProtectionFile, longer_texts, size
from .common import known_sites, policy_file, ui_host
from .display import readable
from .ended_exceptions import remembered
from .limit_form import known, limit_fields

PRESELECTED = ("hostName", "url", "paramName", "protectionName")
FOR_ONE_SOURCE = ("hostName", "sourceIp")  # if the country or a limit was the reason


def preselected(event: Event, reads: Collection[str] | None = None) -> tuple[str, ...]:
    """What is filled in at first: as little as covers the finding. `reads`: the keys of exception_limits.py that OAS WAF
    knows; the place then comes by itself, as it only leaves out what the finding is not about."""
    if event.by_country_or_limit:
        return FOR_ONE_SOURCE
    place = place_of(event) if PLACE in (reads or ()) else ""
    placed = (PLACE,) if place else ()
    if event.signature or event.harmless or default_condition_text(event, "paramName", placed=bool(place)):
        keys = [key for key in PRESELECTED if default_condition_text(event, key, placed=bool(place))]
        return (*keys, *placed)
    if place and not event.matched_parameter:  # the path, the referer or a body without fields: that is narrow enough
        return ("hostName", "url", PLACE)
    return ("hostName", "url", "paramValue" if has_whole_value(event) else "sourceIp", *placed)


def describe(exc: PolicyException, left_out: Sequence[str] = (), tz: str = "") -> dict[str, Any]:
    """What an exception does and where it applies, for markers and warnings. `left_out`: the rules an
    exception of the default rule does not reach, see rules_left_out."""
    if DEFAULT_HOST in exc.hosts:
        scope = "the default, so every site" + (f" except {', '.join(left_out)}" if left_out else "")
    else:
        scope = ", ".join(exc.hosts) or "no site"
    meaning = width(exc)
    return {
        "name": exc.name,
        "action": exc.action,
        "label": ACTION_LABELS.get(exc.action, exc.action),
        "effect": plain(meaning.passes),
        "meaning": meaning,
        "scope": scope,
        "title": exception_title(exc, tz),
    }


def _temporary(one: dict[str, Any]) -> dict[str, Any]:
    """A temporary exception that is deleted, as describe() says it."""
    return {
        "name": "",
        "action": "",
        "label": "A temporary exception",
        "effect": "",
        "scope": "",
        **one,  # title, end, deleted
    }


def applied(
    event: Event, exceptions: Sequence[PolicyException], store: Store | None = None, tz: str = ""
) -> list[dict[str, Any]]:
    """The exceptions that the agent names in the event. They decided then, also if they are not there any more or say
    something else now. `store`: to look up the temporary ones that were deleted."""
    ids = set(event.exceptions.split())
    left_out = rules_left_out(exceptions)
    found = [describe(exc, left_out.get(exc.name, ()), tz) for exc in exceptions if exception_id(exc.name) in ids]
    if store is not None:
        found += map(_temporary, remembered(store, sorted(ids - {exception_id(exc.name) for exc in exceptions})))
    gone = {"name": "", "action": "", "label": "Exception", "effect": "It is not there any more.", "scope": ""}
    return found or [gone]


def covering_details(
    event: Event,
    exceptions: list[PolicyException],
    budget: MatchBudget | None = None,
    store: Store | None = None,
    tz: str = "",
) -> list[dict[str, Any]]:
    left_out = rules_left_out(exceptions)
    found = Matcher(exceptions, budget or MatchBudget()).covering(event)
    details = [describe(exc, left_out.get(exc.name, ()), tz) for exc in found]
    return details or applied(event, exceptions, store, tz) if event.settled else details


EVENTS = "/events"


def safe_back(value: str) -> str:
    """The event list URL to return to, without a notice about what was done before; '/events' for
    anything that is not the local event list."""
    try:
        parts = urlsplit(value)
    except ValueError:  # e.g. "http://["
        return EVENTS
    if parts.scheme or parts.netloc or parts.path != EVENTS:
        return EVENTS
    params = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in ("saved", "hidden")]
    return f"{EVENTS}?{urlencode(params)}" if params else EVENTS


def back_param(back: str) -> str:
    """`back` encoded for use as a query parameter value."""
    return quote(back, safe="")


def stored_event(request: Request, event_id: int) -> StoredEvent:
    event = state(request).store.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


QUICK_FIELDS = (
    ("hostName", "Site"),
    ("url", "Path"),
    ("paramName", "Parameter"),
    ("paramValue", "Value"),
    ("protectionName", "Rule"),
    ("sourceIp", "Address"),
    (PLACE, "Place"),
    (METHOD, "Method"),
)


DOTS = (
    "The path of this event has a segment “.” or “..”. It stands for another place than the text says, so OAS WAF "
    "never applies an exception with a path to it, except “Always block”."
)
NOT_CONFIRMED = "Not saved yet: tick what stands above the button, or change the exception."


def meaning_of(request: Request, exc: PolicyException, event: Event | None = None) -> Width:
    """How far an exception that is not saved yet reaches. `event`: the one that it is made from."""
    return width(exc, event, Seen(*state(request).store.seen_elsewhere(event)) if event else None)


def similar_paths(request: Request, event: Event, *, placed: bool = False) -> list[tuple[str, int]]:
    """Paths of events like this one, that the rest of the conditions fits too."""
    if (
        not (event.matched_parameter or event.signature) and event.matched_location == "url"
    ):  # it was found in the path itself
        return []
    paths = state(request).store.similar_paths(
        event.host, event.http_host, event.matched_parameter, event.incident_type, event_time=event.event_time
    )
    name = "" if placed else name_of_body(event)
    return [(path, count) for path, count in paths if not name or normalised_path(path) == name]


def _has_similar(request: Request, event: Event, *, placed: bool) -> bool:
    if not event.matched_parameter and event.matched_location in ("url", "body"):
        return bool(suggest_url_patterns(event, similar_paths(request, event, placed=placed)))
    return state(request).store.has_similar(event)


def without_name(event: Event) -> str:
    """Why the parameter of the event is not filled in, if it has one."""
    return why_not_offered(event.matched_parameter)


AUTO = "auto"  # the short form sends no effect: it follows from the checked fields


def _longer_texts(request: Request, event: Event, rule: str) -> dict[str, Any]:
    """How long a text may be at this site, in words, and the next choice in KiB. `site`: its name, if it can get
    settings of its own."""
    now = int(ProtectionFile(policy_file(request)).read()[rule].texts_kb)
    site = event.http_host.lower()
    return {
        "now": size(now),
        "next": longer_texts(now),
        "site": site if rule == DEFAULT_HOST and site in known_sites(request) else "",
    }


def quick_form(request: Request, event: StoredEvent, n: int, back: str) -> dict:
    """What the event pane shows: the event, the exceptions that cover it and a short form for a
    new one. Everything the short form leaves out is on the full form (More options)."""
    policy_error = ""
    try:
        snapshot = policy_file(request).read()
        sha256, hosts = snapshot.sha256, [r.host for r in snapshot.rules]
        budget = MatchBudget()
        existing = covering_details(
            event, snapshot.exceptions, budget, state(request).store, state(request).settings.tz
        )
        incomplete = budget.incomplete
    except Exception as exc:  # noqa: BLE001 - show the event and the reason
        sha256, hosts, existing, incomplete, policy_error = "", [], [], False, str(exc)
    rules = rules_of_event(event, hosts)
    rule = rules[0]
    reads = known(request)
    checked = preselected(event, reads)
    placed = PLACE in checked
    why = without_name(event)
    offered = not why or bool(event.signature)  # else what is left is not as narrow as it looks
    rows = [
        {
            "key": key,
            "label": label,
            "text": text,
            "plain": NAMELESS
            if key == "paramName" and not event.matched_parameter
            else PLACES[text][0]
            if key == PLACE
            else " or ".join(map(readable, text.split("\n"))),
            "checked": key in checked,
            "is_choice": key in (PLACE, METHOD),  # the box itself has the value
        }
        for key, label in QUICK_FIELDS
        if (text := default_condition_text(event, key, placed=placed))
        and (key != "paramValue" or key in checked)
        and (key not in (PLACE, METHOD) or key in (reads or ()))
    ]
    texts = _longer_texts(request, event, rule) if event.is_long_text and not policy_error else None
    meaning = None
    if offered and not policy_error:
        draft = build_exception(event, set(checked), default_action(event, checked), "", datetime.now(UTC))
        meaning = meaning_of(request, replace(draft, hosts=rules), event) if draft.conditions else None
    params = [("event", str(event.id)), *([("n", str(n))] if n else []), ("back", back)]
    return {
        "event": event,
        "n": n,
        "back": back,
        "sha256": sha256,
        "existing": existing,
        "rows": rows,
        "offered": offered,
        "without_name": why,
        "dots": "" if path_readings(event.path) else DOTS,
        "exact_text": has_whole_value(event),
        "meaning": meaning,
        "incomplete": incomplete,
        "policy_error": policy_error,
        # only whether to hint at the full form, which works the patterns out
        "patterns": _has_similar(request, event, placed=placed),
        "limits": limit_fields(request),
        "default_rule": rule == DEFAULT_HOST,
        "texts": texts,
        "protection_url": "/sites/protection?" + urlencode({"host": rule}, safe="*"),
        "wildcard_rule": rule if "*" in rule else "",
        "full_url": "/exceptions/new?" + urlencode(params),
        "page_url": f"/events/{event.id}?" + urlencode(params[1:]),
    }


ACTION_CHOICES = {
    "skip": "Allow only the finding: only what is found in this place passes, and the rest of the request is still "
    "checked. But an attack in the same place gets through too. Without a parameter, a value, a place or a rule, nothing that "
    "is sent is checked for attacks.",
    "accept": "Allow whole request: everything in the request passes, so an attack in any other place gets through too.",
    "suppressLog": "Do not record: the request is no longer in the events; whether it is blocked does not change.",
    "drop": "Always block: every such request is blocked, also a harmless one.",
}


def check_ui_reachable(request: Request, exc: PolicyException, rule_names: list[str] | None = None) -> None:
    """Refuse a Drop that could also block this UI, and with it the way to undo it. `rule_names`: the
    rules of the policy, read here if not given."""
    host = ui_host(request)
    if rule_names is None and exc.action == "drop" and host:
        rule_names = [rule.host for rule in policy_file(request).read().rules]
    if blocks_ui(exc, host, rule_names):
        raise ValueError(f"“Always block” here would also block this UI ({host}). Give it a site that is not {host}.")


def site_choices(request: Request, rule_names: list[str]) -> list[str]:
    """What an address can be trusted for: the rules, and the sites that have none of their own. This interface is
    not one of them, as the agent never blocks it."""
    rules = [name for name in rule_names if name != DEFAULT_HOST]
    have = {asset_of(name).strip().lower().rstrip(".") for name in rules} | {ui_host(request)}
    return rules + [site for site in known_sites(request) if site not in have]
