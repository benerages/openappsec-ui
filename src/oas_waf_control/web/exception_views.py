"""What the event pages show about exceptions: the ones that cover an event, the short form for a
new one, and the way back to the event list. Shared by the event and exception pages."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from fastapi import HTTPException, Request

from ..app_state import state
from ..db import StoredEvent
from ..events import Event, exception_id
from ..exception_builder import (
    ACTION_LABELS,
    PARAM_KEYS,
    MatchBudget,
    Matcher,
    blocks_ui,
    default_condition_text,
)
from ..policy import DEFAULT_HOST, PolicyException, rules_left_out
from ..policy_changes import exception_title
from .common import known_sites, policy_file, ui_host
from .display import readable

PRESELECTED = ("hostName", "url", "paramName", "protectionName")
FOR_ONE_SOURCE = ("hostName", "sourceIp")  # if the country or a limit was the reason


def preselected(event: Event) -> tuple[str, ...]:
    return FOR_ONE_SOURCE if event.by_country_or_limit else PRESELECTED


ACTION_EFFECTS = {
    "accept": "the whole request passes, also an attack in another parameter",
    "suppressLog": "the request is no longer logged; whether the request is blocked does not change",
    "skip": "everything that is found in the request is ignored; rules, countries and limits still count",
    "drop": "the request is always blocked, also when it is harmless",
}

SKIP_PARAMETER_EFFECT = "the matching parameter is not inspected; the rest of the request still is"
SKIP_RULE_EFFECT = "what this rule finds there is ignored; the rest of the request is still inspected"


def describe(exc: PolicyException, left_out: Sequence[str] = ()) -> dict[str, str]:
    """What an exception does and where it applies, for markers and warnings. `left_out`: the rules an
    exception of the default rule does not reach, see rules_left_out."""
    if DEFAULT_HOST in exc.hosts:
        scope = "the default, so every site" + (f" except {', '.join(left_out)}" if left_out else "")
    else:
        scope = ", ".join(exc.hosts) or "no site"
    label = ACTION_LABELS.get(exc.action, exc.action)
    effect = ACTION_EFFECTS.get(exc.action, "")
    if exc.action == "skip" and "protectionName" in exc.conditions:
        effect = SKIP_RULE_EFFECT
    elif exc.action == "skip" and any(key in PARAM_KEYS for key in exc.conditions):
        effect = SKIP_PARAMETER_EFFECT
    sites = " or ".join(map(readable, exc.conditions.get("hostName", ())))
    return {
        "name": exc.name,
        "action": exc.action,
        "label": label,
        "effect": effect,
        "scope": scope,
        "title": exception_title(exc),
        "where": f"only on {sites}" if sites else "on every site" if DEFAULT_HOST in exc.hosts else f"on {scope}",
    }


def applied(event: Event, exceptions: Sequence[PolicyException]) -> list[dict[str, str]]:
    """The exceptions that the agent names in the event. They decided then, also if they are not there any more or say
    something else now."""
    ids = set(event.exceptions.split())
    left_out = rules_left_out(exceptions)
    found = [describe(exc, left_out.get(exc.name, ())) for exc in exceptions if exception_id(exc.name) in ids]
    gone = {"name": "", "action": "", "label": "Exception", "effect": "it is not in the policy any more", "scope": ""}
    return found or [gone]


def covering_details(
    event: Event, exceptions: list[PolicyException], budget: MatchBudget | None = None
) -> list[dict[str, str]]:
    left_out = rules_left_out(exceptions)
    found = Matcher(exceptions, budget or MatchBudget()).covering(event)
    details = [describe(exc, left_out.get(exc.name, ())) for exc in found]
    return details or applied(event, exceptions) if event.settled else details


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
    ("protectionName", "Rule"),
    ("sourceIp", "Source address"),
)


AUTO = "auto"  # the short form sends no effect: it follows from the checked fields


def quick_form(request: Request, event: StoredEvent, n: int, back: str) -> dict:
    """What the event pane shows: the event, the exceptions that cover it and a short form for a
    new one. Everything the short form leaves out is on the full form (More options)."""
    policy_error = ""
    try:
        snapshot = policy_file(request).read()
        sha256, hosts = snapshot.sha256, [r.host for r in snapshot.rules]
        budget = MatchBudget()
        existing = covering_details(event, snapshot.exceptions, budget)
        incomplete = budget.incomplete
    except Exception as exc:  # noqa: BLE001 - show the event and the reason
        sha256, hosts, existing, incomplete, policy_error = "", [], [], False, str(exc)
    rows = [
        {"key": key, "label": label, "text": text, "plain": readable(text), "checked": key in PRESELECTED}
        for key, label in QUICK_FIELDS
        if (text := default_condition_text(event, key))
    ]
    params = [("event", str(event.id)), *([("n", str(n))] if n else []), ("back", back)]
    return {
        "event": event,
        "n": n,
        "back": back,
        "sha256": sha256,
        "existing": existing,
        "rows": rows,
        "incomplete": incomplete,
        "policy_error": policy_error,
        # only whether to hint at the full form, which works the patterns out
        "patterns": state(request).store.has_similar(event),
        "default_rule": event.host not in hosts or event.host == DEFAULT_HOST,
        "protection_url": "/sites/protection?"
        + urlencode({"host": event.host if event.host in hosts else DEFAULT_HOST}, safe="*"),
        "wildcard_rule": event.host if event.host in hosts and "*" in event.host else "",
        "full_url": "/exceptions/new?" + urlencode(params),
        "page_url": f"/events/{event.id}?" + urlencode(params[1:]),
    }


ACTION_CHOICES = {
    "skip": "Skip inspection: what is found in the named parameter, or by the named rule, is ignored; the rest of "
    "the request still counts. Without either of them, everything that is found is ignored, but not rules, countries "
    "and limits. Still logged.",
    "accept": "Allow: the whole request passes, even an attack in another parameter. Still logged.",
    "suppressLog": "Stop logging only: the request is no longer logged; whether it is blocked does not change",
    "drop": "Drop: matching requests are always blocked, also harmless ones",
}


def check_ui_reachable(request: Request, exc: PolicyException, rule_names: list[str] | None = None) -> None:
    """Refuse a Drop that could also block this UI, and with it the way to undo it. `rule_names`: the
    rules of the policy, read here if not given."""
    host = ui_host(request)
    if rule_names is None and exc.action == "drop" and host:
        rule_names = [rule.host for rule in policy_file(request).read().rules]
    if blocks_ui(exc, host, rule_names):
        raise ValueError(f"a Drop exception here would also block this UI ({host}). Give it a site that is not {host}.")


def site_choices(request: Request, rule_names: list[str]) -> list[str]:
    """What an address can be trusted for: the rules, and the sites that have none of their own. This interface is
    not one of them, as the agent never blocks it."""
    rules = [name for name in rule_names if name != DEFAULT_HOST]
    have = {name.strip().lower().rstrip(".") for name in rules} | {ui_host(request)}
    return rules + [site for site in known_sites(request) if site not in have]
