"""Sites, tab Services: allow one free-text field on one route, after showing what that opens."""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from ..agent_status import ContainerInfo
from ..app_state import state
from ..csrf import verify_csrf
from ..exception_builder import exception_name
from ..policy import (
    DEFAULT_HOST,
    UNREADABLE,
    PolicyConflict,
    PolicyException,
    PolicyInvalid,
    PolicyWriteError,
)
from ..service_exception import Offer, active, conditions, deciding_rule, make_offer
from ..service_profile import ProfileError, parse_profile
from ..service_report import is_public
from ..service_verdict import verdict
from ..threads import in_thread
from ..tuning import TuningUnavailable
from .common import policy_file, render_async
from .policy_writes import mark_written, write_error
from .services_view import PAGE, event_sources, service_source, site_events, stored_service

router = APIRouter()

FIELD_PAGE = "/services/field"
MIN_AGENT = (1, 1, 38, 6)
OLD_AGENT = (
    "This needs the agent image ghcr.io/benerages/openappsec-agent from version 1.1.38-6 on. Earlier ones learn "
    "from a field although an exception skips it, so fields of the same name elsewhere on the site would lose "
    "protection."
)
NO_AGENT = "The version of the agent could not be read, so nothing can be allowed now."
CHANGED = "The policy, the profile or the events changed in the meantime. This is how it looks now; check it again."
PATH_RULE = (
    "It is not clear which rule of the policy decides for this site: several fit, or a scheme, path or port of it has a rule "
    "of its own. Create the exception from an event instead."
)
TUNING_SECONDS = 2.5
MAX_GROUPS = 50  # shown
MAX_SOURCES = 10


@dataclass
class _Review:
    offer: Offer
    refused: str = ""
    known: PolicyException | None = None  # already lets this through
    exc: PolicyException | None = None
    rule: str = DEFAULT_HOST
    diff: str = ""
    sha256: str = ""
    seen: str = ""  # stands for what is shown, so that nothing else is written
    sources: list[str] = field(default_factory=list)
    learned: str = ""


def _review(request: Request, site: str, route: str, param: str) -> _Review:
    """What the page shows and what would be written. The form sends none of it back but `seen`."""
    stored = stored_service(request, site)
    try:
        profile = parse_profile(stored.answer)
    except ProfileError as exc:
        return _Review(Offer(route, param), f"There is no valid profile: {exc}")
    judged = verdict(json.loads(stored.report) if stored.report else None, service_source(stored))
    if not judged.usable:
        return _Review(Offer(route, param), f"The verdict on the profile is: {judged.label}. {judged.why}")
    offer = make_offer(profile, stored.prefix, site, route, param, site_events(request, site, param))
    if offer.refused:
        return _Review(offer, offer.refused)
    found = _Review(offer)
    sources: set[str] = set().union(*event_sources(request, site, offer.groups).values())
    found.sources = sorted(sources, key=lambda ip: (not is_public(ip), ip))
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001 - whatever is wrong with the file, the page says so
        found.refused = f"{UNREADABLE}: {exc}"
        return found
    rule = deciding_rule([r.host for r in snapshot.rules], site, [group.host for group in offer.groups])
    if rule is None:
        found.refused = PATH_RULE
        return found
    found.rule = rule
    wanted = conditions(site, param, offer.urls)
    found.known = active(wanted, found.rule, snapshot.exceptions)
    if found.known:
        found.refused = "An exception in the policy already allows this field here."
        return found
    now = datetime.now(ZoneInfo(state(request).settings.tz))
    name = exception_name("field " + param, now, {e.name for e in snapshot.exceptions})
    comment = f"Free-text field {param} at {route}, from the service profile"
    found.exc = PolicyException(name, "skip", comment, wanted, [found.rule])
    try:
        found.diff = policy_file(request).preview_exception(found.rule, found.exc)
    except PolicyInvalid as exc:
        found.refused = str(exc)
    except Exception as exc:  # noqa: BLE001 - the file changed since it was read
        found.refused = f"{UNREADABLE}: {exc}"
    found.sha256 = snapshot.sha256
    found.seen = hashlib.sha256(
        json.dumps([found.rule, wanted, offer.type, offer.also], sort_keys=True).encode()
    ).hexdigest()
    return found


def _agent_problem(agents: list[tuple[str, ContainerInfo]]) -> str:
    """Why nothing can be allowed: each running agent must be one that does not learn from skipped fields."""
    infos = [info for _name, info in agents]
    if len(infos) > 1:  # one that does not run learns nothing
        infos = [info for info in infos if not info.not_found and (info.running or info.error)]
    if not infos or any(info.error for info in infos):
        return NO_AGENT
    return "" if all(info.is_oas or (info.fork_version or ()) >= MIN_AGENT for info in infos) else OLD_AGENT


async def _learned(request: Request, rule: str, param: str) -> str:
    """A warning if the field is learned on purpose everywhere on the site."""
    try:
        decisions = await asyncio.wait_for(state(request).tuning.reviewed(rule), TUNING_SECONDS)
    except (TuningUnavailable, TimeoutError):
        return "The Learning page could not be checked for a decision about this field."
    for item in decisions:
        if (
            str(item.get("eventType")).lower() == "parametername"
            and item.get("eventTitle") == param
            and item.get("decision") == "benign"
        ):
            return (
                'On the Learning page this field is marked "Benign", so it is learned everywhere on the site. '
                'Undo that first with "Reopen".'
            )
    return ""


async def _checked(request: Request, site: str, route: str, param: str) -> _Review:
    found = await in_thread(_review, request, site, route, param)
    if not found.refused:
        agents, found.learned = await asyncio.gather(
            state(request).agent_monitor.inspect_agents(), _learned(request, found.rule, param)
        )
        found.refused = _agent_problem(agents)
    return found


async def _page(request: Request, site: str, found: _Review, message: str = "", status_code: int = 200) -> Response:
    context = {
        "site": site,
        "r": found,
        "offer": found.offer,
        "groups": found.offer.groups[:MAX_GROUPS],
        "sources": found.sources[:MAX_SOURCES],
        "public": any(map(is_public, found.sources)),
        "message": message,
        "back": f"{PAGE}?{urlencode({'site': site})}",
    }
    return await render_async(request, "service_field.html", context, status_code)


@router.get(FIELD_PAGE)
async def review(request: Request, site: str = "", route: str = "", param: str = "") -> Response:
    return await _page(request, site, await _checked(request, site, route, param))


@router.post(FIELD_PAGE)
async def allow(
    request: Request,
    site: str = Form(""),
    route: str = Form(""),
    param: str = Form(""),
    sha256: str = Form(""),
    seen: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Write the exception, if it is still the one that was shown."""
    verify_csrf(request, csrf)
    found = await _checked(request, site, route, param)
    if found.refused or found.exc is None:
        return await _page(request, site, found, "Not saved.", 400)
    if (sha256, seen) != (found.sha256, found.seen):
        return await _page(request, site, found, CHANGED, 409)
    try:
        await in_thread(policy_file(request).add_exception, found.rule, found.exc, sha256)
    except PolicyConflict:
        return await _page(request, site, await _checked(request, site, route, param), CHANGED, 409)
    except (ValueError, PolicyInvalid) as exc:
        return await _page(request, site, found, f"Not saved: {exc}", 400)
    except PolicyWriteError as exc:
        return await _page(request, site, found, write_error(exc), 500)
    await in_thread(mark_written, request)
    return RedirectResponse(f"{PAGE}?{urlencode({'site': site, 'allowed': found.exc.name})}#fields", status_code=303)
