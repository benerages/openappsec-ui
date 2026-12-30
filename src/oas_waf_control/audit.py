"""Who changed what on these pages, and who signed in. A line for each request that changes something, made at one
place for all routes, so a new route cannot be forgotten: a test asks for a word about each.

Only the fields named here are kept. Passwords, tokens, the text of files and the targets of notifications are none."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from starlette.requests import Request

from .app_state import state
from .oidc import CALLBACK_PATH
from .policy import DEFAULT_HOST, MODES

log = logging.getLogger(__name__)

LOGIN_PATH = "/login"

DONE, REFUSED, FAILED = "done", "refused", "failed"
VALUE_MAX = 200  # characters of one field
VALUES_MAX = 50  # of a field that comes several times
UNKNOWN_USER = "unknown name"  # what was typed as a name can be a password


@dataclass(frozen=True)
class Action:
    words: str
    fields: tuple[str, ...] = ()  # what the form says about it


SIGN_IN, SIGN_OUT = "Sign-in", "Sign-out"
SIGN_INS = {LOGIN_PATH, CALLBACK_PATH}

ACTIONS: Mapping[str, Action] = {
    LOGIN_PATH: Action(SIGN_IN),
    CALLBACK_PATH: Action(SIGN_IN),
    "/logout": Action(SIGN_OUT),
    "/account/password": Action("Password changed"),
    "/account/name": Action("User name changed", ("name",)),
    "/account/users/add": Action("User added", ("name",)),
    "/account/users/remove": Action("User removed", ("name",)),
    "/account/notify": Action("Own notifications changed", ("part",)),
    "/account/notify/test": Action("Test notification sent", ("channel",)),
    "/settings/notifications": Action("Sending of notifications changed", ("part",)),
    "/settings/notifications/rule": Action(
        "Threshold of a notification changed", ("site", "events", "factor", "senders")
    ),
    "/settings/notifications/rule/remove": Action("Threshold of a notification removed", ("site",)),
    "/settings/notifications/forget": Action("Notifications of a user removed", ("account",)),
    "/settings/admin": Action("Admin device added", ("network", "label")),
    "/settings/admin/update": Action("Admin device changed", ("was", "network", "label")),
    "/settings/admin/delete": Action("Admin device removed", ("network",)),
    "/settings/asking": Action("Finding outages switched", ("on",)),
    "/settings/backups/restore": Action("Backup restored", ("name",)),
    "/rules/mode": Action("Protection switched", ("host", "mode")),
    "/hosts/mode": Action("Protection switched", ("host", "mode")),
    "/rules/modes": Action("Protection switched", ("host", "mode")),
    "/rules/remove": Action("Protection settings removed", ("host",)),
    "/rules/unused/remove": Action("Protection settings removed", ("host",)),
    "/rules/own": Action("This interface is never checked"),
    "/rules/new": Action("Protection settings added", ("host", "mode")),
    "/sites/protection/rules": Action("Protection settings changed", ("host", "base", "confidence")),
    "/sites/protection/texts": Action("Protection settings changed", ("host", "up_to", "longer")),
    "/sites/protection/limits": Action("Request limits changed", ("host", "mode")),
    "/sites/protection/countries": Action("Countries changed", ("host", "mode", "allow", "deny")),
    "/sites/protection/sources": Action("Addresses to learn from changed", ("host",)),
    "/exceptions": Action("Exception added", ("action", "comment")),
    "/exceptions/plain": Action("Exception changed"),
    "/exceptions/edit": Action("Exception changed", ("name", "action", "comment")),
    "/exceptions/delete": Action("Exception removed", ("name",)),
    "/exceptions/apply": Action("Exceptions of the default given to all sites"),
    "/exceptions/trusted": Action("Address trusted", ("address", "site", "comment")),
    "/events/hides": Action("Events hidden", ("reason",)),
    "/events/hides/source": Action("Events of an address hidden", ("source_ip", "reason")),
    "/events/hides/remove": Action("Hidden events shown again"),
    "/events/hides/again": Action("Events hidden again"),
    "/tuning/decide": Action("Learning question answered", ("host", "decision")),
    "/tuning/change": Action("Answer to a learning question changed", ("host", "decision")),
    "/nginx": Action("Site added", ("host",)),
    "/nginx/edit": Action("Site changed", ("host",)),
    "/nginx/delete": Action("Site removed", ("host",)),
    "/nginx/files/edit": Action("nginx file changed", ("name",)),
    "/nginx/files/delete": Action("nginx file removed", ("name",)),
    "/nginx/files/move": Action("nginx file moved to the form", ("name",)),
    "/nginx/update": Action("nginx files brought up to date", ("what",)),
    "/nginx/reload": Action("nginx reloaded"),
    "/nginx/access": Action("Access list added", ("name",)),
    "/nginx/access/edit": Action("Access list changed", ("name",)),
    "/nginx/access/delete": Action("Access list removed", ("name",)),
    "/services": Action("Program of a site changed", ("site",)),
    "/services/answer": Action("Program of a site changed", ("site",)),
    "/services/report": Action("Report about a program made", ("site",)),
    "/services/remove": Action("Program of a site removed", ("site",)),
    "/services/field": Action("Exception added", ("site", "route", "param")),
}
# These change nothing for anybody else: a preview, or what one user hides on the own pages.
NOTHING_CHANGES = {
    "/exceptions/meaning",
    "/exceptions/preview",
    "/exceptions/edit/meaning",
    "/exceptions/edit/preview",
    "/exceptions/plain/meaning",
    "/nginx/preview",
    "/settings/messages/close",
    "/settings/messages/show",
    "/dashboard/steps/close",
}


async def keep_form(request: Request) -> None:
    """A dependency of every route: note the form for the line afterwards. It is read once, for the route and for this."""
    if request.method == "POST" and request.url.path in ACTIONS:
        request.state.audit_form = await request.form()


def did(request: Request, words: list[str] | None = None) -> None:
    """Say that something was changed, for an answer that does not lead to another page. `words`: what it was, better
    than the form says it."""
    request.state.audit_did = True
    if words:
        request.state.audit_words = words


def concerns(request: Request) -> bool:
    return request.url.path in ACTIONS and (request.method == "POST" or request.url.path == CALLBACK_PATH)


def _clean(text: str) -> str:
    text = "".join(c if c.isprintable() else " " for c in text).strip()
    return text if len(text) <= VALUE_MAX else text[: VALUE_MAX - 1] + "…"


def _shown(field: str, value: str) -> str:
    if field in ("host", "site") and value == DEFAULT_HOST:
        return "the default for new sites"
    if field == "mode" and value in MODES:
        return MODES[value]
    if field == "on":
        return "on" if value else "off"
    return _clean(value)


def details(action: Action, form: Any) -> list[str]:
    found = []
    for field in action.fields:
        values = form.getlist(field) if form is not None else []
        if field == "on" and not values:
            values = [""]
        found += [shown for v in values[:VALUES_MAX] if isinstance(v, str) and (shown := _shown(field, v))]
    return [", ".join(found)] if found else []


def result_of(request: Request, status: int) -> str:
    """ "" if nothing was changed: a page that asks first, or a test of nginx. A refused form comes with a status."""
    if getattr(request.state, "audit_did", False):  # also if a second step was refused, or its answer failed
        return DONE
    if status >= 500:
        return FAILED
    if status >= 400:
        return REFUSED
    return DONE if status >= 300 else ""


def note(request: Request, status: int) -> None:
    """Runs in a worker thread, after the answer is made. What fails here does not touch the change."""
    app, path = state(request), request.url.path
    result = result_of(request, status)
    user = getattr(request.state, "user", "") or ""
    form = getattr(request.state, "audit_form", None)
    words = getattr(request.state, "audit_words", None)
    if path in SIGN_INS:
        if status == 429:
            return  # the first ones have a line each
        user = getattr(request.state, "audit_user", "")
        if path == CALLBACK_PATH:
            result = DONE if user else REFUSED
        elif not user:
            typed = form.get("username", "") if form is not None else ""
            user = typed if isinstance(typed, str) and typed in app.auth.names() else ""
        user = user or UNKNOWN_USER
    if not result:
        return
    action = ACTIONS[path]
    # the words are about the protection settings, and a site or an nginx file has a name of its own
    said = details(action, form) if not words or path.startswith("/nginx") else []
    said += [_clean(word) for word in words or ()]
    ip = str(getattr(request.state, "client_ip", "") or "")
    # also in the log of the container, which nobody can change from these pages
    log.info(
        "audit: %s from %s: %s, %s%s", _clean(user), ip, action.words, result, f": {'; '.join(said)}" if said else ""
    )
    app.store.add_audit(_clean(user), ip, action.words, "\n".join(said), result)
