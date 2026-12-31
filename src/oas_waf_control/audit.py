"""Who changed what on these pages, and who signed in. A line for each request that changes something, made at one
place for all routes, so a new route cannot be forgotten: a test asks for a word about each.

Only the fields named here are kept. Passwords, tokens, the text of files and the targets of notifications are none."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from starlette.requests import Request

from .app_state import state
from .oidc import CALLBACK_PATH
from .policy import DEFAULT_HOST, MODES
from .policy_changes import what_changed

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
    policy: bool = False  # only a write of the protection settings, or did(), says that something was changed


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
    "/settings/backups/restore": Action("Backup restored", ("name",), policy=True),
    "/dashboard/sites": Action("Sites on the overview chosen", policy=True),
    "/rules/mode": Action("Protection switched", ("host", "mode"), policy=True),
    "/hosts/mode": Action("Protection switched", ("host", "mode"), policy=True),
    "/rules/modes": Action("Protection switched", ("host", "mode"), policy=True),
    "/rules/remove": Action("Protection settings removed", ("host",), policy=True),
    "/rules/unused/remove": Action("Protection settings removed", ("host",), policy=True),
    "/rules/own": Action("This interface is never checked", policy=True),
    "/rules/new": Action("Protection settings added", ("host", "mode"), policy=True),
    "/sites/protection/rules": Action("Protection settings changed", ("host", "base", "confidence"), policy=True),
    "/sites/protection/texts": Action("Protection settings changed", ("host", "up_to", "longer"), policy=True),
    "/sites/protection/limits": Action("Request limits changed", ("host", "mode"), policy=True),
    "/sites/protection/countries": Action("Countries changed", ("host", "mode", "allow", "deny"), policy=True),
    "/sites/protection/sources": Action("Addresses to learn from changed", ("host",), policy=True),
    "/exceptions": Action("Exception added", ("action", "comment"), policy=True),
    "/exceptions/plain": Action("Exception changed", policy=True),
    "/exceptions/edit": Action("Exception changed", ("name", "action", "comment"), policy=True),
    "/exceptions/end": Action("Exception ended", ("name",), policy=True),
    "/exceptions/older": Action("Exceptions changed for an older OAS WAF", policy=True),
    "/exceptions/delete": Action("Exception removed", ("name",), policy=True),
    "/exceptions/apply": Action("Exceptions of the default given to all sites", policy=True),
    "/exceptions/trusted": Action("Address trusted", ("address", "site", "comment"), policy=True),
    "/events/hides": Action("Events hidden", ("reason",)),
    "/events/hides/source": Action("Events of an address hidden", ("source_ip", "reason")),
    "/events/hides/remove": Action("Hidden events shown again"),
    "/events/hides/again": Action("Events hidden again"),
    "/tuning/decide": Action("Learning question answered", ("host", "decision")),
    "/tuning/change": Action("Answer to a learning question changed", ("host", "decision")),
    "/learning/begin": Action("Learning of a site begun again", ("host",)),
    "/learning/forget": Action("Field forgotten in the learning", ("host", "place", "name")),
    "/learning/program": Action("Said whether another program is behind a site", ("host", "answer")),
    "/nginx": Action("Site added", ("host",)),
    "/nginx/edit": Action("Site changed", ("host",)),
    "/nginx/delete": Action("Site removed", ("host",)),
    "/nginx/files/edit": Action("nginx file changed", ("name",)),
    "/nginx/files/check": Action("Check address of a site changed", ("name",)),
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
    "/services/field": Action("Exception added", ("site", "route", "param"), policy=True),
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


TEST = "test"  # the button that only lets nginx test a form
REFUSED_AN_HOUR = 30  # sign-ins from one address that were refused: more of them say nothing new
LINES_MAX = 60  # of the details


async def keep_form(request: Request) -> None:
    """A dependency of every route: note what the line afterwards needs of the form, and nothing else. It is read once,
    for the route and for this."""
    action = ACTIONS.get(request.url.path)
    if request.method != "POST" or action is None:
        return
    form = await request.form()
    named = [*action.fields, TEST, *(("username",) if request.url.path == LOGIN_PATH else ())]
    request.state.audit_form = {
        field: [v[: VALUE_MAX + 1] for v in form.getlist(field)[:VALUES_MAX] if isinstance(v, str)] for field in named
    }


def did(request: Request, words: Sequence[str] = ()) -> None:
    """Say that something was changed, for an answer that does not lead to another page. `words`: what it was, if the
    fields of the form do not say it."""
    request.state.audit_result = DONE
    request.state.audit_words = list(words)


def came_out(request: Request, result: str, user: str = "") -> None:
    """Say how it ended, where the answer does not tell. `user`: who signed in."""
    request.state.audit_result, request.state.audit_user = result, user


def concerns(request: Request) -> bool:
    path = request.url.path
    return request.method == ("GET" if path == CALLBACK_PATH else "POST") and path in ACTIONS


def clean(text: str) -> str:
    text = "".join(c if c.isprintable() else " " for c in text).strip()
    return text if len(text) <= VALUE_MAX else text[: VALUE_MAX - 1] + "…"


def _shown(field: str, value: str) -> str:
    if field in ("host", "site") and value == DEFAULT_HOST:
        return "the default for new sites"
    if field == "mode" and value in MODES:
        return MODES[value]
    if field == "on":
        return "on" if value else "off"
    return clean(value)


def details(action: Action, form: Mapping[str, list[str]]) -> list[str]:
    found = []
    for field in action.fields:
        values = form.get(field, [])
        if field == "on" and not values:
            values = [""]
        found += [shown for value in values if (shown := _shown(field, value))]
    return [", ".join(found)] if found else []


def result_of(request: Request, status: int, wrote: bool) -> str:
    """ "" if nothing was changed: a page that asks first, a test of nginx, or a form with what is there already. A
    refused form comes with a status."""
    path = request.url.path
    if said := getattr(request.state, "audit_result", ""):
        return said
    if wrote:  # also if a second step was refused, or the answer failed
        return DONE
    if path == CALLBACK_PATH or getattr(request.state, "audit_form", {}).get(TEST, [""])[-1:] == ["1"]:
        return ""
    if path == LOGIN_PATH and status == 403:  # no form of ours, so nobody tried a password
        return ""
    if status >= 500:
        return FAILED
    if status >= 400:
        return REFUSED
    return DONE if status >= 300 and not ACTIONS[path].policy else ""


def _who(request: Request, form: Mapping[str, list[str]]) -> str:
    session = getattr(request.state, "session", None)
    if session is not None:
        return session.account  # tells a user of the sign-in service from a local one
    if user := getattr(request.state, "audit_user", ""):
        return user
    typed = "".join(form.get("username", [])[:1])
    return typed if typed and typed in state(request).auth.names() else UNKNOWN_USER


def note(request: Request, status: int, writes: Sequence[tuple[str | None, str]]) -> None:
    """Runs in a worker thread, after the answer is made. What fails here does not touch the change. `writes`: what this
    request wrote to the protection settings, so nobody else's change is ever in its line."""
    app, path = state(request), request.url.path
    result = result_of(request, status, bool(writes))
    if not result:
        return
    form = getattr(request.state, "audit_form", {})
    action, user = ACTIONS[path], clean(_who(request, form))
    ip = str(getattr(request.state, "client_ip", "") or "")
    before = 0
    if path in SIGN_INS and result != DONE:
        before = app.store.audit_count(datetime.now(UTC) - timedelta(hours=1), ip, action.words)
        if before >= REFUSED_AN_HOUR:
            return
    words = list(getattr(request.state, "audit_words", ()))
    words += [word for old, new in writes if old is not None for word in what_changed(old, new, app.settings.tz)]
    # the words are about the protection settings, and a site or an nginx file has a name of its own
    said = details(action, form) if not words or path.startswith("/nginx") else []
    if path.startswith("/account/") and result != DONE:
        said = []  # what was refused as a name can be a password in the wrong field
    said += [clean(word) for word in words]
    if path == LOGIN_PATH and status == 429:
        said.append("too many wrong tries: locked for a while")
    if before == REFUSED_AN_HOUR - 1:
        said.append("more of them from this address are not listed for up to an hour")
    if len(said) > LINES_MAX:
        said = [*said[: LINES_MAX - 1], f"and {len(said) - LINES_MAX + 1} more"]
    # also in the log of the container, which nobody can change from these pages
    log.info("audit: %s from %s: %s, %s%s", user, ip, action.words, result, f": {'; '.join(said)}" if said else "")
    app.store.add_audit(user, ip, action.words, "\n".join(said), result)
