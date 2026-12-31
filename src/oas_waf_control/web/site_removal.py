"""Removing a site with what belongs to it alone in the policy. nginx goes first:
should the policy refuse then, the site is gone, its rule stays, and the page offers to try that again."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urlencode

from fastapi import Request
from fastapi.responses import RedirectResponse, Response
from ruamel.yaml.comments import CommentedMap

from .. import programs
from ..app_state import state
from ..audit import did
from ..policy import (
    HostRule,
    PolicyConflict,
    PolicyException,
    PolicyInvalid,
    PolicySnapshot,
    PolicyWriteError,
)
from ..policy_changes import exception_title
from ..site_health import stored
from ..switching import rule_removed
from ..threads import in_thread
from .begin_again import site_removed
from .common import policy_file, render_async
from .learning_texts import MAY_STILL_COUNT, removed_but
from .nginx_changes import attempt, required_files
from .policy_writes import CONFLICT, mark_written, write_error
from .site_rows import Site, nginx_sites
from .site_states import find
from .sites_view import sites_page
from .unused_rules import forget, going_with, names_gone

log = logging.getLogger(__name__)

ASK_AGAIN = "The protection settings were changed in the meantime. Nothing was removed yet: look again at what goes."


@dataclass
class Going:
    """What goes from the policy, and the names whose state is forgotten."""

    rules: list[HostRule] = field(default_factory=list)
    exceptions: list[PolicyException] = field(default_factory=list)
    names: set[str] = field(default_factory=set)
    sha256: str = ""
    unread: str = ""  # why the policy could not be read
    tz: str = ""  # of the pages

    @property
    def hosts(self) -> list[str]:
        return [rule.host for rule in self.rules]

    @property
    def titles(self) -> list[str]:
        return [exception_title(exc, self.tz) for exc in self.exceptions]


def only_of(snapshot: PolicySnapshot, rules: list[HostRule]) -> list[PolicyException]:
    hosts = {rule.host for rule in rules}
    return [exc for exc in snapshot.exceptions if exc.hosts and hosts.issuperset(exc.hosts)]


def _going_with_site(request: Request, kind: str, name: str) -> Going:
    app = state(request)
    sites = nginx_sites(required_files(request))

    def is_it(site: Site) -> bool:
        return site.kind == kind and name == (getattr(site.entry, "filename", "") if kind == "file" else site.name)

    site = next((one for one in sites if is_it(one)), None)
    if site is None:
        return Going()
    rest = [one for one in sites if one is not site]
    gone = names_gone(site, rest)
    logs = {n.lower() for n in stored(app.store) if find(sites, n) is site and find(rest, n) is None}
    going = Going(names=gone | logs, tz=app.settings.tz)
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001 - the site can go without it
        going.unread = str(exc)
        return going
    going.sha256 = snapshot.sha256
    going.rules = going_with(snapshot.rules, gone, rest)
    going.exceptions = only_of(snapshot, going.rules)
    return going


def _change(request: Request, going: Going) -> None:
    file = policy_file(request)

    def mutate(doc: CommentedMap) -> None:
        for host in going.hosts:
            rule_removed(file, host)(doc)

    file.change(going.sha256, mutate)
    mark_written(request)


async def policy_refused(request: Request, going: Going) -> tuple[int, str]:
    """Status and reason, or 0 if the rules are gone."""
    try:
        await in_thread(_change, request, going)
    except PolicyConflict:
        return 409, CONFLICT
    except PolicyInvalid as exc:
        return 400, f"Not saved: {exc}."
    except PolicyWriteError as exc:
        return 500, write_error(exc)
    return 0, ""


def forget_names(request: Request, names: set[str]) -> None:
    try:
        forget(state(request), names)
    except sqlite3.Error as exc:  # the site is gone all the same
        log.warning("could not forget the state of a removed site: %s", exc)


def forget_programs(request: Request, names: set[str]) -> None:
    """What was behind them. Only if nothing of theirs stays: otherwise there is something to ask about when they come
    back."""
    try:
        programs.forget(state(request).store, names)
    except sqlite3.Error as exc:
        log.warning("could not forget the addresses behind a removed site: %s", exc)


async def ask(
    request: Request, what: str, action: str, fields: list[tuple[str, str]], going: Going, again: bool, **more: object
) -> Response:
    return await render_async(
        request,
        "remove.html",
        {
            "what": what,
            "action": action,
            "fields": [*fields, ("sha256", going.sha256), ("confirmed", "1")],
            "going": going,
            "again": ASK_AGAIN if again else "",
            **more,
        },
        status_code=409 if again else 200,
    )


async def remove_site(
    request: Request,
    kind: str,
    name: str,
    action: str,
    fields: list[tuple[str, str]],
    change: Callable[[], Awaitable[tuple[bool, str]]],
    *,
    confirmed: bool,
    sha256: str,
) -> Response:
    """Ask, or remove. `kind`: "form", then `name` is the host, or "file"."""
    going = await in_thread(_going_with_site, request, kind, name)
    if not confirmed or going.sha256 != sha256:
        return await ask(request, name, action, fields, going, confirmed, kind=kind)
    result = await attempt(required_files(request), change(), refused="Not removed")
    if not result.ok:
        prefix = f"{name} was not removed. " if result.status >= 500 else ""
        return await sites_page(request, result.status, error=prefix + result.errors[0], nginx_output=result.output)
    did(request)
    await in_thread(forget_names, request, going.names)
    if going.rules:
        status, reason = await policy_refused(request, going)
        if status:
            return await sites_page(request, status, left_over={"name": name, "hosts": going.hosts, "why": reason})
    if going.rules and (reason := await in_thread(site_removed, request, going.rules)):
        did(request, [MAY_STILL_COUNT])
        return await sites_page(request, 500, message=removed_but(name, reason))
    if not going.unread:
        await in_thread(forget_programs, request, going.names)
    done = "removed-all" if going.rules else "removed"
    return RedirectResponse("/sites?" + urlencode({"done": done, "host": name}), status_code=303)
