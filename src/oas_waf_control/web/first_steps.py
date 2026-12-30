"""The first steps of a new installation, shown on the overview until they are done or closed."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlencode

from starlette.requests import Request

from ..app_state import AppState, state
from ..exception_limits import has_ended
from ..policy import PolicySnapshot
from ..protection import Effective
from ..trusted import is_trusted
from .common import ui_host

log = logging.getLogger(__name__)

STATE = "first_steps"
CLOSED = "closed"


@dataclass(frozen=True)
class Step:
    key: str
    done: bool
    title: str
    text: str
    href: str
    action: str


def _has_site(app: AppState, host: str) -> bool:
    files = app.proxy_files
    if files is None:
        return False
    names = [h.host for h, _version in files.entries()]
    names += [name for m in files.manual_entries() for name in (*m.server_names, *m.regex_names)]
    return any(name not in (host, "_") for name in names)


def close(app: AppState) -> None:
    app.store.set_state(STATE, CLOSED)


def first_steps(
    request: Request, policy: PolicySnapshot | None, effects: Sequence[Effective], seen: bool
) -> tuple[list[Step], bool]:
    """The steps, none if all are done or somebody has closed them; and whether it is known that nginx has no site.
    `seen`: a site has had requests or events."""
    app = state(request)
    if app.store.get_state(STATE) == CLOSED:
        return [], False
    try:
        has_site = seen or _has_site(app, ui_host(request))
    except Exception:  # the overview is of use without the nginx files
        log.exception("could not look for sites")
        has_site = True
    user, ip = getattr(request.state, "user", ""), str(getattr(request.state, "client_ip", ""))
    trusted = policy is not None and any(is_trusted(exc) and not has_ended(exc) for exc in policy.exceptions)
    form = app.proxy_files is not None
    steps = [
        Step(
            "password",
            app.users is None or not app.users.has_first_password(user),
            "Choose your own password",
            "You still use the one from the log of the container.",
            "/settings/users",
            "Change it",
        ),
        Step(
            "site",
            has_site,
            "Add your first site",
            "OAS WAF then checks each of its requests."
            if form
            else "Write “waf on;” into its server block in nginx. The README says more.",
            "/nginx/new" if form else "/sites",
            "Add a site" if form else "Sites",
        ),
        Step(
            "trust",
            trusted,
            "Trust the address you work from",
            f"Your own work can look like an attack. What comes from a trusted address is not blocked. You are at {ip}.",
            f"/exceptions?{urlencode({'trust': ip})}#trusted",
            "Add address",
        ),
        Step(
            "block",
            any("prevent" in (e.attacks, e.known) for e in effects),
            "Let a site block",
            "New sites are set to “Watch only”. Look at the events for some days, create exceptions for false alarms, then "
            "set the site to “Block attacks”.",
            "/sites",
            "Sites",
        ),
    ]
    if all(step.done for step in steps):
        close(app)
        return [], False
    return steps, form and not has_site
