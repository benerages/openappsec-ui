"""Keeps the rule of the policy for this interface, see ../own_site.py."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from ruamel.yaml import YAMLError

from ..app_state import AppState, app_state
from ..own_site import Place, ensure, hosts_for, shares_its_host
from ..policy import UNREADABLE, PolicyConflict, PolicyInvalid, PolicyWriteError
from ..threads import in_thread
from .common import nginx_texts, policy_of
from .policy_writes import note_written, write_error

log = logging.getLogger(__name__)


def own_hosts(app: AppState) -> list[str]:
    """What the rules for this interface are for; none for an address that no site of nginx can have."""
    hosts = hosts_for(app.settings.base_url)
    if hosts and shares_its_host(nginx_texts(app), hosts[0]):
        return hosts_for(app.settings.base_url, shared=True)
    return hosts


def own_names(app: AppState) -> set[str]:
    """The names that belong to this interface alone, so not one that another program has paths of."""
    return {place.name for place in map(Place.of, own_hosts(app)) if not place.path}


def write_own_site(app: AppState, *, take_over: bool = False) -> None:
    """Write the rule if it is missing. Never raises: the Sites page says why it could not."""
    policy = policy_of(app.settings)
    try:
        if ensure(policy, own_hosts(app), take_over=take_over):
            log.info("wrote the rule of the policy that keeps the agent away from this interface")
            note_written(app)
        app.own_site_error = ""
    except PolicyConflict:  # somebody else has just written the file; the next look follows soon
        pass
    except FileNotFoundError:
        app.own_site_error = ""  # other pages say that there is no policy
    except PolicyWriteError as exc:
        app.own_site_error = write_error(exc)
    except (YAMLError, UnicodeDecodeError) as exc:  # other pages say it too
        app.own_site_error = f"{UNREADABLE}: {exc}"
    except PolicyInvalid as exc:
        app.own_site_error = str(exc)
    except Exception as exc:
        log.exception("could not write the rule of the policy for this interface")
        app.own_site_error = str(exc) or type(exc).__name__


async def keep_own_site(app: FastAPI) -> None:
    await in_thread(write_own_site, app_state(app))
