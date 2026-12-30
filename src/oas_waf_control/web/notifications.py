"""Ties the messages of notify/ to this app: whose accounts there are, which sites, which addresses are trusted."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI

from ..app_state import AppState, app_state
from ..auth import SSO_PREFIX
from ..config import Settings
from ..db import Store
from ..notify.prefs import CHANNELS, Prefs
from ..notify.service import Notifier
from ..notify.targets import has_way_out, host_of
from ..notify.watch import Certificate
from ..oidc import EVERYBODY
from ..own_site import Place
from ..policy import DEFAULT_HOST
from ..proxy_hosts import certificate_lives
from ..traffic import site_of
from ..trusted import trusts
from .common import nginx_texts, policy_of
from .site_rows import nginx_sites
from .unused_rules import no_sites_now

NAMES = {"ntfy": "ntfy", "mail": "Mail", "webhook": "Webhook"}
ABOUT = {
    "gone": ("Protection is gone", "OAS WAF does not answer, requests are not examined, or a new policy was refused"),
    "attack": ("Larger attack", "when it begins, when it grows a lot or goes on for a day, and when it is over"),
    "own": ("Probably somebody of your own is blocked", "a trusted address, a signed-in user, or a regular visitor"),
    "site": ("A site does not answer", "for five minutes, and when it answers again"),
    "certificate": ("A certificate was not renewed", "although its time is nearly over"),
    "version": ("A new version of OAS WAF", ""),
    "summary": ("Summary", "as often as chosen below"),
}
SITES_SECONDS = 300
CERTIFICATES_SECONDS = 3600


def _kept[T](seconds: float, read: Callable[[], T]) -> Callable[[], T]:
    """Read again after so many seconds."""
    kept: list[tuple[float, T]] = []

    def get() -> T:
        now = time.monotonic()
        if not kept or now - kept[0][0] > seconds:
            kept[:] = [(now, read())]
        return kept[0][1]

    return get


def site_names(app: AppState) -> list[str]:
    """The names of the sites that are known here: from nginx, from the access logs and from the policy."""
    names: set[str] = set()
    if app.proxy_files is not None:
        names |= {name for site in nginx_sites(app.proxy_files) for name in site.names}
    try:
        names |= {site for name in os.listdir(app.settings.nginx_log_dir or "") if (site := site_of(name))}
    except OSError:  # there are none
        pass
    try:
        rules = policy_of(app.settings).read().rules
        names |= {Place.of(rule.host).name for rule in rules if rule.host != DEFAULT_HOST}
    except Exception:  # noqa: BLE001 - the pages say that the policy cannot be read
        pass
    return sorted({n.lower() for n in names if n and n != "_" and not n.startswith("~")})


def _trusted(app: AppState) -> Callable[[str], bool]:
    kept: dict[str, Any] = {"of": None, "exceptions": []}

    def trusted(address: str) -> bool:
        policy = policy_of(app.settings)
        try:
            stat = os.stat(policy.path)
            of = (stat.st_ino, stat.st_size, stat.st_mtime_ns)
            if of != kept["of"]:
                kept.update(of=of, exceptions=policy.read().exceptions)
        except Exception:  # noqa: BLE001 - what was read before still says who is trusted
            pass
        return trusts(kept["exceptions"], address)

    return trusted


def certificates_of(app: FastAPI) -> list[Certificate]:
    """Those that a file of nginx names. If not all files can be read here, all of them."""
    state = app_state(app)
    found = certificate_lives(state.settings)
    files = state.proxy_files
    if files is None or not files.extra_dir:
        return found
    texts = nginx_texts(state)
    return [c for c in found if any(f"/{c[0]}/" in text for text in texts)]


def _exists(state: AppState) -> Callable[[str], bool]:
    def exists(account: str) -> bool:
        settings: Settings = state.settings
        if account.startswith(SSO_PREFIX):
            name = account.removeprefix(SSO_PREFIX)
            named = EVERYBODY in settings.oidc_users or name in settings.oidc_users
            return bool(settings.oidc_issuer) and (named or bool(settings.oidc_groups))
        names = state.auth.names()  # none: the file cannot be read now, and nobody has been removed by that
        return state.auth.passwords and (not names or account in names)

    return exists


def make_notifier(app: FastAPI, store: Store) -> Notifier:
    state = app_state(app)
    return Notifier(
        state.settings,
        store,
        exists=_exists(state),
        accounts=lambda: state.auth.names() or None,
        sites=_kept(SITES_SECONDS, lambda: site_names(state)),
        no_sites=lambda answers: no_sites_now(state, answers),
        trusted=_trusted(state),
        newest=lambda: state.ui_updates.status(store)["newest"],
        certificates=_kept(CERTIFICATES_SECONDS, lambda: certificates_of(app)),
    )


def channel_rows(notifier: Notifier, account: str, prefs: Prefs) -> list[dict[str, Any]]:
    """What the account page says about each channel."""
    common, now = notifier.common(), time.time()
    states = notifier.outbox.channels(account, now)
    ready = notifier.ready(account, prefs, common)
    targets = channel_targets(notifier, account, prefs)
    return [
        {
            "key": channel,
            "name": NAMES[channel],
            "offered": common.offers(channel),
            "target": targets[channel],
            "ready": channel in ready,
            "state": states[channel],
        }
        for channel in CHANNELS
    ]


def channel_targets(notifier: Notifier, account: str, prefs: Prefs) -> dict[str, str]:
    return {"ntfy": prefs.topic, "mail": prefs.mail, "webhook": host_of(notifier.webhook(account))}


def summary_gap(prefs: Prefs) -> str:
    """What is missing if only half of a summary was chosen."""
    if (prefs.summary != "off") == bool(prefs.ticks["summary"]):
        return ""
    missing = "choose every day or every week" if prefs.summary == "off" else "tick a channel in its row"
    return f"No summary will come: {missing}."


def way_out() -> bool:
    return has_way_out()
