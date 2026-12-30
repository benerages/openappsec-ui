"""Notifications: what each user chooses, and what is set once for all."""

from __future__ import annotations

import threading
import time
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ..app_state import state
from ..auth import SSO_PREFIX
from ..csrf import verify_csrf
from ..notify.prefs import (
    CHANNELS,
    LANGUAGES,
    LIFE,
    MAIL_PASSWORD,
    MAX_SITES,
    NTFY_TOKEN,
    OCCASIONS,
    STATE,
    SUMMARIES,
    Common,
    Prefs,
    Rule,
    is_time,
    webhook_of,
)
from ..notify.service import Notifier
from ..notify.targets import Refused, host_of, read_host, read_mail, read_port, read_topic, read_url
from . import notifications
from . import settings_texts as t
from .common import render, serialized
from .settings_view import saved, settings_page, when

router = APIRouter()

_LOCK = threading.Lock()  # read, change and write are one step

PAGE = "/settings/notifications"
# what belongs to a row of the page; a form without a row has all of it
SENDING = {
    "ntfy": ("ntfy",),
    "mail": ("mail_host", "mail_port", "mail_tls", "mail_user", "mail_sender"),
    "webhooks": ("webhooks",),
    "life": (),
}
OWN = {
    "to": ("topic", "mail"),
    "about": ("ticks", "through"),
    "sites": ("sites",),
    "quiet": ("quiet", "quiet_from", "quiet_to"),
    "summary": ("summary", "summary_time", "summary_day"),
    "how": ("lang", "addresses"),
}


def _notifier(request: Request) -> Notifier:
    return state(request).notifier


def _row(part: str, rows: Mapping[str, object]) -> str:
    if part and part not in rows:
        raise HTTPException(400, "There is no such form.")
    return part


def _account(request: Request) -> str:
    return request.state.session.account


def _of_this_account(request: Request, csrf: str | None, as_user: str) -> str:
    verify_csrf(request, csrf)
    if as_user != request.state.user:  # a form left open from before another sign-in
        raise HTTPException(409, t.OTHER_ACCOUNT)
    return _account(request)


@router.post("/account/notify")
@serialized(lambda: _LOCK)
def save_choice(
    request: Request,
    as_user: str = Form(""),
    lang: str = Form("en"),
    topic: str = Form("", max_length=1000),
    mail: str = Form("", max_length=1000),
    webhook: str = Form("", max_length=5000),
    webhook_remove: str = Form(""),
    tick: list[str] = Form([]),
    through: list[str] = Form([]),
    which: str = Form("all"),
    site: list[str] = Form([]),
    quiet: str = Form(""),
    quiet_from: str = Form("22:00"),
    quiet_to: str = Form("07:00"),
    summary: str = Form("off"),
    summary_time: str = Form("08:00"),
    summary_day: str = Form("0"),
    addresses: str = Form(""),
    part: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    account, notifier = _of_this_account(request, csrf, as_user), _notifier(request)
    row = _row(part, OWN)
    ticks = {o: frozenset(c for c in CHANNELS if f"{o}:{c}" in tick) for o in OCCASIONS}
    entered = Prefs(
        lang=lang if lang in LANGUAGES else "en",
        topic=topic.strip(),
        mail=mail.strip(),
        ticks=ticks,
        sites=tuple(sorted({s.lower() for s in site[:MAX_SITES] if len(s) <= 253})) if which == "chosen" else (),
        quiet=quiet == "1",
        quiet_from=quiet_from,
        quiet_to=quiet_to,
        through=frozenset(o for o in OCCASIONS if o in through),
        summary=summary if summary in SUMMARIES else "off",
        summary_time=summary_time,
        summary_day=int(summary_day) if summary_day in tuple("0123456") else 0,
        addresses=addresses == "1",
    )
    if row:  # the rest stays
        entered = replace(notifier.people.of(account), **{name: getattr(entered, name) for name in OWN[row]})
    may_choose, may_hook = row in ("", "sites"), row in ("", "to")
    try:
        if entered.topic:
            read_topic(entered.topic)
        if entered.mail:
            read_mail(entered.mail)
        address = read_url(webhook) if may_hook and webhook.strip() else ""
        if not all(is_time(t) for t in (entered.quiet_from, entered.quiet_to, entered.summary_time)):
            raise Refused(t.TIMES)
        if may_choose and which == "chosen" and not entered.sites:
            raise Refused(t.NO_SITES_CHOSEN)
    except Refused as exc:
        return _page(request, str(exc), 400, refused=row or "to", chosen=entered)
    if address or (may_hook and webhook_remove == "1"):
        notifier.secrets.set(webhook_of(account), address)
    notifier.people.save(account, entered, time.time())
    return saved(PAGE, row or "own", "notify")


@router.post("/account/notify/test")
def send_test(
    request: Request, as_user: str = Form(""), channel: str = Form(""), csrf: str | None = Form(None)
) -> Response:
    account, notifier = _of_this_account(request, csrf, as_user), _notifier(request)
    if channel not in CHANNELS:
        raise HTTPException(400, t.NO_CHANNEL)

    if channel not in notifier.ready(account, notifier.people.of(account)):
        return _page(request, t.CHANNEL_NOT_READY, 409, refused="to")
    if not notifier.test(account, channel):
        return _page(request, t.MANY_TESTS, 429, refused="to")
    return RedirectResponse(f"{PAGE}?tested=1#channels", status_code=303)


@router.get("/account/notify/state")
def channel_state(request: Request) -> Response:
    """The channels, polled while a message is on its way."""
    notifier, account = _notifier(request), _account(request)
    rows = notifications.channel_rows(notifier, account, notifier.people.of(account))
    return render(request, "_notify_channels.html", {"n_channels": rows, "t": t})


def _own(request: Request, chosen: Prefs | None) -> dict[str, Any]:
    """What this user chose. `chosen`: what was entered, if it was not stored."""
    notifier, account = _notifier(request), _account(request)
    stored = notifier.people.of(account)
    prefs = chosen or stored
    after = request.query_params.get("saved") in ("own", "about", "summary")
    return {
        "n": prefs,
        "n_stored": stored,
        "n_channels": notifications.channel_rows(notifier, account, stored),
        "n_languages": LANGUAGES,
        "n_sites": sorted({*notifications.site_names(state(request)), *prefs.sites}),
        "n_gap": notifications.summary_gap(stored) if after else "",
    }


def _page(
    request: Request,
    message: str = "",
    status_code: int = 200,
    *,
    refused: str = "",
    chosen: Prefs | None = None,
    opened: str = "",
    entered: Mapping[str, str] | None = None,
) -> Response:
    """`refused`: the row whose change was not saved; `chosen` or `entered`: what it had, without the secrets."""
    notifier = _notifier(request)
    common = notifier.common()
    people = [
        (account, account.removeprefix(SSO_PREFIX))
        for account in notifier.people.all()
        if account.startswith(SSO_PREFIX) and account != _account(request)
    ]
    return settings_page(
        request,
        "settings_notifications.html",
        "notifications",
        {
            "c": common,
            "f": _fields(common) | {"events": "", "factor": "", "senders": "", "rule_site": ""} | dict(entered or {}),
            "has_token": bool(notifier.secrets.get(NTFY_TOKEN)),
            "has_password": bool(notifier.secrets.get(MAIL_PASSWORD)),
            "ntfy_host": host_of(common.ntfy).partition("://")[2],
            "life_host": host_of(notifier.secrets.get(LIFE)),
            "life": notifier.life,
            "life_last": when(datetime.fromtimestamp(notifier.life.at, UTC), state(request).settings.tz),
            "sites": notifications.site_names(state(request)),
            "people": people,
            "way_out": notifications.way_out(),
            **_own(request, chosen),
        },
        status_code,
        refused=refused,
        message=message,
        opened=opened,
    )


def _fields(common: Common) -> dict[str, str]:
    return {
        "ntfy": common.ntfy,
        "mail_host": common.mail_host,
        "mail_port": str(common.mail_port),
        "mail_tls": common.mail_tls,
        "mail_user": common.mail_user,
        "mail_sender": common.mail_sender,
        "webhooks": "1" if common.webhooks else "",
    }


@router.get(PAGE)
def notifications_page(request: Request, tested: str = "") -> Response:
    return _page(request, opened="to" if tested == "1" else "")


# what is set once for all
@router.post(PAGE)
@serialized(lambda: _LOCK)
def save_sending(
    request: Request,
    ntfy: str = Form("", max_length=1000),
    ntfy_token: str = Form("", max_length=1000),
    ntfy_token_remove: str = Form(""),
    mail_host: str = Form("", max_length=1000),
    mail_port: str = Form("587"),
    mail_tls: str = Form("starttls"),
    mail_user: str = Form("", max_length=1000),
    mail_password: str = Form("", max_length=1000),
    mail_password_remove: str = Form(""),
    mail_sender: str = Form("", max_length=1000),
    webhooks: str = Form(""),
    life: str = Form("", max_length=5000),
    life_remove: str = Form(""),
    part: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    verify_csrf(request, csrf)
    notifier, row = _notifier(request), _row(part, SENDING)
    before, secrets = notifier.common(), notifier.secrets
    entered = {
        "ntfy": ntfy,
        "mail_host": mail_host,
        "mail_port": mail_port,
        "mail_tls": mail_tls,
        "mail_user": mail_user,
        "mail_sender": mail_sender,
        "webhooks": webhooks,
    }
    if row:  # the rest stays
        entered = _fields(before) | {name: entered[name] for name in SENDING[row]}
    ntfy, mail_host, mail_port, mail_tls, mail_user, mail_sender, webhooks = entered.values()
    token = "" if ntfy_token_remove == "1" else ntfy_token.strip() or secrets.get(NTFY_TOKEN)
    password = "" if mail_password_remove == "1" else mail_password or secrets.get(MAIL_PASSWORD)
    try:
        if ntfy.strip():
            read_url(ntfy)
            if urlsplit(ntfy.strip()).path not in ("", "/") or urlsplit(ntfy.strip()).query:
                raise Refused(t.NTFY_TOPIC)
        if not token.isascii() or not token.isprintable():
            raise Refused(t.BAD_TOKEN)
        if mail_tls not in t.MODES:
            raise Refused(t.CHOOSE_ENCRYPTION)
        if mail_host.strip() and not mail_sender.strip():
            raise Refused(t.NEEDS_SENDER)
        after = Common(
            ntfy=ntfy.strip(),
            mail_host=read_host(mail_host) if mail_host.strip() else "",
            mail_port=read_port(mail_port),
            mail_tls=mail_tls,
            mail_user=mail_user.strip(),
            mail_sender=read_mail(mail_sender) if mail_sender.strip() else "",
            webhooks=webhooks == "1",
            rule=before.rule,
            rules=before.rules,
        )
        # a stored secret belongs to the server that it was entered for; nobody can send it to another one
        if after.ntfy != before.ntfy and not ntfy_token.strip():
            token = ""
        if _mail_server(after) != _mail_server(before) and not mail_password:
            password = ""
        if password and mail_tls == "none":
            raise Refused(t.NEEDS_ENCRYPTION)
        address = read_url(life) if life.strip() else ""
    except Refused as exc:
        return _page(request, str(exc), 400, refused=row, entered=entered)
    secrets.set(NTFY_TOKEN, token)
    secrets.set(MAIL_PASSWORD, password)
    if address or life_remove == "1":
        secrets.set(LIFE, address)
    state(request).store.set_state(STATE, after.dump())
    return saved(PAGE, row or "sending")


def _mail_server(common: Common) -> tuple:
    return common.mail_host, common.mail_port, common.mail_tls, common.mail_user


@router.post(f"{PAGE}/rule")
@serialized(lambda: _LOCK)
def save_rule(
    request: Request,
    site: str = Form("", max_length=253),
    events: str = Form(""),
    factor: str = Form(""),
    senders: str = Form(""),
    csrf: str | None = Form(None),
) -> Response:
    """Without a site, the thresholds for all."""
    verify_csrf(request, csrf)
    site, common = site.strip().lower(), _notifier(request).common()
    try:
        rule = Rule.read(events, factor, senders)
        if site and site not in common.rules and len(common.rules) >= MAX_SITES:
            raise Refused(t.TOO_MANY_RULES)
    except Refused as exc:
        entered = {"rule_site": site, "events": events, "factor": factor, "senders": senders}
        return _page(request, str(exc), 400, refused="rule-site" if site else "rule", entered=entered)
    common = replace(common, rules={**common.rules, site: rule}) if site else replace(common, rule=rule)
    state(request).store.set_state(STATE, common.dump())
    return saved(PAGE, "rule-site" if site else "rule", "attack")


@router.post(f"{PAGE}/rule/remove")
@serialized(lambda: _LOCK)
def remove_rule(request: Request, site: str = Form(""), csrf: str | None = Form(None)) -> Response:
    verify_csrf(request, csrf)
    common = _notifier(request).common()
    common = replace(common, rules={s: r for s, r in common.rules.items() if s != site})
    state(request).store.set_state(STATE, common.dump())
    return saved(PAGE, "rule-site", "attack")


@router.post(f"{PAGE}/forget")
def forget_person(request: Request, account: str = Form(""), csrf: str | None = Form(None)) -> Response:
    """For users of the provider: Control does not hear when one is removed there."""
    verify_csrf(request, csrf)
    if not account.startswith(SSO_PREFIX):
        raise HTTPException(400, "Users of this interface are removed on the page Users.")
    _notifier(request).forget(account)
    return saved(PAGE, "people", "people")
