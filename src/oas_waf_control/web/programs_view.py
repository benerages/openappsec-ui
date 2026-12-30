"""The question whether another program is behind a site now, and what belonged to the old one, see ../programs.py."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Collection
from dataclasses import dataclass, field
from urllib.parse import urlencode

from fastapi import Request

from .. import learned, programs
from ..app_state import AppState, state
from ..policy import (
    DEFAULT_HOST,
    PolicyException,
    PolicySnapshot,
    RulePlace,
    asset_of,
    rule_for_host,
    rules_for_host,
)
from ..policy_changes import exception_title
from ..programs import Question
from ..protection import ProtectionFile
from ..proxy_hosts import ProxyHostFiles
from ..textfiles import read_regular
from . import learning_texts as t
from .begin_again import cannot, is_shared, shared
from .common import effects, policy_file, policy_of
from .display import readable
from .own_rule import own_names

log = logging.getLogger(__name__)

PAGE = "/learning/program"


def _places(files: ProxyHostFiles) -> dict[str, dict[str, list[str]]]:
    """Where nginx sends the requests of each site."""
    found: list[dict[str, dict[str, list[str]]]] = [{h.host: {"/": [h.upstream]}} for h, _version in files.entries()]
    for item in files.manual_entries():
        text = None if item.is_symlink else read_regular(files.manual_path(item.filename))
        if text is not None:
            found.append(programs.of_text(text))
    return programs.merged(found)


def look(app: AppState) -> None:
    """Note where nginx sends the requests now, and what to ask about it. Never raises: it is beside the point of the
    pages that call it."""
    if app.proxy_files is None:
        return
    try:
        own = own_names(app)
        places = {name: where for name, where in _places(app.proxy_files).items() if name not in own}
        asked = programs.look(app.store, places)
        if asked and (idle := {name for name in asked if _is_idle(app, name)}):
            programs.settle(app.store, idle)
    except (OSError, sqlite3.Error) as exc:
        log.warning("could not compare the addresses behind the sites: %s", exc)


def _is_idle(app: AppState, name: str) -> bool:
    """Whether nothing was learned about a site and nothing in the policy is for it alone, so the answer would change
    nothing."""
    known = learned.sites(app.store)
    if not known:
        return False
    try:
        snapshot = policy_of(app.settings).read()
    except Exception as exc:  # noqa: BLE001 - other pages say that the policy cannot be read
        log.debug("the policy could not be read: %s", exc)
        return False
    told = [known[asset] for asset in assets_of(snapshot, [name]) if asset in known]
    return not any(site.learned or site.waiting for site in told) and not only_for(snapshot, [name])


def assets_of(snapshot: PolicySnapshot, names: Collection[str]) -> list[str]:
    """What the agent learns under for these names: also the parts of a site with rules of their own."""
    rules = [rule.host for rule in snapshot.rules if not rule.own]
    found = {rule for name in names for rule in (rule_for_host(rules, name), *rules_for_host(rules, name))}
    return sorted({asset_of(rule) for rule in found})


def only_for(snapshot: PolicySnapshot, names: Collection[str]) -> list[PolicyException]:
    """The exceptions that count at these sites and nowhere else."""
    found = []
    for exc in snapshot.exceptions:
        hosts = {readable(pattern).lower() for pattern in exc.conditions.get("hostName", ())}
        rules = {RulePlace.of(host).name for host in exc.hosts}
        if (rules and rules <= set(names)) or (rules and hosts and hosts <= set(names)):
            found.append(exc)
    return found


@dataclass(frozen=True)
class Asked:
    names: list[str]  # as they are shown
    hosts: tuple[str, ...]
    old: str
    new: str
    mark: str
    why: str
    yes: str
    shared: list[str]


def _asked(request: Request, one: Question, snapshot: PolicySnapshot | None) -> Asked:
    is_kept = cannot(request) in (t.CANNOT_OLDER, t.CANNOT_SERVICE)
    assets = assets_of(snapshot, one.names) if snapshot is not None and not is_kept else []
    return Asked(
        [t.ANY_NAME if name == "_" else name for name in one.names],
        one.names,
        one.old,
        one.new,
        one.mark,
        t.WHY_KEPT if is_kept else t.WHY_ANOTHER,
        t.YES if is_kept else t.YES_BEGIN,
        [shared(asset) for asset in assets if is_shared(asset)],
    )


def questions(request: Request, asset: str = "") -> list[Asked]:
    """What nobody has answered yet, for all sites or for what is learned under `asset`."""
    try:
        open_ones = programs.questions(state(request).store)
    except sqlite3.Error as exc:
        log.warning("could not read the questions about the sites: %s", exc)
        return []
    if not open_ones:
        return []
    try:
        snapshot = policy_file(request).read()
    except Exception as exc:  # noqa: BLE001 - the pages say that the policy cannot be read
        log.debug("the policy could not be read: %s", exc)
        snapshot = None
    if asset and snapshot is not None:
        open_ones = [one for one in open_ones if asset in assets_of(snapshot, one.names)]
    return [_asked(request, one, snapshot) for one in open_ones]


def page_url(names: Collection[str], **more: str) -> str:
    return f"{PAGE}?" + urlencode([*(("host", name) for name in names), *more.items()])


@dataclass(frozen=True)
class Exempt:
    name: str
    title: str
    comment: str


@dataclass(frozen=True)
class Part:
    """A rule that decides for one of the sites."""

    label: str
    rule: str  # "" for the default, which is not for this site alone
    attacks: str
    addresses: list[str] = field(default_factory=list)
    mode: str = ""


@dataclass(frozen=True)
class Belongings:
    names: list[str]
    assets: list[str]
    exceptions: list[Exempt]
    parts: list[Part]
    sha256: str


def belongings(request: Request, names: Collection[str]) -> Belongings:
    """What was made for these sites, so for the old program."""
    file = policy_file(request)
    snapshot = file.read()
    does = effects(request, snapshot.rules)
    protection = ProtectionFile(file).read()
    rules = [rule for rule in snapshot.rules if not rule.own]
    parts = []
    for name in names:
        host = rule_for_host([rule.host for rule in rules], name)
        is_its_own = host != DEFAULT_HOST and RulePlace.of(host).name == name
        decides = does.get(host)
        addresses = protection[host].sources if host in protection else []
        mode = "detect" if next((r.mode for r in rules if r.host == host), "") == "prevent" else "detect-learn"
        parts.append(Part(name, host if is_its_own else "", decides.attacks if decides else "", addresses, mode))
    own = [Exempt(exc.name, exception_title(exc), exc.comment) for exc in only_for(snapshot, names)]
    return Belongings(list(names), assets_of(snapshot, names), own, parts, snapshot.sha256)
