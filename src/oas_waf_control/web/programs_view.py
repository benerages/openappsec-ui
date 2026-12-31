"""The question whether another program is behind a site now, and what belonged to the old one, see ../programs.py."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlencode

from fastapi import Request

from .. import learned, programs
from ..app_state import AppState, state
from ..policy import (
    DEFAULT_HOST,
    HostRule,
    PolicyException,
    PolicySnapshot,
    RulePlace,
    asset_of,
    name_matches,
    rule_for_host,
    rules_for_host,
)
from ..policy_changes import exception_title
from ..programs import Question
from ..protection import ProtectionFile, effective
from ..proxy_hosts import ProxyHostFiles
from ..textfiles import read_regular
from . import learning_texts as t
from .begin_again import cannot, is_shared, shared
from .common import effects, policy_file, policy_of
from .display import readable
from .learning_view import label
from .own_rule import own_names
from .site_rows import nginx_sites
from .unused_rules import is_pattern

log = logging.getLogger(__name__)

PAGE = "/learning/program"


def _places(files: ProxyHostFiles) -> dict[str, dict[str, list[str]]]:
    """Where nginx sends the requests of each site."""
    by_hand = [read_regular(files.manual_path(m.filename)) for m in files.manual_entries() if not m.is_symlink]
    texts = [text for text in by_hand if text is not None]
    shared = {name: servers for text in texts for name, servers in programs.groups(text).items()}
    found: list[Mapping[str, programs.Places]] = [
        {h.host: programs.of_site(h.host, h.upstream, h.custom_server, h.custom_location, shared)}
        for h, _version in files.entries()
    ]
    return programs.merged([*found, *(programs.of_text(text, shared) for text in texts)])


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
    """Whether OAS WAF has said that nobody came to a site and nothing was learned there, and nothing in the policy is for
    it alone, so the answer would change nothing. In doubt it is not."""
    known = learned.sites(app.store)
    if not known:
        return False
    try:
        file = policy_of(app.settings)
        snapshot, protection = file.read(), ProtectionFile(file).read()
    except Exception as exc:  # noqa: BLE001 - other pages say that the policy cannot be read
        log.debug("the policy could not be read: %s", exc)
        return False
    names = with_own_rules(app, snapshot, [name])
    assets = set(assets_of(snapshot, names))
    rules = [rule for rule in snapshot.rules if asset_of(rule.host) in assets and rule.host in protection]
    if any(protection[rule.host].sources for rule in rules):  # what these teach is told only later
        return False
    off = {asset_of(rule.host) for rule in rules if effective(rule.mode, protection[rule.host]).attacks == "inactive"}
    told = [known.get(asset) for asset in assets if asset in known or asset not in off]
    if any(site is None or _is_used(site) for site in told) or left_behind(app, snapshot, names):
        return False
    return not only_for(snapshot, names)


def _is_used(site: learned.Site) -> bool:
    return bool(site.learned or site.waiting or site.left_out or site.visitors or site.visitors_full or site.avoided)


def with_own_rules(app: AppState, snapshot: PolicySnapshot, names: Collection[str]) -> list[str]:
    """`names`, and for those that stand for many also the sites under them that have rules of their own, unless nginx
    serves these in another block."""
    if app.proxy_files is None or not any(is_pattern(name) for name in names):
        return list(names)
    try:
        served = {name.lower() for site in nginx_sites(app.proxy_files) for name in site.names}
    except OSError as exc:
        log.warning("cannot read the files of nginx: %s", exc)
        return list(names)

    def is_served_by(name: str) -> str:
        """As nginx chooses it: the name itself, then the longest with the star in front, then the others."""
        fitting = [one for one in served if name_matches(one, name)]
        return max(fitting, key=lambda one: (one == name, one.startswith(("*", ".")), len(one)), default="")

    found = {RulePlace.of(rule.host).name for rule in snapshot.rules if not rule.own and rule.host != DEFAULT_HOST}
    return [*names, *sorted(name for name in found - set(names) if is_served_by(name) in names)]


def assets_of(snapshot: PolicySnapshot, names: Collection[str]) -> list[str]:
    """What the agent learns under for these names: also the parts of a site with rules of their own."""
    rules = [rule.host for rule in snapshot.rules if not rule.own]
    found = {rule for name in names for rule in (rule_for_host(rules, name), *rules_for_host(rules, name))}
    return sorted({asset_of(rule) for rule in found})


def left_behind(app: AppState, snapshot: PolicySnapshot, names: Collection[str]) -> list[str]:
    """What was learned under rules for these names that are gone. It counts again as soon as there is such a rule."""
    there = {asset_of(rule.host) for rule in snapshot.rules}
    return sorted(
        asset
        for asset, site in learned.sites(app.store).items()
        if asset not in there and (site.learned or site.waiting) and RulePlace.of(asset).name in names
    )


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
    place: str
    old: str
    new: str
    mark: str
    why: str
    yes: str
    shared: list[str]
    also: str


def _asked(request: Request, one: Question, snapshot: PolicySnapshot | None) -> Asked:
    is_kept = cannot(request) in (t.CANNOT_OLDER, t.CANNOT_SERVICE)
    assets = []
    if snapshot is not None and not is_kept:
        assets = assets_of(snapshot, with_own_rules(state(request), snapshot, one.names))
    alone = [asset for asset in assets if not is_shared(asset)]
    return Asked(
        [t.ANY_NAME if name == "_" else name for name in one.names],
        one.names,
        one.place,
        one.old,
        one.new,
        one.mark,
        t.WHY_KEPT if is_kept else t.WHY_ANOTHER,
        t.YES if is_kept else t.YES_BEGIN,
        [shared(asset) for asset in assets if is_shared(asset)],
        t.also([label(asset) for asset in alone if RulePlace.of(asset).name not in one.names]),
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
        app = state(request)
        open_ones = [one for one in open_ones if asset in assets_of(snapshot, with_own_rules(app, snapshot, one.names))]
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
    """A rule that decides for one of the sites, or for a path of it."""

    label: str
    rule: str
    shared: str  # what to do instead of changing it, if it is not for this site alone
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
    rules = {rule.host: rule for rule in snapshot.rules if not rule.own}
    names = with_own_rules(state(request), snapshot, names)

    def part(name: str, host: str) -> Part:
        rule: HostRule | None = rules.get(host)
        place = RulePlace.of(host)
        is_default = host == DEFAULT_HOST
        said = "" if not is_default and place.name == name else t.has_settings_of(label(host), is_default)
        where = "" if is_default else f"{f':{place.port}' if place.port else ''}{place.path}"
        decides = does.get(host)
        addresses = protection[host].sources if host in protection else []
        mode = "detect" if rule is not None and rule.mode == "prevent" else "detect-learn"
        return Part(name + where, host, said, decides.attacks if decides else "", addresses, mode)

    parts = [
        part(t.ANY_NAME if name == "_" else name, host)
        for name in names
        for host in dict.fromkeys([rule_for_host(rules, name), *rules_for_host(rules, name)])
    ]
    tz = state(request).settings.tz
    own = [Exempt(exc.name, exception_title(exc, tz), exc.comment) for exc in only_for(snapshot, names)]
    return Belongings(list(names), assets_of(snapshot, names), own, parts, snapshot.sha256)
