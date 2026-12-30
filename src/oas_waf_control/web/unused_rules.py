"""Rules of the policy whose site is gone from nginx: which these are, and what is kept about a site that was removed."""

from __future__ import annotations

import logging
import time
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import replace

from ..app_state import AppState
from ..db import Store
from ..notify.prefs import CHANGES, STATE, common_of
from ..policy import DEFAULT_HOST, HostRule, RulePlace, name_matches
from ..proxy_hosts import covers_host_config
from ..site_asker import forget_check_paths
from ..site_health import FORGOTTEN, PREFIX, Answers
from .common import policy_of
from .overview_hidden import show_again
from .site_rows import Site, nginx_sites

log = logging.getLogger(__name__)

REMOVED = "removed:"  # of the keys in the table "state", one for each removed site, with the time
# So long a line in the log of a removed site can be one of before, such as that of a connection that stayed open.
# After that, another nginx writes it.
LATE = 24 * 3600


def _names(sites: Iterable[Site]) -> set[str]:
    return {name.lower() for site in sites for name in site.names if name != "_"}


def is_pattern(name: str) -> bool:
    return "*" in name or name.startswith(".")


def fits(rule: str, sites: Sequence[Site]) -> bool:
    """Whether nginx serves a name that the rule can be about: the whole site, a part of it, or one of a pattern."""
    name = RulePlace.of(rule).name
    if name == "*":
        return bool(sites)
    if any(name_matches(name, one) or name_matches(one, name) for one in _names(sites)):
        return True
    patterns = [raw for site in sites for raw in getattr(site.entry, "regex_names", ())]
    return bool(patterns) and covers_host_config("server_name " + " ".join(patterns) + ";\n", name)


def without_site(rules: Iterable[HostRule], sites: Sequence[Site]) -> list[HostRule]:
    """None as long as nginx has no site at all here: then nothing is known about them."""
    if not sites:
        return []
    return [r for r in rules if r.host != DEFAULT_HOST and not r.own and not fits(r.host, sites)]


def going_with(rules: Iterable[HostRule], gone: Collection[str], rest: Sequence[Site]) -> list[HostRule]:
    """The rules that a site takes along. `gone`: its names that no other server block serves; `rest`: the other blocks.
    A rule for a pattern stays while it fits one of them."""
    found = []
    for rule in rules:
        name = RulePlace.of(rule.host).name
        if rule.host == DEFAULT_HOST or rule.own or name not in gone:
            continue
        if not is_pattern(name) or not any(name_matches(name, one) for one in _names(rest)):
            found.append(rule)
    return found


def names_gone(site: Site, rest: Sequence[Site]) -> set[str]:
    """Its names that no other block serves, by a pattern neither: the rule of such a name still decides there."""
    names = _names([site]) - _names(rest)
    return {name for name in names if is_pattern(name) or not fits(name, rest)}


def no_sites(
    store: Store, rules: Iterable[HostRule], sites: Sequence[Site], answers: Mapping[str, Answers]
) -> set[str]:
    """Names in the logs that are no sites, in lower case: they have only a rule, or they were removed here."""
    found = {RulePlace.of(rule.host).name for rule in without_site(rules, sites)}
    last = {name.lower(): a.line for name, a in answers.items()}
    for key, at in store.states(REMOVED).items():
        name = key.removeprefix(REMOVED)
        if at.isdecimal() and last.get(name, 0) <= int(at) + LATE:
            found.add(name)
    served = _names(sites)
    return {name for name in found if not any(name_matches(one, name) for one in served)}


def no_sites_now(app: AppState, answers: Mapping[str, Answers]) -> set[str]:
    """The same for the background. Without a word about them, everything is a site."""
    if app.proxy_files is None:
        return set()
    try:
        sites = nginx_sites(app.proxy_files)
    except OSError as exc:
        log.warning("cannot read the files of nginx: %s", exc)
        return set()
    try:
        rules = policy_of(app.settings).read().rules
    except Exception as exc:  # noqa: BLE001 - the pages say that the policy cannot be read
        log.debug("the policy could not be read: %s", exc)
        rules = []
    return no_sites(app.store, rules, sites, answers)


def forget(app: AppState, names: Collection[str]) -> None:
    """The state of these sites goes, and the thresholds that they had for notifications. A word stays in its place, so that nothing is taken from the old lines of
    the log again."""
    names = {name.lower() for name in names}
    if not names:
        return
    store = app.store
    now = str(int(time.time()))
    forget_check_paths(store, names)
    with store.answers_lock:
        kept = [key for key in store.states(PREFIX) if key.removeprefix(PREFIX).lower() in names]
        store.forget_sites(
            names,
            {key: FORGOTTEN for key in [*kept, *(PREFIX + name for name in names)]}
            | {REMOVED + name: now for name in names},
        )
    with CHANGES:
        common = common_of(store)
        rules = {site: rule for site, rule in common.rules.items() if site.lower() not in names}
        if len(rules) != len(common.rules):
            store.set_state(STATE, replace(common, rules=rules).dump())
    show_again(store, names)
    app.site_asker.look_again()
