"""The rows of the list of sites, which the overview uses too: what nginx serves, with the rule of the policy that
decides for it."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from urllib.parse import urlencode

from ..config import Settings
from ..own_site import Place
from ..policy import DEFAULT_HOST, rule_for_host
from ..protection import Effective
from ..protection_state import SiteState
from ..proxy_hosts import ManualConfig, ProxyHost
from ..site_health import Health
from .site_form import checked

SITES_MAX = 200  # site names in one address
URL_MAX = 2000  # characters of a link that names the sites it lists


@dataclass
class Site:
    """One row: a server block of nginx (or its names with the same rule), a rule of the policy, or both."""

    name: str
    names: list[str]
    kind: str = ""  # "form": written by the UI, "file": an existing file, "": only a rule
    entry: ProxyHost | ManualConfig | None = None
    version: str = ""
    rule: str = ""  # the policy rule that decides, "" if the policy has none
    own_rule: bool = False  # not the default rule
    mode: str = ""
    exceptions: int = 0
    # (request host name, rule) -> open groups; the rule is "" if all events of the name count here
    open: dict[tuple[str, str], set[int]] = field(default_factory=dict)
    seen: set[tuple[str, str]] = field(default_factory=set)  # the same for the events in the last 24 hours
    events: int = 0  # how many those are
    blocked: int = 0
    learning: dict | None = None
    learning_error: bool = False
    does: Effective | None = None  # what happens there in the end
    own: bool = False  # this interface, which the agent never examines
    examined: SiteState | None = None
    health: Health | None = None  # whether it runs, see site_states.py
    logs: tuple[str, ...] = ()  # the names under which its answers are kept
    waf: str = ""  # whether nginx asks the agent about its requests, see ManualConfig.waf
    waf_unread: tuple[str, ...] = ()

    @property
    def open_groups(self) -> int:
        """A group with events for several names counts once."""
        return len(set().union(*self.open.values()))

    def links(self, **params: str) -> list[str]:
        """The event lists for this row: the host names counted in it, with the rule if other events of
        the name count in another row. Several if one address cannot hold all of them; the rule alone
        if there are none."""
        counted = self.open if params.get("open") else self.seen
        by_rule: dict[str, list[str]] = {}
        for site, rule in sorted(counted, key=lambda key: (key[1] != self.rule, key[1], key[0])):
            by_rule.setdefault(rule, []).append(site)
        found: list[str] = []
        for rule, sites in (by_rule or {self.rule: []}).items():
            base = "/events?" + urlencode({**params, **({"host": rule} if rule else {})})
            if not sites or (not self.kind and sites == [rule]):  # the rule says it already
                found.append(base)
                continue
            names = SITES_MAX
            for site in sites:
                part = ("" if base.endswith("?") else "&") + urlencode({"site": site})
                if names == SITES_MAX or len(found[-1]) + len(part) > URL_MAX:
                    found.append(base)
                    names = 0
                found[-1] += part
                names += 1
        return found


def rows_of(nginx: list[Site], rules) -> list[Site]:
    """The server blocks with the rule that decides for each, then the rules nginx has no block for.
    A block whose names have different rules is a row per rule, so that a mode is never shown, or
    changed, for a name it does not apply to.
    Sorted by name; the block for any other name and the default rule come last."""
    by_host = {r.host.lower(): r for r in rules}
    default = by_host.get(DEFAULT_HOST.lower())
    used, blocks = set(), []
    for site in nginx:
        split: dict[str, list[str]] = {}  # rule -> the names it decides for
        for n in site.names:
            rule = by_host.get(rule_for_host([r.host for r in rules], n).lower(), default)
            split.setdefault(rule.host if rule else "", []).append(n)
        for host, names in split.items():
            row = replace(site, name=names[0], names=names, open={}, seen=set())
            rule = by_host.get(host.lower())
            if rule is not None:
                used.add(rule.host)
                row.own_rule = rule is not default
                row.rule, row.mode, row.exceptions = rule.host, rule.mode, len(rule.exceptions)
                row.own = rule.own
            blocks.append(row)
    others = [
        Site(r.host, [r.host], rule=r.host, own_rule=r is not default, mode=r.mode, exceptions=len(r.exceptions))
        for r in rules
        if (r is default or r.host not in used) and not r.own
    ]
    own = next((r for r in rules if r.own), None)
    if own is not None and not any(row.own for row in blocks):  # one row, also with a rule for each path
        name = Place.of(own.host).name
        others.append(Site(name, [name], rule=own.host, own_rule=True, mode=own.mode, own=True))
    return sorted([*blocks, *others], key=lambda s: (not s.own, s.name == DEFAULT_HOST, s.name == "_", s.name.lower()))


def nginx_sites(files) -> list[Site]:
    """The server blocks in the files of nginx."""
    return blocks_of(files.entries(), files.manual_entries(), files.settings)


def blocks_of(entries, manual: list[ManualConfig], settings: Settings) -> list[Site]:
    sites = []
    for h, version in entries:
        waf, unread = checked(h, settings)
        sites.append(Site(h.host, [h.host], "form", h, version, waf=waf, waf_unread=tuple(unread)))
    for m in manual:
        names = m.server_names or ["_"]
        sites.append(Site(names[0], names, "file", m, m.version, waf=m.waf, waf_unread=tuple(m.waf_unread)))
    return sites
