"""The rule of the policy for this interface: the agent never examines it.

Its forms hold patterns, paths and addresses that look like attacks, and whoever is blocked here cannot undo it. So
Control writes a rule for its own address, and no page changes it: PolicyFile.change refuses that. The sign-in and
the list of admin addresses protect the interface.

The mode `inactive` alone is not enough: limits, countries and base rules of the default rule can have a mode of
their own, which then counts here too. So the rule names practices of its own, which are off."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable
from typing import NamedTuple
from urllib.parse import urlsplit

from ruamel.yaml.comments import CommentedMap, CommentedSeq

from . import features
from .nginx_syntax import ParseError, Statement, parse
from .policy import (
    DEFAULT_HOST,
    OWN_NAME,
    PolicyFile,
    append_key,
    delete_key,
    flow_seq,
    is_own_rule,
    rule_for_host,
    seq_append,
    seq_delete,
)
from .policy_form import Form
from .protection import Protection, ProtectionFile, effective

NAME = OWN_NAME
WHY = "OAS WAF Control itself. Never examined, so that nobody can lock themselves out"
# what this interface answers to besides "/"; needed only where other programs have paths of the same host
PATHS = (
    "/_status",
    "/account",
    "/agent",
    "/dashboard",
    "/events",
    "/exceptions",
    "/hosts",
    "/login",
    "/logout",
    "/nginx",
    "/proxy-hosts",
    "/rules",
    "/services",
    "/settings",
    "/sites",
    "/static",
    "/tuning",
)


def paths() -> tuple[str, ...]:
    return (*PATHS, "/workshop") if features.WORKSHOP else PATHS


_HOST = re.compile(r"(?:(https?)://)?(\[[^\]]*\]|[^:/]*)(?::([0-9]+))?(/.*)?")
_PORTS = {"http": "80", "https": "443"}


class Place(NamedTuple):
    """Where a rule counts. The port of https is as none: this interface has no other one unless its address says so."""

    name: str
    port: str = ""
    path: str = ""

    @classmethod
    def of(cls, host: str) -> Place:
        found = _HOST.fullmatch(host.strip())
        if found is None:
            return cls(host.lower())
        path = "" if found[4] in (None, "/") else found[4]
        port = found[3] or _PORTS.get(found[1] or "", "")
        return cls(found[2].lower().rstrip("."), "" if port == "443" else port, path)


def hosts_for(base_url: str, *, shared: bool = False) -> list[str]:
    """The rules that this address needs. None for an address without a name, which no site of nginx has. `shared`:
    other programs have paths of the same host, so only those of this interface are left out."""
    parts = urlsplit(base_url)
    name = (parts.hostname or "").lower()
    try:
        ipaddress.ip_address(name)
        return []
    except ValueError:
        if not name or name == "localhost" or name.endswith(".localhost"):
            return []
    port = parts.port
    names = [name, *([f"{name}:{port}"] if port not in (None, 80, 443) else [])]
    return [n + path for n in names for path in (paths() if shared else ("",))]


def shares_its_host(texts: Iterable[str], host: str) -> bool:
    """Whether nginx sends requests for the host to more than one program."""
    targets: set[str] = set()

    def walk(statements: Iterable[Statement]) -> None:
        for s in statements:
            if s.values[0].endswith("_pass") and len(s.values) > 1:
                targets.add(s.values[1].rstrip("/"))
            walk(s.children)

    for text in texts:
        try:
            servers = [s for s in parse(text) if s.values[0] == "server"]
        except ParseError:
            continue
        for server in servers:
            if any(c.values[0] == "server_name" and host in c.values[1:] for c in server.children):
                walk(server.children)
    return len(targets) > 1


def ensure(policy: PolicyFile, wanted: Collection[str], *, take_over: bool = False) -> bool:
    """Write the rule for this interface where it is missing and take out one for an earlier address. A rule by
    hand for the same place stays, unless `take_over`. Returns whether the file changed."""
    sha256 = policy.sha256()
    if _is_done(policy, wanted) and not take_over:
        return False
    return policy.change(sha256, lambda doc: _write(policy, doc, wanted, take_over), own_site=True) != sha256


def _is_done(policy: PolicyFile, wanted: Collection[str]) -> bool:
    rules = policy.read().rules
    if {r.host for r in rules if r.own} != set(wanted) - {r.host for r in rules if not r.own and _by_hand(r, wanted)}:
        return False
    found = ProtectionFile(policy).read()
    return all(r.mode == "inactive" and found[r.host].is_off and not r.exceptions for r in rules if r.own)


def _by_hand(rule, wanted: Collection[str]) -> bool:
    return Place.of(rule.host) in map(Place.of, wanted)


def _write(policy: PolicyFile, doc: CommentedMap, wanted: Collection[str], take_over: bool) -> None:
    form = policy.form(doc)
    policies = doc["policies"]
    rules = policies.get(form.specific_rules)
    names = {Place.of(host).name for host in wanted}
    if isinstance(rules, CommentedSeq):
        for index in range(len(rules) - 1, -1, -1):
            rule = rules[index]
            place = Place.of(str(rule.get("host") or "")) if isinstance(rule, CommentedMap) else Place("")
            theirs = take_over and place.name in names and _is_ours(place.path)
            if isinstance(rule, CommentedMap) and (is_own_rule(rule) or theirs):
                seq_delete(rules, index)
    taken = {Place.of(host) for host, _rule in policy.rule_maps(doc) if host != DEFAULT_HOST}
    missing = [host for host in wanted if Place.of(host) not in taken]
    for (top, _key), entry in (
        (form.practices, {form.web_attacks: _off(form)} | {block: _off(form) for block in form.more_of_a_practice}),
        (form.access_practices, {form.rate_limit: _off(form)}),
    ):
        _entry(doc, top, entry if missing else None)
    if not missing:
        if isinstance(rules, CommentedSeq) and not rules:
            delete_key(policies, form.specific_rules)
        return
    for host in missing:
        new = CommentedMap({"host": host, "mode": "inactive"})
        new[form.practices[1]] = flow_seq([NAME])
        new[form.access_practices[1]] = flow_seq([NAME])
        new.yaml_add_eol_comment(WHY, "host")
        rules = policies.get(form.specific_rules)
        if isinstance(rules, CommentedSeq) and len(rules):
            seq_append(rules, new)
        else:
            if form.specific_rules in policies:
                delete_key(policies, form.specific_rules)
            append_key(policies, form.specific_rules, CommentedSeq([new]))


def _off(form: Form) -> CommentedMap:
    off = CommentedMap({form.override_mode: "inactive"})
    off.fa.set_flow_style()
    return off


def _entry(doc: CommentedMap, top: str, content: dict | None) -> None:
    """Put the entry of this name into the list, or take it out."""
    entries = doc.get(top)
    if isinstance(entries, CommentedSeq):
        for index in range(len(entries) - 1, -1, -1):
            if isinstance(entries[index], dict) and entries[index].get("name") == NAME:
                seq_delete(entries, index)
    if content is None:
        if isinstance(entries, CommentedSeq) and not entries:
            delete_key(doc, top)
        return
    new = CommentedMap({"name": NAME, **content})
    if isinstance(entries, CommentedSeq) and len(entries):
        seq_append(entries, new)
    else:
        if top in doc:
            delete_key(doc, top)
        append_key(doc, top, CommentedSeq([new]))


def _is_ours(path: str) -> bool:
    return not path or any(path.startswith(p) or p.startswith(path) for p in paths())


def may_block(policy: PolicyFile, wanted: Collection[str]) -> list[str]:
    """The rules with which the agent could block this interface: by hand for its address, or, as long as it has no
    rule of its own, the one that decides instead."""
    if not wanted:
        return []
    snapshot, found = policy.read(), ProtectionFile(policy).read()
    names = {Place.of(host).name for host in wanted}
    places = {rule.host: Place.of(rule.host) for rule in snapshot.rules}
    deciding = [h for h, place in places.items() if place.name in names and _is_ours(place.path)]
    if not deciding:
        deciding = [rule_for_host(places, min(names))]
    return [r.host for r in snapshot.rules if r.host in deciding and not r.own and can_block(r.mode, found[r.host])]


def can_block(mode: str, p: Protection) -> bool:
    """Whether anything that a rule says may block a request."""

    does = effective(mode, p)
    if does.attacks != "inactive" and "prevent" in p.other_rules.values():
        return True
    return "prevent" in (does.attacks, does.known, does.limits, does.countries)
