"""Changes of the policy that switch sites: what they do is worked out before they are written."""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field

from ruamel.yaml import YAMLError
from ruamel.yaml.comments import CommentedMap, CommentedSeq

from .policy import (
    DEFAULT_HOST,
    MODES,
    OWN_REFUSED,
    UNREADABLE,
    PolicyFile,
    PolicyInvalid,
    append_key,
    as_list,
    delete_key,
    is_own_rule,
    seq_delete,
)
from .protection import Effective, ProtectionFile, effective

type Mutation = Callable[[CommentedMap], object]

HOST_NAME = re.compile(r"(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*")
_SCHEMAS = ("openapi-schema-validation", "schemaValidation")


@dataclass
class Plan:
    """What a change does, by the rules of the policy. A rule that is new had what the default has."""

    before: dict[str, Effective] = field(default_factory=dict)
    after: dict[str, Effective] = field(default_factory=dict)

    def _starts(self, what: str) -> list[str]:
        return [
            host
            for host, now in self.after.items()
            if getattr(now, what) == "prevent"
            and getattr(self.before.get(host) or self.before.get(DEFAULT_HOST), what, "") != "prevent"
        ]

    @property
    def block_attacks(self) -> list[str]:
        """The rules that begin to block what the engine finds."""
        return self._starts("attacks")

    @property
    def block_known(self) -> list[str]:
        """The rules that begin to block paths that no site offers."""
        return self._starts("known")

    @property
    def known_in_detect(self) -> list[str]:
        """Of these, the ones that only report everything else."""
        return [host for host in self.block_known if self.after[host].attacks == "detect"]

    @property
    def only_report(self) -> list[str]:
        """The rules that still only report what the engine finds."""
        return [host for host, now in self.after.items() if now.attacks == "detect"]

    @property
    def stop(self) -> list[str]:
        """The rules that blocked what the engine found, and do not any more."""
        return [
            host
            for host, was in self.before.items()
            if was.attacks == "prevent" and host in self.after and self.after[host].attacks != "prevent"
        ]

    @property
    def still_block(self) -> list[str]:
        """The rules that block something although their mode does not."""
        return [
            host
            for host, now in self.after.items()
            if now.attacks != "prevent" and "prevent" in (now.known, now.limits, now.countries)
        ]


def _effects(file: PolicyFile, text: str) -> dict[str, Effective]:
    found = ProtectionFile(file).read_text(text)
    return {r.host: effective(r.mode, found[r.host]) for r in file.read_text(text).rules if not r.own}


def what_happens(file: PolicyFile, mutate: Mutation) -> Plan:
    """What a change would do. Nothing is written; PolicyInvalid if the change is refused."""
    try:
        old = file.text()
        _effects(file, old)
    except (OSError, UnicodeDecodeError, YAMLError) as exc:
        raise PolicyInvalid(f"{UNREADABLE}: {exc}") from exc
    return Plan(_effects(file, old), _effects(file, file.text_after(old, mutate)))


def modes_set(file: PolicyFile, hosts: Collection[str] | None, mode: str, nothing_blocks: bool = False) -> Mutation:
    """The rules of these hosts get this mode; a host without a rule gets one of its own. None: every rule but the one
    of this interface. `nothing_blocks`: what
    blocks by a mode of its own, as base rules and limits can, only reports then too."""
    if mode not in MODES:
        raise PolicyInvalid(f"unknown mode '{mode}'")
    if hosts is not None and not hosts:
        raise PolicyInvalid("Choose at least one site")

    def mutate(doc: CommentedMap) -> None:
        rules = dict(file.rule_maps(doc))
        every = [host for host, rule in rules.items() if not is_own_rule(rule)]
        for host in dict.fromkeys(every if hosts is None else hosts):
            rule = rules.get(host)
            if rule is None:
                if not HOST_NAME.fullmatch(host):
                    raise PolicyInvalid(f"unknown site: {host}")
                ProtectionFile(file).rule_added(host, mode)(doc)
            elif is_own_rule(rule):
                raise PolicyInvalid(OWN_REFUSED)
            elif "mode" in rule:
                rule["mode"] = mode
            else:
                append_key(rule, "mode", mode)
        if nothing_blocks:
            _report_only(file, doc)

    return mutate


def _report_only(file: PolicyFile, doc: CommentedMap) -> None:
    form = file.form(doc)

    def blocks(top: str, keys: Iterable[str]) -> Iterable[tuple[str, CommentedMap]]:
        for entry in doc.get(top) or []:
            for key in keys:
                if isinstance(entry, dict) and isinstance(entry.get(key), dict):
                    yield key, entry[key]

    everything = [
        *blocks(form.practices[0], (form.web_attacks, *_SCHEMAS)),
        *blocks(form.access_practices[0], (form.rate_limit, form.geo_filter)),
    ]
    for key, block in everything:
        if str(block.get(form.override_mode)).startswith("prevent"):
            block[form.override_mode] = "detect" if key in _SCHEMAS else form.as_the_site
        modes = block.get(form.rule_modes)
        for name in [n for n, value in modes.items() if value == "prevent"] if isinstance(modes, dict) else []:
            modes[name] = "detect"


def rule_removed(file: PolicyFile, host: str) -> Mutation:
    """The site goes back to the default. What only its rule used goes too."""

    def mutate(doc: CommentedMap) -> None:
        form = file.form(doc)
        policies = doc["policies"]
        rule = file.rule(doc, host)  # refuses an unknown one
        if host == DEFAULT_HOST or is_own_rule(rule):
            raise PolicyInvalid("this one stays")
        rules = policies.get(form.specific_rules)
        others = [other for _name, other in file.rule_maps(doc) if other is not rule]
        named = (
            form.practices,
            form.access_practices,
            form.trusted_sources,
            form.source_identifiers,
            form.log_triggers,
            ("exceptions", "exceptions"),
        )
        alone = {
            top: set(as_list(rule.get(key))) - {name for other in others for name in as_list(other.get(key))}
            for top, key in named
        }
        leftover = seq_delete(rules, next(i for i, one in enumerate(rules) if one is rule))
        if not rules:
            delete_key(policies, form.specific_rules, leftover)
        for top, names in alone.items():
            entries = doc.get(top)
            if not isinstance(entries, CommentedSeq):
                continue
            rest = ("", None)
            for index in range(len(entries) - 1, -1, -1):
                if isinstance(entries[index], dict) and str(entries[index].get("name")) in names:
                    rest = seq_delete(entries, index)
            if not entries:
                delete_key(doc, top, rest)

    return mutate
