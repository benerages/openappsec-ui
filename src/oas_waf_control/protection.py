"""What protects a site besides its mode: base rules, the confidence that blocks, how much of a long text is
examined, limits for requests, countries and the sources that teach the agent. In the policy, a site names entries for these, and several sites can name
the same one. A change here is for one site: what others use too is copied for it first."""

from __future__ import annotations

import copy
import ipaddress
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarstring import DoubleQuotedScalarString

from .exception_builder import COUNTRIES
from .policy import (
    DEFAULT_HOST,
    MODES,
    PolicyFile,
    PolicyInvalid,
    append_key,
    as_list,
    delete_key,
    flow_seq,
    seq_append,
    sha256_of,
)
from .policy_form import V2, Form

SITE = ""  # as the mode of the site, or as the agent does without an entry
RULE_MODES = {SITE: "As the site", "prevent": "Block", "detect": "Watch only", "inactive": "Off"}
CONFIDENCES = {
    "critical": "Certain: only what is clearly an attack",
    "high": "Likely: also what very probably is one",
    "medium": "Possible: also what only looks like one",
}
CONFIDENCE = "critical"  # without an entry
BLOCK_MODES = {SITE: "As the site", "prevent": "Block", "detect": "Watch only", "inactive": "Off"}
# how much of a text is examined, in KiB, and what happens to a longer one
TEXTS_KB, TEXTS_LEAST, TEXTS_MOST = 2048, 64, 16384  # without an entry, and what the agent takes
TEXTS_CHOICES = (2048, 4096, 8192, 16384)
# the memory in MiB that the container of the agent needs for the long ones: 896 and 24 times the length
TEXTS_MEMORY = {8192: 1088, 16384: 1280}
LONG_TEXTS = "files"  # without an entry
LONG_TEXT_CHOICES = {LONG_TEXTS: "Block it", "check-start": "Check only the start and let it pass"}
LONG_FILES_TOO = {"block": "Block it, also pictures, videos and other files"}  # offered only where the file says so
UNITS = ("minute", "second")
COUNTS = {"requests": "requests", "failed-auth": "failed logins"}
MAX_LIMITS = 100
MAX_SOURCES = 100
MIN_SOURCES = 3  # without an entry
_SITE_WORDS = ("", "as-top-level", "inherited")
_URI = re.compile(r"/[^\s?#\x00-\x1f]*")


@dataclass
class Limit:
    uri: str
    limit: int | str  # a text as it was entered, until it is checked
    unit: str = "minute"
    count: str = "requests"
    comment: str = ""
    place: int | None = field(default=None, compare=False)  # in the list of the file; None for a new one
    also: str = field(default="", compare=False)  # what the file says besides, to tell two for one path apart


@dataclass
class Protection:
    """What counts for a rule of the policy."""

    host: str
    inherited: frozenset[str] = frozenset()  # what comes from the default rule: "rules", "access", "sources"
    base: str = SITE
    other_rules: dict[str, str] = field(default_factory=dict)  # further entries of rule-modes: groups and single rules
    confidence: str = CONFIDENCE
    texts_kb: int | str = TEXTS_KB  # a text as it was entered, until it is checked
    long_texts: str = LONG_TEXTS
    web_mode: str = SITE  # of the practice; other than SITE, it counts in place of the mode of the site
    limits_mode: str = SITE
    limits: list[Limit] = field(default_factory=list)
    countries_mode: str = SITE
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    has_countries: bool = False
    sources: list[str] = field(default_factory=list)
    min_sources: int | str = MIN_SOURCES

    @property
    def is_off(self) -> bool:
        """Whether neither the engine, nor rules, limits and countries do anything, whatever the mode."""
        return self.web_mode == "inactive" and not self.limits and not self.has_countries


@dataclass(frozen=True)
class Effective:
    """What really happens at a site: "prevent" (blocked), "detect" (reported only), "inactive" (not looked for), or
    "" for limits and countries that are not set."""

    attacks: str
    known: str  # the base rules: paths that no site offers
    limits: str = ""
    countries: str = ""
    limit_count: int = 0
    single_rules: int = 0  # rules and groups of rules for which the policy says something else


def effective(mode: str, p: Protection) -> Effective:
    site = mode.removesuffix("-learn") or "detect"
    attacks = p.web_mode or site
    return Effective(
        attacks,
        "inactive" if attacks == "inactive" else p.base or attacks,
        (p.limits_mode or site) if p.limits else "",
        (p.countries_mode or site) if p.has_countries else "",
        len(p.limits),
        len(p.other_rules),
    )


def _mode(block: Any, form: Form, entry: Any) -> str:
    """The mode of a block, or without one that of the practice or entry around it."""
    words = [str(block.get(form.override_mode) or "")] if isinstance(block, dict) else []
    if form.practice_mode and isinstance(entry, dict):
        words.append(str(entry.get(form.practice_mode) or ""))
    return next((word.removesuffix("-learn") for word in words if word not in _SITE_WORDS), SITE)


def _block(entry: Any, key: str) -> dict[str, Any]:
    found = entry.get(key) if isinstance(entry, dict) else None
    return found if isinstance(found, dict) else {}


def _named(doc: CommentedMap, top: str, name: str) -> CommentedMap | None:
    return next((e for e in doc.get(top) or [] if isinstance(e, CommentedMap) and str(e.get("name")) == name), None)


def _whole(value: Any, least: int = 1) -> int:
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"not a whole number: {value}") from None
    if not least <= number <= 1_000_000_000:
        raise ValueError(f"not a number from {least} on: {value}")
    return number


def _texts_kb(value: Any) -> int:
    """What the agent refuses counts as no entry: it says so itself."""
    is_known = isinstance(value, int) and TEXTS_LEAST <= value <= TEXTS_MOST
    return int(value) if is_known else TEXTS_KB


def size(kb: int) -> str:
    return f"{kb // 1024} MiB" if kb % 1024 == 0 else f"{kb} KiB"


def longer_texts(kb: int) -> int | None:
    """The next choice for a site that needs longer texts than these, if there is one."""
    return next((one for one in TEXTS_CHOICES if one > kb), None)


_KNOWN: dict[str, tuple[str, dict[str, Protection]]] = {}  # the last content read of each file
_KNOWN_GUARD = threading.Lock()


class ProtectionFile:
    """Reads and changes these parts of a policy file, with the checks and backups of PolicyFile."""

    def __init__(self, policy: PolicyFile) -> None:
        self.policy = policy

    # --- reading -------------------------------------------------------------------------
    def read(self) -> dict[str, Protection]:
        """Rule -> its protection. Parsed again only when the file has changed."""
        text = self.policy.text()  # once: what is kept has to be about this very content
        sha = sha256_of(text)
        with _KNOWN_GUARD:
            known = _KNOWN.get(self.policy.path)
        if known is None or known[0] != sha:
            known = sha, self.read_text(text)
            with _KNOWN_GUARD:
                _KNOWN[self.policy.path] = known
        return copy.deepcopy(known[1])

    def read_text(self, text: str) -> dict[str, Protection]:
        """The same for a text that is not the file, such as a copy of it."""
        doc = self.policy.load_document(text)
        form = self.policy.form(doc)
        return {host: self._read(doc, form, host) for host, _rule in self.policy.rule_maps(doc)}

    def _entry(self, doc: CommentedMap, host: str, names: tuple[str, str]) -> tuple[CommentedMap | None, bool]:
        """The entry that counts for a rule, and whether the rule itself names it. The first name counts, and
        without one that of the default rule."""
        rules = dict(self.policy.rule_maps(doc))
        for rule in (rules.get(host), rules.get(DEFAULT_HOST)):
            if rule is not None and (found := as_list(rule.get(names[1]))):
                return _named(doc, names[0], found[0]), rule is rules.get(host)
        return None, False

    def _read(self, doc: CommentedMap, form: Form, host: str) -> Protection:
        practice, own = self._entry(doc, host, form.practices)
        web = _block(practice, form.web_attacks)
        modes = {str(k): str(v) for k, v in _block(web, form.rule_modes).items()}
        access, own_access = self._entry(doc, host, form.access_practices)
        rate, geo = _block(access, form.rate_limit), _block(access, form.geo_filter)
        named, own_trusted = self._entry(doc, host, form.trusted_sources)
        trusted: Mapping[str, Any] = named or {}
        limits = []
        for place, one in enumerate(rate.get("rules") or []):
            if isinstance(one, dict):
                try:
                    limits.append(replace(_limit(one), place=place))
                except ValueError:  # the agent refuses it and says so
                    continue
        minimum = str(trusted.get("minNumOfSources") or MIN_SOURCES)
        return Protection(
            host,
            inherited=frozenset(
                name
                for name, entry, is_own in (
                    ("rules", practice, own),
                    ("access", access, own_access),
                    ("sources", named, own_trusted),
                )
                if entry is not None and not is_own
            ),
            base=modes.pop("base", SITE),
            other_rules=modes,
            confidence=str(web.get(form.minimum_confidence) or CONFIDENCE),
            texts_kb=_texts_kb(web.get(form.inspection_limit)),
            long_texts=str(web.get(form.large_body) or LONG_TEXTS),
            web_mode=_mode(web, form, practice),
            limits_mode=_mode(rate, form, access),
            limits=limits,
            countries_mode=_mode(geo, form, access),
            allow=as_list(geo.get("allow")),
            deny=as_list(geo.get("deny")),
            has_countries=bool(geo),
            sources=as_list(trusted.get("sourcesIdentifiers")),
            min_sources=int(minimum) if minimum.isdigit() else MIN_SOURCES,
        )

    # --- changing ------------------------------------------------------------------------
    def change(self, new: Protection, sections: Sequence[str], sha256: str) -> str:
        """Write these sections of `new` for its rule: "rules", "texts", "limits", "countries", "sources".
        Raises ValueError for a value that the agent would refuse."""
        return self.policy.change(sha256, self.changed(new, sections))

    def changed(self, new: Protection, sections: Sequence[str]) -> Callable[[CommentedMap], None]:
        known = self.read().get(new.host)
        new = checked(new, known.sources if known else ())
        steps: dict[str, Callable[[CommentedMap, Form, Protection], None]] = {
            "rules": self._write_rules,
            "texts": self._write_texts,
            "limits": self._write_limits,
            "countries": self._write_countries,
            "sources": self._write_sources,
        }

        def mutate(doc: CommentedMap) -> None:
            form = self.policy.form(doc)
            self.policy.rule(doc, new.host)  # refuses an unknown one
            for section in sections:
                steps[section](doc, form, new)

        return mutate

    def _own(
        self, doc: CommentedMap, form: Form, host: str, names: tuple[str, str], empty: Mapping[str, Any]
    ) -> CommentedMap:
        """The entry of the rule, for a change that is for this rule alone: a copy if another rule uses it too, and
        `empty` if there is none yet."""
        top, key = names
        rules = self.policy.rule_maps(doc)
        rule = self.policy.rule(doc, host)
        entry, own = self._entry(doc, host, names)
        used = [
            name
            for name, other in rules
            if other is not rule and entry and as_list(other.get(key))[:1] == [str(entry["name"])]
        ]
        if entry is not None and own and not used and not _is_shared(entry):
            return entry
        taken = {str(e.get("name")) for e in doc.get(top) or [] if isinstance(e, dict)}
        new = _plain(entry) if entry is not None else _plain(empty)
        new.pop("name", None)
        new.insert(0, "name", _free_name(str(entry["name"]) if entry else "ui", host, taken))
        entries = doc.get(top)
        if isinstance(entries, CommentedSeq):
            seq_append(entries, new)
        else:
            if top in doc:
                delete_key(doc, top)
            append_key(doc, top, CommentedSeq([new]))
        refs = rule.get(key)
        if names in (form.trusted_sources, form.source_identifiers):
            value: Any = new["name"]
        else:  # only the first one counts, and the others keep their place behind it
            value = flow_seq([new["name"], *as_list(refs)[1:]])
        if key in rule:
            rule[key] = value
        else:
            append_key(rule, key, value)
        return new

    def _write_rules(self, doc: CommentedMap, form: Form, new: Protection) -> None:
        old = self._read(doc, form, new.host)
        if (old.base, old.confidence) == (new.base, new.confidence):
            return
        web = self._web_attacks(doc, form, new.host)
        if new.confidence != old.confidence:
            _set(web, form.minimum_confidence, new.confidence)
        if new.base != old.base:
            modes = _child(web, form.rule_modes)
            if new.base != SITE:
                _set(modes, "base", new.base)
            elif "base" in modes:
                delete_key(modes, "base")
            if not modes:
                delete_key(web, form.rule_modes)

    def _write_texts(self, doc: CommentedMap, form: Form, new: Protection) -> None:
        old = self._read(doc, form, new.host)
        if (old.texts_kb, old.long_texts) == (new.texts_kb, new.long_texts):
            return
        web = self._web_attacks(doc, form, new.host)
        if new.texts_kb != old.texts_kb:
            _set(web, form.inspection_limit, new.texts_kb)
        if new.long_texts != old.long_texts:
            _set(web, form.large_body, new.long_texts)

    def _web_attacks(self, doc: CommentedMap, form: Form, host: str) -> CommentedMap:
        """The settings of the engine for this rule alone."""
        empty = {form.web_attacks: {form.override_mode: form.as_the_site}}
        empty |= {block: {form.override_mode: "inactive"} for block in form.more_of_a_practice}
        web = _child(self._own(doc, form, host, form.practices, empty), form.web_attacks)
        if form is V2 and form.override_mode not in web:
            web[form.override_mode] = form.as_the_site
        return web

    def _write_limits(self, doc: CommentedMap, form: Form, new: Protection) -> None:
        old = self._read(doc, form, new.host)
        if (old.limits, old.limits_mode) == (new.limits, new.limits_mode) or not (old.limits or new.limits):
            return
        rate = self._access_block(doc, form, new.host, form.rate_limit)
        if not new.limits:  # the entry may still have countries, and one of the default rule must not come back
            for key in [key for key in rate if key != form.override_mode]:
                delete_key(rate, key)
            _set(rate, form.override_mode, "inactive")
            return
        _set(rate, form.override_mode, new.limits_mode or form.as_the_site)
        listed = list(rate.get("rules") or [])
        before = [one for one in listed if isinstance(one, dict)]
        kept = {limit.place for limit in new.limits}
        left = [one for place, one in enumerate(listed) if isinstance(one, dict) and place not in kept]
        rules = CommentedSeq()
        for limit in new.limits:
            same = listed[limit.place] if limit.place is not None and limit.place < len(listed) else None
            if not isinstance(same, dict):  # a new one, or a change of one that is not there any more
                same = next((one for one in left if _is_same(one, limit)), None)
                left = [one for one in left if one is not same]
            rules.append(_limit_map(limit, same))
        if [dict(one) for one in before] != [dict(one) for one in rules]:
            rate["rules"] = rules

    def _write_countries(self, doc: CommentedMap, form: Form, new: Protection) -> None:
        old = self._read(doc, form, new.host)
        said = (new.countries_mode, new.allow, new.deny)
        if (old.countries_mode, old.allow, old.deny) == said or not (old.has_countries or new.allow or new.deny):
            return
        if not new.allow and not new.deny:
            access = self._own(doc, form, new.host, form.access_practices, _no_limits(form))
            delete_key(access, form.geo_filter)
            if form.rate_limit not in access:  # an entry with nothing in it says nothing about the default one
                append_key(access, form.rate_limit, _plain(_no_limits(form)[form.rate_limit]))
            return
        geo = self._access_block(doc, form, new.host, form.geo_filter)
        _set(geo, form.override_mode, new.countries_mode or form.as_the_site)
        for key, codes in (("allow", new.allow), ("deny", new.deny)):
            if codes:
                if as_list(geo.get(key)) != codes:
                    _set(geo, key, flow_seq(codes))
            elif key in geo:  # without a value the agent would refuse it
                delete_key(geo, key)

    def _access_block(self, doc: CommentedMap, form: Form, host: str, key: str) -> CommentedMap:
        access = self._own(doc, form, host, form.access_practices, _no_limits(form))
        return _child(access, key)

    def _write_sources(self, doc: CommentedMap, form: Form, new: Protection) -> None:
        old = self._read(doc, form, new.host)
        if (old.sources, old.min_sources) == (new.sources, new.min_sources) or not (old.sources or new.sources):
            return
        rule = self.policy.rule(doc, new.host)
        top, key = form.trusted_sources
        if not new.sources and new.host != DEFAULT_HOST and self._read(doc, form, DEFAULT_HOST).sources:
            # without an entry of its own the site would take those of the default rule
            _set(self._own(doc, form, new.host, form.trusted_sources, {}), "sourcesIdentifiers", flow_seq([]))
            return
        if not new.sources:
            name = as_list(rule[key])[:1]
            delete_key(rule, key)
            if not any(as_list(other.get(key))[:1] == name for _host, other in self.policy.rule_maps(doc)):
                entries = doc.get(top)
                if isinstance(entries, CommentedSeq):
                    left = [e for e in entries if not (isinstance(e, dict) and [str(e.get("name"))] == name)]
                    if left:
                        doc[top] = CommentedSeq(left)
                    else:
                        delete_key(doc, top)
            return
        entry = self._own(doc, form, new.host, form.trusted_sources, {})
        _set(entry, "minNumOfSources", new.min_sources)
        _set(entry, "sourcesIdentifiers", flow_seq(new.sources))
        # without an entry that says who the sender is, the agent trusts nobody
        if self._entry(doc, new.host, form.source_identifiers)[0] is None:
            sender = {form.identifiers: [{form.identifier: "sourceip"}]}
            self._own(doc, form, new.host, form.source_identifiers, sender)

    def add_rule(self, host: str, sha256: str, mode: str = "") -> str:
        """A rule of its own for a site that the default rule decides for, with the same mode unless another one is
        given. Everything else stays the one of the default rule."""
        return self.policy.change(sha256, self.rule_added(host, mode))

    def rule_added(self, host: str, mode: str = "") -> Callable[[CommentedMap], None]:
        if mode and mode not in MODES:
            raise PolicyInvalid(f"unknown mode '{mode}'")

        def mutate(doc: CommentedMap) -> None:
            form = self.policy.form(doc)
            rules = dict(self.policy.rule_maps(doc))
            if any(name.strip().lower() == host.lower() for name in rules):
                raise PolicyInvalid(f"{host} has a rule already")
            default = rules.get(DEFAULT_HOST)
            same = str(default.get("mode") or "") if default is not None else ""
            new = CommentedMap({"host": host, "mode": mode or same or "detect-learn"})
            for key in form.lists_of_a_rule:
                new[key] = flow_seq([])
            policies = doc["policies"]
            rules_list = policies.get(form.specific_rules)
            if isinstance(rules_list, CommentedSeq) and len(rules_list):
                seq_append(rules_list, new)
            else:
                if form.specific_rules in policies:
                    delete_key(policies, form.specific_rules)
                append_key(policies, form.specific_rules, CommentedSeq([new]))

        return mutate


def _no_limits(form: Form) -> dict[str, Any]:
    return {form.rate_limit: {form.override_mode: "inactive"}}


def _child(entry: CommentedMap, key: str) -> CommentedMap:
    """The mapping behind a key, made if it is not there. One that others share through an alias is copied."""
    found = entry.get(key)
    if isinstance(found, CommentedMap) and not _is_shared(found) and key not in _merged_keys(entry):
        return found
    new = _plain(found) if isinstance(found, dict) else CommentedMap()
    if key in entry:
        entry[key] = new
    else:
        append_key(entry, key, new)
    return new


def _is_shared(mapping: CommentedMap) -> bool:
    """Whether another place may use it (an anchor), or it takes values over from one (<<)."""
    return mapping.anchor.value is not None or bool(mapping.merge)


def _merged_keys(entry: CommentedMap) -> set[str]:
    """Keys that come from another mapping with a YAML merge (<<)."""
    return {key for one in entry.merge if isinstance(one, dict) for key in one if entry.get(key) is one[key]}


def _set(mapping: CommentedMap, key: str, value: Any) -> None:
    if key not in mapping:
        append_key(mapping, key, value)
    elif mapping[key] != value:
        mapping[key] = value


def _plain(value: Any) -> Any:
    """A copy without comments, anchors and merges, so that it can stand elsewhere in the file."""
    if isinstance(value, dict):
        new = CommentedMap((key, _plain(item)) for key, item in value.items())
        if isinstance(value, CommentedMap) and value.fa.flow_style():
            new.fa.set_flow_style()
        return new
    if isinstance(value, list):
        seq = CommentedSeq(map(_plain, value))
        if not isinstance(value, CommentedSeq) or value.fa.flow_style() or not value:
            if all(not isinstance(item, (dict, list)) for item in value):
                seq.fa.set_flow_style()
        return seq
    value = copy.copy(value)
    if getattr(value, "anchor", None) is not None:
        value.anchor.value = None
    return value


def _free_name(name: str, host: str, taken: set[str]) -> str:
    where = "default" if host == DEFAULT_HOST else re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-") or "site"
    first = found = f"{name}-{where}"
    number = 1
    while found in taken:
        number += 1
        found = f"{first}-{number}"
    return found


# --- limits ----------------------------------------------------------------------------------
_SHOWN = ("uri", "limit", "unit", "count", "comment")


def _limit(one: Mapping[str, Any]) -> Limit:
    return Limit(
        str(one.get("uri") or ""),
        _whole(one.get("limit")),
        str(one.get("unit") or "minute"),
        str(one.get("count") or "requests"),
        str(one.get("comment") or ""),
        also=", ".join(f"{key}: {value}" for key, value in one.items() if key not in _SHOWN),
    )


def _is_same(one: Mapping[str, Any], limit: Limit) -> bool:
    return (str(one.get("uri")), str(one.get("count") or "requests")) == (limit.uri, limit.count)


def _limit_map(limit: Limit, old: dict[str, Any] | None) -> CommentedMap:
    """With what an older one for the same place says besides, such as the severity of its events."""
    new = _plain(old) if old is not None else CommentedMap()
    if old is None:
        new.fa.set_flow_style()
    new.update(uri=limit.uri, limit=limit.limit, unit=limit.unit)
    if limit.count != "requests" or "count" in new:
        new["count"] = limit.count
    if limit.comment:
        # ruamel.yaml writes a ? at the start as it is, and between { and } it would begin a key
        new["comment"] = DoubleQuotedScalarString(limit.comment) if limit.comment.startswith("?") else limit.comment
    else:
        new.pop("comment", None)
    return new


# --- what may be written -----------------------------------------------------------------------
def checked(new: Protection, known: Sequence[str] = ()) -> Protection:
    """The values as they are written; ValueError for one that the agent refuses. `known`: sources that are
    there already. They can also be values of a header, if the policy tells senders apart by one."""
    if new.base not in RULE_MODES or new.limits_mode not in BLOCK_MODES or new.countries_mode not in BLOCK_MODES:
        raise ValueError("unknown mode")
    if new.confidence not in CONFIDENCES:
        raise ValueError(f"unknown choice for “Block an attack when”: {new.confidence}")
    if new.long_texts not in LONG_TEXT_CHOICES | LONG_FILES_TOO:
        raise ValueError(f"unknown choice for a longer text: {new.long_texts}")
    texts_kb = _whole(new.texts_kb, TEXTS_LEAST)
    if texts_kb > TEXTS_MOST:
        raise ValueError(f"at most {size(TEXTS_MOST)} of a text are checked")
    if len(new.limits) > MAX_LIMITS:
        raise ValueError(f"at most {MAX_LIMITS} limits")
    limits, seen = [], set()
    for limit in new.limits:
        uri = limit.uri.strip()
        if not _URI.fullmatch(uri):
            raise ValueError(f"a limit is for a path that begins with /, without blanks and a query: {uri}")
        if limit.unit not in UNITS or limit.count not in COUNTS:
            raise ValueError(f"unknown unit or kind of the limit for {uri}")
        if not str(limit.limit).strip().isdigit():
            raise ValueError(f"enter how many requests are allowed for {uri}")
        key = (uri, int(limit.limit), limit.unit, limit.count)
        if key in seen and limit.place is None:
            raise ValueError(f"the limit for {uri} is there twice")
        seen.add(key)
        limits.append(replace(limit, uri=uri, limit=_whole(limit.limit), comment=" ".join(limit.comment.split())))
    if not str(new.min_sources).strip().isdigit():
        raise ValueError("enter how many different addresses are needed")
    sources, least = _sources(new.sources, known), _whole(new.min_sources)
    if least > len(sources) > 0 and not any("/" in source for source in sources):
        raise ValueError(f"{len(sources)} can never be {least} different ones; lower the number or add addresses")
    return replace(
        new,
        texts_kb=texts_kb,
        limits=limits,
        allow=_countries(new.allow),
        deny=_countries(new.deny),
        sources=sources,
        min_sources=least,
    )


def _countries(codes: Sequence[str]) -> list[str]:
    found = list(dict.fromkeys(code.strip().upper() for code in codes if code.strip()))
    if wrong := [code for code in found if code not in COUNTRIES]:
        raise ValueError(f"not a country code of two letters: {', '.join(wrong)}")
    return found


def _sources(values: Sequence[str], known: Sequence[str]) -> list[str]:
    found = []
    for value in values:
        value = value.strip()
        if not value:
            continue
        if value in known:
            found.append(value)
            continue
        try:
            if "%" in value:  # fe80::1%eth0: the zone means something on one machine only
                raise ValueError(value)
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"not an IP address or network: {value}") from None
        found.append(str(network.network_address if network.prefixlen == network.max_prefixlen else network))
    if len(found) > MAX_SOURCES:
        raise ValueError(f"at most {MAX_SOURCES} addresses")
    return list(dict.fromkeys(found))
