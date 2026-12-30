"""Read and change the agent's local_policy.yaml without losing its layout."""

from __future__ import annotations

import contextlib
import copy
import difflib
import hashlib
import io
import itertools
import json
import logging
import os
import re
import tempfile
import threading
from collections import deque
from collections.abc import Callable, Collection, Iterable, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, NamedTuple

import regex
from ruamel.yaml import YAML, YAMLError
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark
from ruamel.yaml.tokens import CommentToken

from .policy_form import V2, Form, form_of, version_of

log = logging.getLogger(__name__)

# The agent takes the words with and without "-learn" for the same: it always learns.
MODES: dict[str, str] = {
    "prevent-learn": "Block attacks",
    "detect-learn": "Watch only",
    "prevent": "Block attacks",
    "detect": "Watch only",
    "inactive": "Off",
}
OFFERED_MODES = ("prevent-learn", "detect-learn", "inactive")


def mode_choices(current: str) -> dict[str, str]:
    """What a site can be set to. A mode that the file writes in the other way stays as it is."""
    found = {mode: MODES[mode] for mode in OFFERED_MODES if mode == current or MODES[mode] != MODES.get(current)}
    return found if current in found else {current: MODES.get(current, current or "not set"), **found}


ACTIONS = ("skip", "accept", "drop", "suppressLog")
DEFAULT_HOST = "Any"
# The rule for this interface is known by the practices that it names, see own_site.py.
OWN_NAME = "oas-waf-control"
OWN_REFUSED = "OAS WAF Control is never checked, so that you cannot lock yourself out. Its site stays as it is"
KEEP_BACKUPS = 30
HOST_TIMEOUT_SECONDS = 0.05  # for one pattern of a host condition
_BACKUP_PREFIX = "local_policy.yaml."
_BACKUP_RE = re.compile(r"^local_policy\.yaml\.\d{8}-\d{6}(-\d+)?$")
_EXCEPTION_FIELDS = ("name", "action", "comment")
# what ruamel.yaml drops: comments above a "---", and that line itself
_HEAD_RE = re.compile(r"\ufeff?(?:[ \t]*(?:#[^\n]*)?\r?\n)*---[ \t]*(?:#[^\n]*)?\r?\n")
UNREADABLE = "The protection settings could not be read"


class PolicyConflict(Exception):
    """The file changed since it was read."""


class PolicyInvalid(Exception):
    """The requested change is not valid."""


class PolicyWriteError(Exception):
    """The policy file could not be written (permissions, disk full, read-only mount)."""


@dataclass
class HostRule:
    host: str
    mode: str
    exceptions: list[str] = field(default_factory=list)
    own: bool = False  # the one for this interface


@dataclass
class PolicyException:
    name: str
    action: str
    comment: str
    conditions: dict[str, list[str]]
    hosts: list[str] = field(default_factory=list)


@dataclass
class PolicySnapshot:
    sha256: str
    rules: list[HostRule]
    exceptions: list[PolicyException]


def name_matches(pattern: str, host: str) -> bool:
    """Whether a host name of nginx's server_name or of a policy rule stands for `host`: the same name,
    a leading dot (.example.com), a leading wildcard (*.example.com, any depth below) or a trailing one
    (example.*). Regular expressions are not handled here."""
    pattern = pattern.strip().lower().rstrip(".")
    host = host.strip().lower().rstrip(".")
    if not pattern or not host or pattern == "_":
        return False
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return bool(suffix) and host.endswith("." + suffix)
    if pattern.startswith("."):
        suffix = pattern[1:]
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return bool(prefix) and host.startswith(prefix + ".")
    return False


class RulePlace(NamedTuple):
    """Where a rule counts, from its `host`: [http://|https://]name[:port][/path]. The scheme and its port are the
    same. An empty port or path is every one."""

    name: str
    port: str
    path: str

    @classmethod
    def of(cls, host: str) -> RulePlace:
        found = _RULE_HOST.fullmatch(host.strip())
        if found is None:
            return cls(host.strip().lower(), "", "")
        scheme, name, port, path = found.groups()
        port = port or {"http": "80", "https": "443"}.get((scheme or "").lower(), "")
        return cls((name or "*").lower().rstrip("."), port, "" if path in (None, "/") else path)


_RULE_HOST = re.compile(r"(?:(https?)://)?(\[[^\]]*\]|[^:/]*)(?::([0-9]+))?(/.*)?", re.IGNORECASE)
_WHOLE = {"443": 0, "": 1, "80": 2}  # ports for which a site is taken as a whole, the likelier one first


def asset_of(rule: str) -> str:
    """What the agent writes for a rule in its events: name and path as in the file, without scheme and port."""
    found = None if rule == DEFAULT_HOST else _RULE_HOST.fullmatch(rule.strip())
    return rule if found is None else (found[2] or "") + (found[4] or "")


def rules_for_host(rule_names: Iterable[str], host: str) -> list[str]:
    """The rules that may decide for requests to `host`. As in the agent, the exact name goes first, then the longest
    wildcard. The first one here decides for the site as a whole, if there is such a rule; the others are for a path
    or another port of it. Empty: the default rule decides."""
    wanted = host.strip().lower().rstrip(".")
    whole: list[tuple[int, int, str]] = []
    parts: list[tuple[int, str]] = []
    for name in rule_names:
        place = RulePlace.of(name)
        if name == DEFAULT_HOST or not (place.name == "*" or name_matches(place.name, wanted)):
            continue
        worse = 0 if place.name == wanted else 1000 - len(place.name)
        if place.path or place.port not in _WHOLE:
            parts.append((worse, name))
        else:
            whole.append((worse, _WHOLE[place.port], name))
    whole.sort(key=lambda one: one[:2])
    least = whole[0][0] if whole else 1000
    return [name for _worse, _port, name in whole[:1]] + [name for worse, name in parts if worse <= least]


def rule_for_host(rule_names: Iterable[str], host: str) -> str:
    """The rule that decides for the site as a whole, see rules_for_host; the default rule if there is none."""
    first = next(iter(rules_for_host(rule_names, host)), DEFAULT_HOST)
    place = RulePlace.of(first)
    return first if first == DEFAULT_HOST or not (place.path or place.port not in _WHOLE) else DEFAULT_HOST


def _may_concern(exc: PolicyException, rule: str) -> bool:
    """Whether requests that the rule decides can meet the exception's host condition; True if that
    cannot be told. A client may write the name in capitals, with a dot at the end or with a port."""
    patterns = exc.conditions.get("hostName")
    host = RulePlace.of(rule).name
    if not patterns or "*" in host or host.startswith("."):
        return True
    for pattern in patterns:
        ports = ["", *(f":{port}" for port in re.findall(r":([0-9]+)", pattern))]
        try:
            for spelling in (name + port for name in (host, f"{host}.") for port in ports):
                if regex.fullmatch(pattern, spelling, regex.IGNORECASE, timeout=HOST_TIMEOUT_SECONDS):
                    return True
        except (regex.error, ValueError, TimeoutError):
            return True
    return False


def rules_with_own_exceptions(exceptions: Iterable[PolicyException]) -> set[str]:
    """The agent uses the default rule's exceptions for a site only while its rule has none of its own:
    these rules get only those attached to them."""
    return {host for exc in exceptions for host in exc.hosts if host != DEFAULT_HOST}


def rules_left_out(exceptions: Collection[PolicyException]) -> dict[str, list[str]]:
    """Name of an exception of the default rule -> the rules it does not reach, because they have
    exceptions of their own and it is not one of them. `exceptions`: all of the policy."""
    own = sorted(rules_with_own_exceptions(exceptions))
    left_out = {}
    for exc in exceptions:
        if DEFAULT_HOST in exc.hosts:
            missing = [rule for rule in own if rule not in exc.hosts and _may_concern(exc, rule)]
            if missing:
                left_out[exc.name] = missing
    return left_out


def comes_back(exceptions: Collection[PolicyException], names: Collection[str]) -> dict[str, list[str]]:
    """The rules that have no exceptions of their own but these -> those of the default rule that count there as soon
    as these are gone."""
    found = {}
    for rule in sorted(rules_with_own_exceptions(exceptions)):
        if all(exc.name in names for exc in exceptions if rule in exc.hosts):
            of_default = [
                e.name for e in exceptions if DEFAULT_HOST in e.hosts and e.name not in names and _may_concern(e, rule)
            ]
            if of_default:
                found[rule] = of_default
    return found


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def is_own_rule(rule: Any) -> bool:
    return as_list(rule.get("practices") or rule.get("threatPreventionPractices")) == [OWN_NAME]


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _is_block(value: Any) -> bool:
    return isinstance(value, (CommentedMap, CommentedSeq)) and len(value) > 0 and not value.fa.flow_style()


# A comment slot holds the end-of-line comment of a line plus all comment lines that follow it,
# e.g. "# eol\n\n    # --- next block ---\n". The part up to the first newline belongs to the
# line itself; the rest belongs to whatever comes next and must move when lines are added or
# removed around it.
Slot = tuple[dict, Any, int]


def _key_slot(mapping: CommentedMap, key: Any) -> Slot | None:
    value = mapping[key]
    return _tail_slot(value) if _is_block(value) else (mapping.ca.items, key, 2)


def _item_slot(seq: CommentedSeq, index: int) -> Slot | None:
    value = seq[index]
    return _tail_slot(value) if _is_block(value) else (seq.ca.items, index, 0)


def _tail_slot(node: Any) -> Slot | None:
    """The slot holding the comments after the last line of `node`."""
    if isinstance(node, CommentedMap) and len(node):
        return _key_slot(node, list(node.keys())[-1])
    if isinstance(node, CommentedSeq) and len(node):
        return _item_slot(node, len(node) - 1)
    return None


def _take_rest(slot: Slot | None) -> tuple[str, Any]:
    """Detach the comment lines after the slot's line; its own end-of-line comment stays."""
    if slot is None:
        return "", None
    items, key, idx = slot
    entry = items.get(key)
    if not entry or len(entry) <= idx or entry[idx] is None:
        return "", None
    token = entry[idx]
    value = token.value
    cut = value.find("\n")
    own, rest = (value, "") if cut < 0 else (value[: cut + 1], value[cut + 1 :])
    if own.strip():
        token.value = own
    else:
        entry[idx] = None
    return rest, token


def _put_rest(slot: Slot | None, rest: str, template: Any) -> None:
    """Append comment lines after the slot's line."""
    if slot is None or not rest:
        return
    items, key, idx = slot
    entry = items.setdefault(key, [None, None, None, None])
    while len(entry) <= idx:
        entry.append(None)
    if entry[idx] is None:
        token = copy.copy(template) if template is not None else CommentToken("", CommentMark(0), None)
        token.value = "\n" + rest
        entry[idx] = token
    else:
        entry[idx].value = entry[idx].value + rest


def append_key(mapping: CommentedMap, key: str, value: Any) -> None:
    rest, token = _take_rest(_tail_slot(mapping))
    mapping[key] = value
    _put_rest(_tail_slot(mapping), rest, token)


def _replace_value(mapping: CommentedMap, key: str, value: Any) -> None:
    """Replace a key's value; comment lines that followed the old value follow the new one."""
    rest, token = _take_rest(_key_slot(mapping, key))
    mapping[key] = value
    _put_rest(_key_slot(mapping, key), rest, token)


def _put_before_first(node: CommentedMap | CommentedSeq, rest: str, *, strip_blank: bool = False) -> None:
    """Keep comment lines as a heading before the node's first entry."""
    if strip_blank:
        rest = rest.lstrip("\n")
    if not rest:
        return
    lines = [
        CommentToken(line.lstrip(" "), CommentMark(len(line) - len(line.lstrip(" "))), None)
        for line in rest.splitlines(keepends=True)
    ]
    # What stands there already belongs to the key of the node too, and only that is written: add to the same objects.
    beside, before = ([*node.ca.comment, None, None] if node.ca.comment else [None, None])[:2]
    if before:
        before += lines
    elif beside is not None:
        beside.value += rest
    else:
        node.ca.comment = [None, lines]


def _take_heading(node: CommentedSeq) -> str:
    """Detach the comment lines before the first entry, without those of the line with the key: see delete_key."""
    lines = node.ca.comment[1] if node.ca.comment and len(node.ca.comment) > 1 else None
    if not lines:
        return ""
    text = "".join(" " * token.start_mark.column + token.value for token in lines)
    node.ca.comment = None
    return text


def _take_end(node: Any) -> str:
    """Detach the comment lines ruamel keeps at the end of a sequence or mapping."""
    end = getattr(getattr(node, "ca", None), "end", None)
    if not end:
        return ""
    text = "".join(token.value for token in end if token is not None)
    node.ca.end = []
    return text


def delete_key(mapping: CommentedMap, key: str, extra: tuple[str, Any] = ("", None)) -> None:
    """Delete `key`; comment lines that followed it (and `extra`) move to the previous key, or
    before the next key when it was the first one."""
    keys = list(mapping.keys())
    rest, token = _take_rest(_key_slot(mapping, key))
    rest += extra[0]
    token = token or extra[1]
    try:
        del mapping[key]
    except KeyError:  # ruamel.yaml cannot take out what a mapping has from another one, or gives to it
        raise PolicyInvalid(
            f"{key} is taken over from one part of the file to another (<<) and cannot be taken out here; "
            "change it in the file with the protection settings"
        ) from None
    position = keys.index(key)
    if position > 0:
        _put_rest(_key_slot(mapping, keys[position - 1]), rest, token)
    elif len(mapping):
        _put_before_first(mapping, rest, strip_blank=True)


def seq_append(seq: CommentedSeq, item: Any) -> None:
    rest, token = _take_rest(_tail_slot(seq))
    seq.append(item)
    _put_rest(_tail_slot(seq), rest, token)


def seq_delete(seq: CommentedSeq, index: int) -> tuple[str, Any]:
    """Delete an item; comment lines after it move to the previous item. Returns what could
    not be placed (the list is now empty, or the first item was removed)."""
    rest, token = _take_rest(_item_slot(seq, index))
    del seq[index]
    if index > 0:
        _put_rest(_item_slot(seq, index - 1), rest, token)
        return "", None
    if len(seq) and rest:
        # heading of the item that is now first: keep it as a comment before the list's first item
        _put_before_first(seq, rest)
        return "", None
    if not len(seq):
        rest = _take_heading(seq) + rest + _take_end(seq)
    return rest, token


def _edit_seq(seq: CommentedSeq, values: list[str]) -> None:
    """Turn the list into `values` in place: unchanged items keep their quotes and comments."""
    old = [str(v) for v in seq]
    opcodes = difflib.SequenceMatcher(a=old, b=values, autojunk=False).get_opcodes()
    for tag, i1, i2, j1, j2 in reversed(opcodes):  # from the end, so earlier indexes stay valid
        if tag == "equal":
            continue
        common = min(i2 - i1, j2 - j1)
        for offset in range(common):  # a changed value keeps its line's comment
            seq[i1 + offset] = values[j1 + offset]
        for index in range(i2 - 1, i1 + common - 1, -1):
            seq_delete(seq, index)  # never empties the list: `values` is not empty
        for offset, value in enumerate(values[j1 + common : j2]):
            index = i1 + common + offset
            if index == len(seq):
                # comment lines after the old last item follow the new last item
                rest, token = _take_rest(_item_slot(seq, index - 1))
                seq.append(value)
                _put_rest(_item_slot(seq, index), rest, token)
            else:
                seq.insert(index, value)


def flow_seq(values: list[str]) -> CommentedSeq:
    seq = CommentedSeq(values)
    seq.fa.set_flow_style()
    return seq


_SNAPSHOTS: dict[str, PolicySnapshot] = {}  # the last snapshot read of each file, see PolicyFile.read
_SNAPSHOTS_GUARD = threading.Lock()
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _lock_for(path: str) -> threading.Lock:
    """One lock per policy file, shared by every PolicyFile instance in this process."""
    key = os.path.realpath(path)
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


_BLOCK_KEY_RE = re.compile(r"^( *)[^\s#-][^#]*:\s*(#.*)?$")


def _guess_indent(text: str) -> tuple[int, int, int]:
    """(mapping, sequence, offset) indentation as ruamel.yaml expects it, read from the file."""
    mapping = sequence = offset = None
    lines = [line.rstrip("\r") for line in text.split("\n")]
    lines = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
    for current, following in itertools.pairwise(lines):
        match = _BLOCK_KEY_RE.match(current)
        if not match:
            continue
        base = len(match.group(1))
        indent = len(following) - len(following.lstrip(" "))
        stripped = following.lstrip(" ")
        if stripped.startswith("- ") or stripped == "-":
            if offset is None and indent >= base:
                after = following[indent + 1 :]
                offset = indent - base
                sequence = offset + 1 + (len(after) - len(after.lstrip(" ")))
        elif indent > base and mapping is None:
            mapping = indent - base
        if mapping is not None and offset is not None:
            break
    if offset is None or sequence is None:  # both are found together
        offset, sequence = 2, 4
    return mapping or 2, max(sequence, offset + 2), offset


def _line_opcodes(a: list[str], b: list[str]) -> Sequence[tuple[str, int, int, int, int]]:
    return difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()


# Where a request collects what it writes: the file before (None: there was none) and after, as they were under the lock.
WRITES: ContextVar[list[tuple[str | None, str]] | None] = ContextVar("policy_writes", default=None)


class PolicyFile:
    def __init__(self, path: str, backup_dir: str) -> None:
        self.path = path
        self.backup_dir = backup_dir
        self._lock = _lock_for(path)
        self._newline = "\n"
        self._head = ""
        self._yaml = YAML(typ="rt")
        self._yaml.preserve_quotes = True
        self._yaml.width = 4096
        self._yaml.indent(mapping=2, sequence=4, offset=2)

    # --- reading -------------------------------------------------------------------------
    def text(self) -> str:
        with open(self.path, encoding="utf-8", newline="") as fh:
            return fh.read()

    def sha256(self) -> str:
        """Hash of the current file content, also when it is not valid YAML or not even text."""
        return hashlib.sha256(self._bytes()).hexdigest()

    def _bytes(self) -> bytes:
        with open(self.path, "rb") as fh:
            return fh.read()

    def load_document(self, text: str | None = None) -> CommentedMap:
        """Parse the policy; the file's indentation, line endings and head are kept for render()."""
        text = self.text() if text is None else text
        mapping, sequence, offset = _guess_indent(text)
        self._yaml.indent(mapping=mapping, sequence=sequence, offset=offset)
        self._newline = "\r\n" if "\r\n" in text else "\n"
        head = _HEAD_RE.match(text)
        self._head = head.group() if head else ""
        try:
            doc = self._yaml.load(text[len(self._head) :].replace("\r\n", "\n"))  # comments would keep the \r
        except YAMLError:
            self._yaml.load(text)  # the same error, with the line in the file
            raise
        return doc if doc is not None else CommentedMap()

    def render(self, doc: CommentedMap) -> str:
        buf = io.StringIO()
        self._yaml.dump(doc, buf)
        out = buf.getvalue()
        return self._head + (out.replace("\n", "\r\n") if self._newline == "\r\n" else out)

    def _with_old_layout(self, old_text: str, new_text: str) -> str:
        """The new text with the old lines wherever nothing changed. ruamel.yaml writes the whole file in one
        style, so in a file with several (another indentation in one list, more spaces in another) it
        also touches lines that have nothing to do with the change."""
        plain = self.render(self.load_document(old_text))  # what the style alone changes
        if plain == old_text:
            return new_text
        old, before, after = (text.split("\n") for text in (old_text, plain, new_text))
        # Which old lines each line of `before` stands for. Lines that differ only in their spaces belong
        # together; any others do so as a block, such as a list over several lines that became one.
        blocks: deque[tuple[int, int, int, int]] = deque()
        for tag, i1, i2, j1, j2 in _line_opcodes(*([" ".join(line.split()) for line in x] for x in (old, before))):
            if tag == "equal":
                blocks += [(i1 + n, i1 + n + 1, j1 + n, j1 + n + 1) for n in range(i2 - i1)]
            else:
                blocks.append((i1, i2, j1, j2))
        lines: list[str] = []
        for tag, i1, i2, j1, j2 in _line_opcodes(before, after):
            if tag != "equal":
                lines += after[j1:j2]
                continue
            at = i1  # up to here the lines of `before` are done
            while blocks and blocks[0][3] <= i2:
                old1, old2, start, end = blocks.popleft()  # each of them once
                if start >= i1:
                    lines += before[at:start] + old[old1:old2]
                    at = end
            lines += before[at:i2]
        kept = "\n".join(lines)
        try:  # a new line may not fit between the old ones
            return kept if self.load_document(kept) == self.load_document(new_text) else new_text
        except YAMLError:
            return new_text

    @staticmethod
    def _policies(doc: CommentedMap) -> CommentedMap:
        policies = doc.get("policies")
        if not isinstance(policies, CommentedMap):  # a round-trip load makes every mapping one
            raise PolicyInvalid("the file with the protection settings has no 'policies' section")
        return policies

    @classmethod
    def rule_maps(cls, doc: CommentedMap) -> list[tuple[str, CommentedMap]]:
        policies = cls._policies(doc)
        rules: list[tuple[str, CommentedMap]] = []
        default = policies.get("default")
        if isinstance(default, CommentedMap):
            rules.append((DEFAULT_HOST, default))
        # the second name is that of the schema v1beta2
        for rule in policies.get("specific-rules") or policies.get("specificRules") or []:
            if isinstance(rule, CommentedMap) and rule.get("host"):
                rules.append((str(rule["host"]), rule))
        return rules

    @staticmethod
    def _conditions(item: dict) -> dict[str, list[str]]:
        """Key -> values. In the form v1beta2 they are a list, where a key can come several times."""
        listed = item.get("condition")
        if not isinstance(listed, list):
            return {str(k): as_list(v) for k, v in item.items() if k not in _EXCEPTION_FIELDS}
        found: dict[str, list[str]] = {}
        for one in listed:
            if isinstance(one, dict):
                found.setdefault(str(one.get("key")), []).extend(as_list(one.get("value")))
        return found

    @classmethod
    def _snapshot(cls, doc: CommentedMap, sha: str) -> PolicySnapshot:
        rules = [
            HostRule(host, str(m.get("mode", "")), as_list(m.get("exceptions")), is_own_rule(m))
            for host, m in cls.rule_maps(doc)
        ]
        exceptions = []
        for item in doc.get("exceptions") or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            name = str(item["name"])
            conditions = cls._conditions(item)
            hosts = [r.host for r in rules if name in r.exceptions]
            exceptions.append(
                PolicyException(
                    name, str(item.get("action", "")), str(item.get("comment", "") or ""), conditions, hosts
                )
            )
        return PolicySnapshot(sha256=sha, rules=rules, exceptions=exceptions)

    def read(self) -> PolicySnapshot:
        """What the policy says now. The file is read every time, but parsed again only when its
        content changed: most pages read it, and it rarely changes. Each caller gets its own copy."""
        text = self.text()
        sha = sha256_of(text)
        with _SNAPSHOTS_GUARD:
            cached = _SNAPSHOTS.get(self.path)
        if cached is None or cached.sha256 != sha:
            cached = self._snapshot(self.load_document(text), sha)
            with _SNAPSHOTS_GUARD:
                _SNAPSHOTS[self.path] = cached
        return copy.deepcopy(cached)

    def read_text(self, text: str) -> PolicySnapshot:
        """The same for a text that is not the file, such as a copy of it."""
        return self._snapshot(self.load_document(text), sha256_of(text))

    # --- validation ----------------------------------------------------------------------
    def _validate(self, text: str) -> None:
        snap = self._snapshot(self.load_document(text), sha256_of(text))
        for rule in snap.rules:
            if rule.mode and rule.mode not in MODES:
                raise PolicyInvalid(f"unknown mode '{rule.mode}' for {rule.host}")
        names = [e.name for e in snap.exceptions]
        if len(names) != len(set(names)):
            raise PolicyInvalid("duplicate exception names")
        for e in snap.exceptions:
            if e.action not in ACTIONS:
                raise PolicyInvalid(f"exception '{e.name}' has invalid action '{e.action}'")
        known = set(names)
        for rule in snap.rules:
            missing = [n for n in rule.exceptions if n not in known]
            if missing:
                raise PolicyInvalid(f"{rule.host} references unknown exceptions: {', '.join(missing)}")

    # --- writing -------------------------------------------------------------------------
    def _backup(self, content: bytes) -> str:
        os.makedirs(self.backup_dir, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        name, n = f"{_BACKUP_PREFIX}{stamp}", 0
        while os.path.exists(os.path.join(self.backup_dir, name)):
            n += 1
            name = f"{_BACKUP_PREFIX}{stamp}-{n}"
        path = os.path.join(self.backup_dir, name)
        try:
            with open(path, "wb") as fh:
                fh.write(content)
        except OSError:  # a full disk: a part of a copy is none, and each try would leave one
            with contextlib.suppress(OSError):
                os.remove(path)
            raise
        return path

    def _prune_backups(self) -> None:
        """Drop the oldest backups beyond KEEP_BACKUPS; only after a successful write."""
        for old in self.backups()[KEEP_BACKUPS:]:
            try:
                os.remove(os.path.join(self.backup_dir, old))
            except OSError:
                log.warning("could not remove old backup %s", old)

    def _write(self, new_text: str, old: bytes | None) -> str:
        """Validate, write a temporary file next to the policy, back up the old content (None: there is
        no file), replace."""
        self._validate(new_text)
        target = os.path.realpath(self.path)  # a link stays one
        directory = os.path.dirname(target)
        tmp = backup = None
        try:
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".local_policy.yaml.")
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(new_text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o644)
            if old is not None:
                backup = self._backup(old)
            os.replace(tmp, target)
        except OSError as exc:
            for leftover in (tmp, backup):
                if leftover and os.path.exists(leftover):
                    os.remove(leftover)
            reason = exc.strerror or str(exc)
            raise PolicyWriteError(f"{reason} ({exc.filename or directory})") from exc
        self._prune_backups()
        if (writes := WRITES.get()) is not None:
            writes.append((old.decode("utf-8", "replace") if old is not None else None, new_text))
        return sha256_of(new_text)

    @classmethod
    def _own_site(cls, doc: CommentedMap) -> str:
        """Everything that counts for this interface, to compare."""
        entries = [
            item
            for key in ("practices", "threatPreventionPractices", "access-control-practices", "accessControlPractices")
            for item in doc.get(key) or []
            if isinstance(item, dict) and item.get("name") == OWN_NAME
        ]
        rules = [(host, rule) for host, rule in cls.rule_maps(doc) if is_own_rule(rule)]
        return json.dumps([rules, entries if rules else []], default=str)

    def change(self, expected_sha256: str, mutate: Callable[[CommentedMap], object], *, own_site: bool = False) -> str:
        """`own_site`: the change is one of the rule for this interface, which nothing else may touch."""
        with self._lock:
            try:
                old_text = self.text()
                if sha256_of(old_text) != expected_sha256:
                    raise PolicyConflict("the protection settings changed since they were loaded")
                doc = self.load_document(old_text)
            except (OSError, UnicodeDecodeError, YAMLError) as exc:
                raise PolicyInvalid(f"{UNREADABLE}: {exc}") from exc
            before = self._own_site(doc)
            mutate(doc)
            if not own_site and self._own_site(doc) != before:
                raise PolicyInvalid(OWN_REFUSED)
            new_text = self._with_old_layout(old_text, self.render(doc))
            if new_text == old_text:
                return expected_sha256  # nothing to change: no write, no backup
            return self._write(new_text, old_text.encode())

    def rule(self, doc: CommentedMap, host: str) -> CommentedMap:
        for rule_host, mapping in self.rule_maps(doc):
            if rule_host == host:
                return mapping
        raise PolicyInvalid(f"unknown host '{host}'")

    def set_mode(self, host: str, mode: str, expected_sha256: str) -> str:
        if mode not in MODES:
            raise PolicyInvalid(f"unknown mode '{mode}'")

        def mutate(doc: CommentedMap) -> None:
            rule = self.rule(doc, host)
            if "mode" in rule:
                rule["mode"] = mode
            else:
                append_key(rule, "mode", mode)

        return self.change(expected_sha256, mutate)

    @staticmethod
    def form(doc: CommentedMap) -> Form:
        form = form_of(doc)
        if form is None:
            raise PolicyInvalid(
                f"the file with the protection settings has the version {version_of(doc)}, which OAS WAF does not read; it reads v1beta1 and v1beta2"
            )
        return form

    @staticmethod
    def _condition_list(conditions: dict[str, list[str]], like: Any = None) -> CommentedSeq:
        """The conditions in the form v1beta2, written in one line each unless the ones before are not."""
        flow = not (isinstance(like, CommentedSeq) and len(like) and _is_block(like[0]))
        seq = CommentedSeq()
        for key, values in conditions.items():
            for value in values:
                one = CommentedMap({"key": key, "value": value})
                if flow:
                    one.fa.set_flow_style()
                seq.append(one)
        return seq

    @classmethod
    def _shared(cls, doc: CommentedMap, rule: CommentedMap, refs: list) -> bool:
        """True when `refs` is anchored or also used by another rule (YAML alias)."""
        anchor = getattr(refs, "anchor", None)
        if anchor is not None and anchor.value:
            return True
        return any(other is not rule and other.get("exceptions") is refs for _, other in cls.rule_maps(doc))

    @classmethod
    def _attach(cls, doc: CommentedMap, rule: CommentedMap, names: Iterable[str]) -> None:
        refs = rule.get("exceptions")
        names = [name for name in names if name not in as_list(refs)]
        if not names:
            return
        if isinstance(refs, list) and cls._shared(doc, rule, refs):
            # a YAML alias shares this list with another rule: give this rule its own copy
            rule["exceptions"] = flow_seq([*refs, *names])
        elif isinstance(refs, list):
            refs.extend(names)
        elif refs is not None and "exceptions" in rule:  # a single name: it stays in force
            _replace_value(rule, "exceptions", flow_seq([str(refs), *names]))
        else:
            append_key(rule, "exceptions", flow_seq(names))

    def _attach_new(self, doc: CommentedMap, host: str, exc: PolicyException) -> None:
        """Attach a new exception so that it and the others stay in force, see rules_left_out: a rule
        that gets its first one also gets the default rule's, which it used until now; one for the
        default rule also goes to the rules that have their own."""
        rules = self.rule_maps(doc)
        if host == DEFAULT_HOST:
            for name, rule in rules:
                if name != DEFAULT_HOST and as_list(rule.get("exceptions")) and _may_concern(exc, name):
                    self._attach(doc, rule, [exc.name])
        for name, rule in rules:  # other rules of the same events, such as the one for http
            if name != host and name in exc.hosts and asset_of(name) == asset_of(host):
                self._attach_to(doc, name, rule, exc)
        self._attach_to(doc, host, self.rule(doc, host), exc)

    def _attach_to(self, doc: CommentedMap, host: str, rule: CommentedMap, exc: PolicyException) -> None:
        names = [exc.name]
        if host != DEFAULT_HOST and not as_list(rule.get("exceptions")):
            present = self._snapshot(doc, "").exceptions
            names = [e.name for e in present if DEFAULT_HOST in e.hosts and _may_concern(e, host)] + names
        self._attach(doc, rule, names)

    def _exception_mutation(self, host: str, exc: PolicyException):
        if exc.action not in ACTIONS:
            raise PolicyInvalid(f"invalid action '{exc.action}'")
        conditions = {k: v for k, v in exc.conditions.items() if v}
        if not conditions:
            raise PolicyInvalid("an exception needs at least one condition")
        if not exc.name:
            raise PolicyInvalid("an exception needs a name")

        def mutate(doc: CommentedMap) -> None:
            form = self.form(doc)
            self.rule(doc, host)  # refuses an unknown host
            existing = doc.get("exceptions")
            if any(isinstance(i, dict) and str(i.get("name")) == exc.name for i in existing or []):
                raise PolicyInvalid(f"an exception named '{exc.name}' already exists")
            item = CommentedMap()
            item["name"] = exc.name
            item["action"] = exc.action
            if exc.comment:
                item["comment"] = exc.comment
            if form is V2:
                item["condition"] = self._condition_list(conditions)
            else:
                item.update({key: CommentedSeq(values) for key, values in conditions.items()})
            if isinstance(existing, CommentedSeq):
                seq_append(existing, item)
            elif isinstance(existing, list):
                existing.append(item)
            else:
                append_key(doc, "exceptions", CommentedSeq([item]))
            self._attach_new(doc, host, exc)

        return mutate

    def add_exception(self, host: str, exc: PolicyException, expected_sha256: str) -> str:
        return self.add_exceptions([(host, exc)], expected_sha256)

    def add_exceptions(self, items: Sequence[tuple[str, PolicyException]], expected_sha256: str) -> str:
        """Add several exceptions, each to the rule of its host, in one write: all of them or none."""
        mutations = [self._exception_mutation(host, exc) for host, exc in items]

        def mutate(doc: CommentedMap) -> None:
            for mutation in mutations:
                mutation(doc)

        return self.change(expected_sha256, mutate)

    def apply_default_exceptions(self, expected_sha256: str) -> str:
        """Attach the default rule's exceptions to the rules they do not reach, see rules_left_out."""

        def mutate(doc: CommentedMap) -> None:
            self.form(doc)
            left_out = rules_left_out(self._snapshot(doc, "").exceptions)
            for host, rule in self.rule_maps(doc):
                self._attach(doc, rule, [name for name, rules in left_out.items() if host in rules])

        return self.change(expected_sha256, mutate)

    def preview_exception(self, host: str, exc: PolicyException) -> str:
        """Unified diff of what add_exception would change; writes nothing."""
        return self._preview(self._exception_mutation(host, exc))

    def _preview(self, mutate) -> str:
        old_text = self.text()
        doc = self.load_document(old_text)
        mutate(doc)
        new_text = self._with_old_layout(old_text, self.render(doc))
        self._validate(new_text)
        return "\n".join(
            difflib.unified_diff(
                old_text.splitlines(), new_text.splitlines(), "local_policy.yaml", "local_policy.yaml", n=2, lineterm=""
            )
        )

    def text_after(self, old_text: str, mutate: Callable[[CommentedMap], object]) -> str:
        """The content of the file after a change of `old_text`. Nothing is written."""
        doc = self.load_document(old_text)
        before = self._own_site(doc)
        mutate(doc)
        if self._own_site(doc) != before:
            raise PolicyInvalid(OWN_REFUSED)
        return self.render(doc)

    @staticmethod
    def _find_exception(doc: CommentedMap, name: str) -> CommentedMap:
        for item in doc.get("exceptions") or []:
            if isinstance(item, CommentedMap) and str(item.get("name")) == name:
                return item
        raise PolicyInvalid(f"no exception named '{name}'")

    @staticmethod
    def _merged(item: CommentedMap, key: str) -> bool:
        """Whether the value belongs to a mapping that `item` takes over with a YAML merge (<<)."""
        return any(isinstance(m, CommentedMap) and m.get(key) is item[key] for m in item.merge)

    def _update_mutation(self, name: str, action: str, comment: str, conditions: dict[str, list[str]]):
        if action not in ACTIONS:
            raise PolicyInvalid(f"invalid action '{action}'")
        reserved = sorted(set(conditions) & set(_EXCEPTION_FIELDS))
        if reserved:
            raise PolicyInvalid(f"not a condition: {', '.join(reserved)}")
        conditions = {k: [str(v) for v in values] for k, values in conditions.items() if values}
        if not conditions:
            raise PolicyInvalid("an exception needs at least one condition")

        def mutate(doc: CommentedMap) -> None:
            form = self.form(doc)
            item = self._find_exception(doc, name)
            if "action" not in item:
                item.insert(list(item.keys()).index("name") + 1, "action", action)
            elif str(item["action"]) != action:
                item["action"] = action
            if comment:
                if "comment" not in item:
                    item.insert(list(item.keys()).index("action") + 1, "comment", comment)
                elif str(item["comment"]) != comment:
                    item["comment"] = comment
            elif "comment" in item:
                delete_key(item, "comment")
            if form is V2:
                if self._conditions(item) != conditions:
                    old = item.get("condition")
                    new = self._condition_list(conditions, old)
                    if old is None:
                        append_key(item, "condition", new)
                    else:
                        _replace_value(item, "condition", new)
                return
            dropped = [k for k in item if k not in _EXCEPTION_FIELDS and k not in conditions]
            for key in dropped:
                delete_key(item, key)
            if not comment and item.get("comment"):
                dropped.append("comment")
            if kept := [k for k in dropped if item.get(k) is not None]:
                raise PolicyInvalid(
                    f"{', '.join(kept)} of this exception comes from another part of the file (<<) and cannot be "
                    "taken out here; change it in the file with the protection settings"
                )
            for key, values in conditions.items():
                if key not in item:
                    append_key(item, key, CommentedSeq(values))
                elif as_list(item[key]) != values:
                    if self._merged(item, key):  # others may use it too: this exception gets its own
                        item[key] = CommentedSeq(values)
                    elif isinstance(item[key], CommentedSeq):
                        seq = item[key]
                        if seq.anchor.value is not None:
                            # an anchored list may be shared through an alias: edit a copy of
                            # it, so the other users of the list keep it as it was
                            seq = copy.deepcopy(seq)
                            seq.anchor.value, seq.anchor.always_dump = None, False
                            item[key] = seq
                        _edit_seq(seq, values)
                    else:
                        _replace_value(item, key, CommentedSeq(values))

        return mutate

    def update_exception(
        self, name: str, action: str, comment: str, conditions: dict[str, list[str]], expected_sha256: str
    ) -> str:
        """Change an exception in place: same position, name and host references."""
        return self.change(expected_sha256, self._update_mutation(name, action, comment, conditions))

    def preview_update(self, name: str, action: str, comment: str, conditions: dict[str, list[str]]) -> str:
        """Unified diff of what update_exception would change; writes nothing."""
        return self._preview(self._update_mutation(name, action, comment, conditions))

    def change_exceptions(
        self, changed: Iterable[PolicyException], removed: Iterable[str], expected_sha256: str
    ) -> str:
        """Change some and remove others in one write."""
        mutations = [
            *(self._update_mutation(e.name, e.action, e.comment, e.conditions) for e in changed),
            *map(self._removal, removed),
        ]

        def mutate(doc: CommentedMap) -> None:
            for mutation in mutations:
                mutation(doc)

        return self.change(expected_sha256, mutate)

    def remove_exception(self, name: str, expected_sha256: str) -> str:
        return self.change(expected_sha256, self._removal(name))

    def _removal(self, name: str) -> Callable[[CommentedMap], None]:
        def mutate(doc: CommentedMap) -> None:
            self.form(doc)
            items = doc.get("exceptions")
            index = next(
                (i for i, item in enumerate(items or []) if isinstance(item, dict) and str(item.get("name")) == name),
                None,
            )
            if index is None:
                raise PolicyInvalid(f"no exception named '{name}'")
            leftover = seq_delete(items, index) if isinstance(items, CommentedSeq) else ("", None)
            if not isinstance(items, CommentedSeq):
                del items[index]
            if not items:
                delete_key(doc, "exceptions", leftover)
            for _, rule in self.rule_maps(doc):
                refs = rule.get("exceptions")
                if isinstance(refs, list) and name in [str(r) for r in refs]:
                    rest: tuple[str, Any] = ("", None)
                    while name in (names := [str(r) for r in refs]):
                        if isinstance(refs, CommentedSeq):
                            rest = seq_delete(refs, names.index(name))
                        else:
                            del refs[names.index(name)]
                    if not refs:
                        delete_key(rule, "exceptions", rest)
                elif refs is not None and not isinstance(refs, list) and str(refs) == name:
                    delete_key(rule, "exceptions")

        return mutate

    # --- backups -------------------------------------------------------------------------
    def backups(self) -> list[str]:
        """Backup names, newest first."""
        if not os.path.isdir(self.backup_dir):
            return []
        names = [n for n in os.listdir(self.backup_dir) if _BACKUP_RE.match(n)]

        def key(name: str) -> tuple[str, int]:
            suffix = name[len(_BACKUP_PREFIX) :]  # YYYYmmdd-HHMMSS[-n]
            stamp, counter = suffix[:15], suffix[16:]
            return stamp, int(counter) if counter else 0

        return sorted(names, key=key, reverse=True)

    @staticmethod
    def backup_time(name: str) -> datetime | None:
        """When a backup was saved (UTC), from its name; see _backup."""
        try:
            return datetime.strptime(name[len(_BACKUP_PREFIX) :][:15], "%Y%m%d-%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            return None

    def backup_text(self, name: str) -> str:
        """What a copy holds; "" for one that is not there."""
        if name not in self.backups():
            return ""
        try:
            with open(os.path.join(self.backup_dir, name), encoding="utf-8", errors="replace", newline="") as fh:
                return fh.read()
        except OSError:
            return ""

    def restore(self, name: str, expected_sha256: str) -> str:
        """Put a backup in the place of the policy, whatever state that is in: `expected_sha256` is ""
        for a file that is gone."""
        if not _BACKUP_RE.match(name) or name not in self.backups():
            raise PolicyInvalid(f"unknown backup '{name}'")
        with open(os.path.join(self.backup_dir, name), "rb") as fh:
            content = fh.read()
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyInvalid(f"'{name}' is not a UTF-8 text file") from None
        with self._lock:
            old: bytes | None
            try:
                old = self._bytes()
            except FileNotFoundError:
                old = None
            except OSError as exc:
                raise PolicyWriteError(f"{exc.strerror or exc} ({self.path})") from exc
            if (hashlib.sha256(old).hexdigest() if old is not None else "") != expected_sha256:
                raise PolicyConflict("the protection settings changed since they were loaded")
            if content == old:
                return expected_sha256
            return self._write(text, old)
