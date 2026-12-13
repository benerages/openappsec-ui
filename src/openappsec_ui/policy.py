"""Read and change open-appsec's local_policy.yaml (schema v1beta1) without losing its layout."""

from __future__ import annotations

import difflib
import hashlib
import io
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq

MODES: dict[str, str] = {
    "prevent-learn": "Prevent + learn",
    "detect-learn": "Detect + learn",
    "prevent": "Prevent",
    "detect": "Detect",
    "inactive": "Inactive",
}
ACTIONS = ("skip", "accept", "drop", "suppressLog")
DEFAULT_HOST = "Any"
KEEP_BACKUPS = 30
_BACKUP_PREFIX = "local_policy.yaml."
_BACKUP_RE = re.compile(r"^local_policy\.yaml\.\d{8}-\d{6}(-\d+)?$")
_EXCEPTION_FIELDS = ("name", "action", "comment")


class PolicyConflict(Exception):
    """The file changed since it was read."""


class PolicyInvalid(Exception):
    """The requested change is not valid."""


@dataclass
class HostRule:
    host: str
    mode: str
    exceptions: list[str] = field(default_factory=list)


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


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _move_trailing_comment(mapping: CommentedMap, from_key: Any, to_key: Any) -> None:
    """Move the comment that follows from_key's value (e.g. blank lines and the next block's
    heading comment) so it follows to_key instead."""
    items = mapping.ca.items
    if from_key in items and len(items[from_key]) > 2 and items[from_key][2] is not None:
        entry = items.setdefault(to_key, [None, None, None, None])
        entry[2] = items[from_key][2]
        items[from_key][2] = None


def _append_key(mapping: CommentedMap, key: str, value: Any) -> None:
    last = list(mapping.keys())[-1] if mapping else None
    mapping[key] = value
    if last is not None:
        _move_trailing_comment(mapping, last, key)


def _delete_key(mapping: CommentedMap, key: str) -> None:
    keys = list(mapping.keys())
    if key == keys[-1] and len(keys) > 1:
        _move_trailing_comment(mapping, key, keys[-2])
    del mapping[key]


def _flow_seq(values: list[str]) -> CommentedSeq:
    seq = CommentedSeq(values)
    seq.fa.set_flow_style()
    return seq


class PolicyFile:
    def __init__(self, path: str, backup_dir: str) -> None:
        self.path = path
        self.backup_dir = backup_dir
        self._lock = threading.Lock()
        self._yaml = YAML(typ="rt")
        self._yaml.preserve_quotes = True
        self._yaml.width = 4096
        self._yaml.indent(mapping=2, sequence=4, offset=2)

    # --- reading -------------------------------------------------------------------------
    def _text(self) -> str:
        with open(self.path, encoding="utf-8") as fh:
            return fh.read()

    def sha256(self) -> str:
        """Hash of the current file content, also when it is not valid YAML."""
        return _sha256(self._text())

    def load_document(self, text: str | None = None) -> CommentedMap:
        doc = self._yaml.load(self._text() if text is None else text)
        return doc if doc is not None else CommentedMap()

    def render(self, doc: CommentedMap) -> str:
        buf = io.StringIO()
        self._yaml.dump(doc, buf)
        return buf.getvalue()

    @staticmethod
    def _policies(doc: CommentedMap) -> CommentedMap:
        policies = doc.get("policies")
        if not isinstance(policies, dict):
            raise PolicyInvalid("policy has no 'policies' section")
        return policies

    @classmethod
    def _rule_maps(cls, doc: CommentedMap) -> list[tuple[str, CommentedMap]]:
        policies = cls._policies(doc)
        rules: list[tuple[str, CommentedMap]] = []
        default = policies.get("default")
        if isinstance(default, dict):
            rules.append((DEFAULT_HOST, default))
        for rule in policies.get("specific-rules") or []:
            if isinstance(rule, dict) and rule.get("host"):
                rules.append((str(rule["host"]), rule))
        return rules

    @classmethod
    def _snapshot(cls, doc: CommentedMap, sha: str) -> PolicySnapshot:
        rules = [HostRule(host, str(m.get("mode", "")), _as_list(m.get("exceptions"))) for host, m in cls._rule_maps(doc)]
        exceptions = []
        for item in doc.get("exceptions") or []:
            if not isinstance(item, dict) or not item.get("name"):
                continue
            name = str(item["name"])
            conditions = {str(k): _as_list(v) for k, v in item.items() if k not in _EXCEPTION_FIELDS}
            hosts = [r.host for r in rules if name in r.exceptions]
            exceptions.append(PolicyException(name, str(item.get("action", "")), str(item.get("comment", "") or ""),
                                              conditions, hosts))
        return PolicySnapshot(sha256=sha, rules=rules, exceptions=exceptions)

    def read(self) -> PolicySnapshot:
        text = self._text()
        return self._snapshot(self.load_document(text), _sha256(text))

    # --- validation ----------------------------------------------------------------------
    def _validate(self, text: str) -> None:
        snap = self._snapshot(self.load_document(text), _sha256(text))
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
    def _backup(self, text: str) -> None:
        os.makedirs(self.backup_dir, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        name, n = f"{_BACKUP_PREFIX}{stamp}", 0
        while os.path.exists(os.path.join(self.backup_dir, name)):
            n += 1
            name = f"{_BACKUP_PREFIX}{stamp}-{n}"
        with open(os.path.join(self.backup_dir, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        for old in self.backups()[KEEP_BACKUPS:]:
            os.remove(os.path.join(self.backup_dir, old))

    def _write(self, new_text: str, old_text: str) -> str:
        self._validate(new_text)
        self._backup(old_text)
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".local_policy.yaml.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(new_text)
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
        return _sha256(new_text)

    def _change(self, expected_sha256: str, mutate) -> str:
        with self._lock:
            old_text = self._text()
            if _sha256(old_text) != expected_sha256:
                raise PolicyConflict("the policy file changed since it was loaded")
            doc = self.load_document(old_text)
            mutate(doc)
            return self._write(self.render(doc), old_text)

    def _rule(self, doc: CommentedMap, host: str) -> CommentedMap:
        for rule_host, mapping in self._rule_maps(doc):
            if rule_host == host:
                return mapping
        raise PolicyInvalid(f"unknown host '{host}'")

    def set_mode(self, host: str, mode: str, expected_sha256: str) -> str:
        if mode not in MODES:
            raise PolicyInvalid(f"unknown mode '{mode}'")

        def mutate(doc: CommentedMap) -> None:
            rule = self._rule(doc, host)
            if "mode" in rule:
                rule["mode"] = mode
            else:
                _append_key(rule, "mode", mode)

        return self._change(expected_sha256, mutate)

    def _exception_mutation(self, host: str, exc: PolicyException):
        if exc.action not in ACTIONS:
            raise PolicyInvalid(f"invalid action '{exc.action}'")
        conditions = {k: v for k, v in exc.conditions.items() if v}
        if not conditions:
            raise PolicyInvalid("an exception needs at least one condition")
        if not exc.name:
            raise PolicyInvalid("an exception needs a name")

        def mutate(doc: CommentedMap) -> None:
            rule = self._rule(doc, host)
            existing = doc.get("exceptions")
            if any(isinstance(i, dict) and str(i.get("name")) == exc.name for i in existing or []):
                raise PolicyInvalid(f"an exception named '{exc.name}' already exists")
            item = CommentedMap()
            item["name"] = exc.name
            item["action"] = exc.action
            if exc.comment:
                item["comment"] = exc.comment
            for key, values in conditions.items():
                item[key] = CommentedSeq(values)
            if isinstance(existing, list):
                existing.append(item)
            else:
                _append_key(doc, "exceptions", CommentedSeq([item]))
            refs = rule.get("exceptions")
            if isinstance(refs, list):
                refs.append(exc.name)
            else:
                _append_key(rule, "exceptions", _flow_seq([exc.name]))

        return mutate

    def add_exception(self, host: str, exc: PolicyException, expected_sha256: str) -> str:
        return self._change(expected_sha256, self._exception_mutation(host, exc))

    def preview_exception(self, host: str, exc: PolicyException) -> str:
        """Unified diff of what add_exception would change; writes nothing."""
        mutate = self._exception_mutation(host, exc)
        old_text = self._text()
        doc = self.load_document(old_text)
        mutate(doc)
        new_text = self.render(doc)
        self._validate(new_text)
        return "\n".join(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(),
                                               "local_policy.yaml", "local_policy.yaml", n=2, lineterm=""))

    def remove_exception(self, name: str, expected_sha256: str) -> str:
        def mutate(doc: CommentedMap) -> None:
            items = doc.get("exceptions")
            index = next((i for i, item in enumerate(items or [])
                          if isinstance(item, dict) and str(item.get("name")) == name), None)
            if index is None:
                raise PolicyInvalid(f"no exception named '{name}'")
            del items[index]
            if not items:
                _delete_key(doc, "exceptions")
            for _, rule in self._rule_maps(doc):
                refs = rule.get("exceptions")
                if isinstance(refs, list) and name in [str(r) for r in refs]:
                    del refs[[str(r) for r in refs].index(name)]
                    if not refs:
                        _delete_key(rule, "exceptions")
                elif refs is not None and not isinstance(refs, list) and str(refs) == name:
                    _delete_key(rule, "exceptions")

        return self._change(expected_sha256, mutate)

    # --- backups -------------------------------------------------------------------------
    def backups(self) -> list[str]:
        """Backup names, newest first."""
        if not os.path.isdir(self.backup_dir):
            return []
        names = [n for n in os.listdir(self.backup_dir) if _BACKUP_RE.match(n)]

        def key(name: str) -> tuple[str, int]:
            suffix = name[len(_BACKUP_PREFIX):]  # YYYYmmdd-HHMMSS[-n]
            stamp, counter = suffix[:15], suffix[16:]
            return stamp, int(counter) if counter else 0

        return sorted(names, key=key, reverse=True)

    def restore(self, name: str, expected_sha256: str) -> str:
        if not _BACKUP_RE.match(name) or name not in self.backups():
            raise PolicyInvalid(f"unknown backup '{name}'")
        with open(os.path.join(self.backup_dir, name), encoding="utf-8") as fh:
            content = fh.read()
        with self._lock:
            old_text = self._text()
            if _sha256(old_text) != expected_sha256:
                raise PolicyConflict("the policy file changed since it was loaded")
            return self._write(content, old_text)
