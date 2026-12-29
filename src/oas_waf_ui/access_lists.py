"""nginx access lists: files that hold nothing but allow and deny directives, included by sites."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace

from .errors import ChangeRefused
from .textfiles import read_file

NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,60}")
_FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf")
_LINE_RE = re.compile(r"""\s*(allow|deny)\s+([^\s;#{}"']+)\s*;\s*(?:#(.*))?""")
FOLLOWS_ADMINS = "# oas-waf-ui: this list follows the admin list of the UI. Changes made here are overwritten."
_FOLLOWS_ADMINS = (  # also as versions before 1.0.0 wrote it
    FOLLOWS_ADMINS,
    "# openappsec-ui: this list follows the admin list of the UI. Changes made here are overwritten.",
)
MAX_ENTRIES = 2000
MAX_NOTE = 200
MAX_DESCRIPTION = 2000


@dataclass(frozen=True)
class Entry:
    action: str  # allow or deny
    address: str  # an address, a network, "all" or "unix:"
    note: str = ""


@dataclass(frozen=True)
class AccessList:
    name: str  # the file name without .conf
    entries: list[Entry] = field(default_factory=list)
    default: str = "deny"  # for everyone else: deny, allow, or "" when the file does not say (nginx allows)
    description: str = ""
    follows_admins: bool = False

    @property
    def everyone_else(self) -> str:
        """What happens to addresses no entry names. Entries behind an "all" never count."""
        return next((e.action for e in self.entries if e.address == "all"), self.default)


def parse(name: str, text: str) -> AccessList | None:
    """None for a file with anything else in it: it must not be edited as an access list. A comment
    on a line of its own is kept as the note of the next entry, or in the description."""
    entries: list[Entry] = []
    description: list[str] = []
    pending: list[str] = []
    follows = False
    for line in text.replace("\r\n", "\n").split("\n"):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped in _FOLLOWS_ADMINS:
            follows = True
            continue
        if stripped.startswith("#"):
            (pending if entries else description).append(stripped[1:].strip())
            continue
        m = _LINE_RE.fullmatch(line)
        if m is None:
            return None
        note = " / ".join(part for part in [*pending, (m.group(3) or "").strip()] if part)
        entries.append(Entry(m.group(1), m.group(2), note))
        pending = []
    if not entries:
        return None
    default = ""
    if entries[-1].address == "all":
        last = entries.pop()
        default = last.action
        pending = [last.note, *pending]
    description += [part for part in pending if part]
    return AccessList(name, entries, default, "\n".join(description), follows)


def render(access: AccessList) -> str:
    """The file for a list. That everyone else is allowed is not written: nginx does that anyway, and an
    "allow all" would switch off the rules after it, and the sign-in of a site with "satisfy any". Only a
    list of nothing else says so, for example against the rules of the server block."""
    lines = [FOLLOWS_ADMINS] if access.follows_admins else []
    lines += [f"# {line}".rstrip() for line in access.description.split("\n") if line.strip()]
    lines += [f"{e.action} {e.address};" + (f" # {e.note}" if e.note else "") for e in access.entries]
    if access.default == "deny" or (access.default and not access.entries):
        lines.append(f"{access.default} all;")
    return "\n".join(lines) + "\n"


def _one_line(text: str) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def _address(text: str) -> str:
    """As entered if nginx takes it as it is, else in the form nginx expects."""
    value = text.strip().lower()
    if value == "unix:":
        return value
    net = ipaddress.ip_network(value, strict=False)
    if "%" in value:  # a zone means nothing to nginx
        raise ValueError(value)
    address, _slash, length = value.partition("/")
    if length and (length != str(net.prefixlen) or ipaddress.ip_address(address) != net.network_address):
        return str(net)  # nginx takes no netmask, and warns about addresses with host bits
    return value


def from_rows(
    name: str, rows: Sequence[tuple[str, str, str]], default: str, description: str, follows_admins: bool = False
) -> tuple[AccessList, list[str]]:
    """The list a form describes, and what is wrong with it. Rows without address and note are skipped."""
    entries, errors, seen = [], [], set()
    for number, (action, address, note) in enumerate(rows, start=1):
        address, note = address.strip(), _one_line(note)
        if not address and not note:
            continue
        if action not in ("allow", "deny"):
            errors.append(f"Row {number}: choose allow or deny.")
        if address.lower() == "all":
            errors.append(f"Row {number}: use “Everyone else” below the rows instead of “all”.")
            entries.append(Entry(action, address, note))
            continue
        try:
            address = _address(address)
        except ValueError:
            errors.append(
                f"Row {number}: “{address}” is not an address or network, for example 192.0.2.7 or 192.0.2.0/24."
            )
        if len(note) > MAX_NOTE:
            errors.append(f"Row {number}: the note has more than {MAX_NOTE} characters.")
        if address in seen:
            errors.append(f"Row {number}: {address} is listed twice; nginx uses the first one.")
        seen.add(address)
        entries.append(Entry(action, address, note))
    if len(entries) > MAX_ENTRIES:
        errors.append(f"At most {MAX_ENTRIES} entries.")
    if default not in ("allow", "deny"):
        errors.append("Everyone else: choose allowed or denied.")
    lines = map(_one_line, description.replace("\r", "\n").split("\n"))
    description = "\n".join(line for line in lines if line and f"# {line}" not in _FOLLOWS_ADMINS)
    if len(description) > MAX_DESCRIPTION:
        errors.append(f"The description has more than {MAX_DESCRIPTION} characters.")
    return AccessList(name, entries, default, description, follows_admins), errors


def allows(access: AccessList, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether nginx lets this address through: the first entry that matches counts."""
    for entry in access.entries:
        if entry.address == "unix:":
            continue
        if entry.address != "all":
            try:
                net = ipaddress.ip_network(entry.address, strict=False)
            except ValueError:
                continue
            if net.version != ip.version or ip not in net:
                continue
        return entry.action == "allow"
    return access.default != "deny"


def with_admins(access: AccessList, admins: Sequence[tuple[str, str]]) -> AccessList:
    """The list as it should be when it follows these (network, label) entries."""
    entries = [Entry("allow", network, _one_line(label)[:MAX_NOTE]) for network, label in admins]
    return replace(access, entries=entries, default="deny", follows_admins=True)


def _effective_entries(access: AccessList) -> list[Entry]:
    """Entries that can still match before any 'all' entry."""
    found: list[Entry] = []
    for entry in access.entries:
        if entry.address == "all":
            break
        found.append(entry)
    return found


def combine(lists: Sequence[AccessList]) -> AccessList:
    """Merge multiple access lists into one effective list of allow/deny rules.

    Multiple allowlists (everyone_else == "deny") combine as a union with a single trailing
    "deny all;". Explicit deny rules from all lists are placed before allow rules so deny always
    wins regardless of list order (blocklists subtract from allowlists). A blocklist that also
    contains allow entries cannot be combined with other lists."""
    if not lists:
        raise ValueError("at least one access list is required")
    if len(lists) == 1:
        return lists[0]
    blocklists = [a for a in lists if a.everyone_else != "deny"]
    allowlists = [a for a in lists if a.everyone_else == "deny"]
    for block in blocklists:
        if any(e.action == "allow" for e in _effective_entries(block)):
            raise ChangeRefused(
                f"access list {block.name!r} allows everyone else and contains allow rules, so it cannot be "
                "combined with other lists"
            )
    default = "deny" if allowlists else "allow"
    denies: list[Entry] = []
    allows_list: list[Entry] = []
    seen_deny: set[str] = set()
    seen_allow: set[str] = set()
    for access in lists:
        for entry in _effective_entries(access):
            if entry.action == "deny":
                if entry.address not in seen_deny:
                    seen_deny.add(entry.address)
                    denies.append(entry)
            elif entry.address not in seen_allow:
                seen_allow.add(entry.address)
                allows_list.append(entry)
    entries = [*denies, *(e for e in allows_list if e.address not in seen_deny)]
    if len(entries) > MAX_ENTRIES:
        raise ChangeRefused(f"combined access lists exceed {MAX_ENTRIES} entries")
    names = ", ".join(_one_line(a.name) for a in lists)
    return AccessList(
        name="+".join(a.name for a in lists),
        entries=entries,
        default=default,
        description=f"Combined access lists: {names}",
    )


def read_lists(directory: str) -> list[tuple[AccessList, str]]:
    """The access lists among the .conf files of a directory, each with its text."""
    if not directory:
        return []
    try:
        filenames = sorted(os.listdir(directory))
    except OSError:
        return []
    found = []
    for filename in filenames:
        if not _FILE_RE.fullmatch(filename):
            continue
        text = read_file(os.path.join(directory, filename))
        if text is None:
            continue
        access = parse(filename[: -len(".conf")], text)
        if access is not None:
            found.append((access, text))
    return found
