"""Where access lists are used, and changing them without locking anyone out of the UI."""

from __future__ import annotations

import ipaddress
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from . import access_lists
from .access_lists import AccessList
from .proxy_hosts import (
    MAP_FILE,
    NOT_SETTLED,
    FileChange,
    ProxyHostChanged,
    ProxyHostFiles,
    _directives,
    _in_thread,
    apply_changes,
    covers_host_config,
    file_version,
    settle,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class LockoutRisk(ValueError):
    """The change denies the client, and the UI cannot see whether its own site uses the list."""


@dataclass
class Usage:
    files: list[str] = field(default_factory=list)  # names of the sites and snippets that include the list
    indirect: bool = False  # a snippet includes it, so the site of the UI may use it too
    by_ui: bool = False  # one of them serves the UI itself
    ui_found: bool = False  # the site of the UI is among the files the UI can read


@dataclass
class ListItem:
    access: AccessList
    version: str
    writable: bool
    usage: Usage


def site_texts(files: ProxyHostFiles) -> list[tuple[str, str]]:
    """(name without .conf, text) of every site the UI can read."""
    texts = []
    for directory in dict.fromkeys(d for d in (files.dir, files.extra_dir) if d):
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            if name.endswith(".conf") and name != MAP_FILE:
                text = files._read_regular(os.path.join(directory, name))
                if text is not None:
                    texts.append((name[: -len(".conf")], text))
    return texts


def snippet_texts(files: ProxyHostFiles) -> list[tuple[str, str]]:
    """(name without .conf, text) of the files beside the access lists: they may include one."""
    try:
        names = sorted(os.listdir(files.access_dir))
    except OSError:
        return []
    texts = ((n, files._read_regular(os.path.join(files.access_dir, n))) for n in names if n.endswith(".conf"))
    return [(n[: -len(".conf")], text) for n, text in texts if text is not None]


def includes(text: str, path: str) -> bool:
    """Whether a configuration includes this file, by its path, a relative path or a pattern."""
    for directive in _directives(text):
        if directive[0] == "include" and len(directive) == 2:
            pattern = directive[1] if directive[1].startswith("/") else f"*/{directive[1]}"
            if fnmatchcase(path, pattern):
                return True
    return False


def usage(files: ProxyHostFiles, name: str, ui_host: str, sites: Sequence[tuple[str, str]] | None = None,
          snippets: Sequence[tuple[str, str]] | None = None) -> Usage:
    path = files.nginx_path(files.access_dir, f"{name}.conf")
    result = Usage()
    for snippet, text in snippet_texts(files) if snippets is None else snippets:
        if snippet != name and includes(text, path):
            result.files.append(snippet)
            result.indirect = True
    for site, text in site_texts(files) if sites is None else sites:
        serves_ui = bool(ui_host) and covers_host_config(text, ui_host)
        result.ui_found |= serves_ui
        if includes(text, path):
            result.files.append(site)
            result.by_ui |= serves_ui
    return result


def list_items(files: ProxyHostFiles, ui_host: str) -> list[ListItem]:
    sites, snippets = site_texts(files), snippet_texts(files)
    return [ListItem(access, file_version(text),
                     files._is_writable(files.access_dir, os.path.join(files.access_dir, f"{access.name}.conf")),
                     usage(files, access.name, ui_host, sites, snippets))
            for access, text in access_lists.read_lists(files.access_dir)]


def list_item(files: ProxyHostFiles, name: str, ui_host: str) -> ListItem | None:
    return next((item for item in list_items(files, ui_host) if item.access.name == name), None)


async def apply_access_change(files: ProxyHostFiles, reloader, name: str, access: AccessList | None, *,
                              new: bool = False, expected: str | None = None, ui_host: str = "",
                              client: IPAddress | None = None, confirmed: bool = False,
                              test_only: bool = False) -> tuple[bool, str]:
    """Create, change or (with access None) remove an access list, see apply_changes.

    With `client`, a change is refused if it would deny that address the UI. If the UI cannot see its
    own site, it raises LockoutRisk unless the client `confirmed`."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + NOT_SETTLED
        filename = f"{name}.conf"
        path = os.path.join(files.access_dir, filename)
        if new:
            if await _in_thread(os.path.lexists, path):
                raise ValueError(f"{filename} already exists in the directory of the access lists")
            old, mode, current = None, 0o644, None
        else:
            old = await _in_thread(access_lists.read_file, path)
            current = access_lists.parse(name, old) if old is not None else None
            if current is None:
                raise ProxyHostChanged(f"{filename} was removed or is no longer an access list")
            if expected is not None and file_version(old) != expected:
                raise ProxyHostChanged(f"{filename} was changed since this page was opened")
            if not await _in_thread(files._is_writable, files.access_dir, path):
                raise PermissionError(f"{filename} is read-only")
            mode = await _in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode) or 0o644)
        used = await _in_thread(usage, files, name, ui_host)
        if access is None and used.files:
            raise ValueError(f"{name} is still used by {', '.join(used.files)}")
        if access is not None and client is not None and not access_lists.allows(access, client):
            if used.by_ui:
                raise ValueError(f"this would lock you out: the site of this UI uses {name}, and your address "
                                 f"{client} would no longer be allowed")
            unsure = used.indirect or not used.ui_found
            if unsure and current is not None and access_lists.allows(current, client) and not confirmed:
                raise LockoutRisk(f"Your address {client} would no longer be allowed by {name}. The UI cannot tell "
                                  "whether its own site uses this list, so this may lock you out.")
        text = access_lists.render(access) if access is not None else None
        change = FileChange(files.access_dir, filename, old, text, mode, loaded=bool(used.files))
        return await apply_changes(files, reloader, name, [change], test_only=test_only)


async def follow_admins(files: ProxyHostFiles, reloader, admins: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Bring the lists that follow the admin list up to date; {name: what went wrong}. An empty admin
    list is not taken over, it would deny everyone."""
    failed: dict[str, str] = {}
    if not admins:
        return failed
    for access, text in await _in_thread(access_lists.read_lists, files.access_dir):
        if not access.follows_admins:
            continue
        wanted = access_lists.with_admins(access, admins)
        if wanted == access:
            continue
        try:
            ok, output = await apply_access_change(files, reloader, access.name, wanted, expected=file_version(text))
        except (OSError, ValueError) as exc:
            ok, output = False, str(exc)
        if not ok:
            failed[access.name] = output
    return failed
