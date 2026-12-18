"""Where access lists are used, and changing them without locking anyone out of the UI."""

from __future__ import annotations

import ipaddress
import os
import posixpath
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from . import access_lists
from .access_lists import AccessList
from .errors import ChangeRefused
from .nginx_syntax import ParseError, Statement, parse
from .proxy_hosts import (
    MAP_FILE,
    FileChange,
    ProxyHostChanged,
    ProxyHostFiles,
    Watcher,
    apply_changes,
    blocked,
    covers_host_config,
    directives,
    file_version,
)
from .site_text import MAX_SNIPPET
from .textfiles import read_file, read_regular
from .threads import in_thread

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class LockoutRisk(ChangeRefused):
    """The change denies the client, and the UI does not see its own site among the users of the list."""


@dataclass
class Usage:
    files: list[str] = field(default_factory=list)  # names of the sites and snippets that include the list
    by_ui: bool = False  # one of them serves the UI itself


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
                text = read_regular(os.path.join(directory, name))
                if text is not None:
                    texts.append((name[: -len(".conf")], text))
    return texts


def snippet_files(files: ProxyHostFiles) -> list[tuple[str, str]]:
    """(name, text) of the files beside the access lists: they may include one."""
    try:
        names = sorted(os.listdir(files.access_dir))
    except OSError:
        return []
    texts = []
    for name in names:
        path = os.path.join(files.access_dir, name)
        try:
            small = os.lstat(path).st_size <= MAX_SNIPPET
        except OSError:
            continue
        text = read_regular(path) if small else None
        if text is not None:
            texts.append((name, text))
    return texts


def include_matches(include: str, path: str) -> bool:
    """Whether the argument of an include stands for this file. It may be a pattern, a relative path
    (the UI does not know where nginx.conf is, so any start matches) or written with // and /./."""
    patterns = [part for part in posixpath.normpath(include).split("/") if part and part != ".."]
    parts = posixpath.normpath(path).strip("/").split("/")
    if len(patterns) > len(parts) or (include.startswith("/") and len(patterns) != len(parts)):
        return False
    return all(map(fnmatchcase, reversed(parts), reversed(patterns)))  # * does not match a slash


def includes(text: str, path: str) -> bool:
    """Whether a configuration includes this file."""
    return any(d[0] == "include" and len(d) == 2 and include_matches(d[1], path) for d in directives(text))


def used_by_host(text: str, host: str, paths: Sequence[str]) -> bool:
    """Whether a site that includes one of these files does so where it serves this host: in a server
    block of that name, or outside of all server blocks. If that is not clear, the answer is yes."""
    if not host or not covers_host_config(text, host):
        return False
    try:
        top = parse(text)
    except ParseError:
        return True

    def concerns(s: Statement) -> bool:
        if s.values[0] == "server" and s.body is not None:
            block = text[s.start : s.end]
            named = any(c.values[0] == "server_name" for c in s.children)
            return (not named or covers_host_config(block, host)) and any(includes(block, path) for path in paths)
        if s.body is not None:
            return any(map(concerns, s.children))
        return s.values[0] == "include" and any(includes(text[s.start : s.end], path) for path in paths)

    return any(map(concerns, top))


def usage(
    files: ProxyHostFiles,
    name: str,
    ui_host: str,
    sites: Sequence[tuple[str, str]] | None = None,
    snippets: Sequence[tuple[str, str]] | None = None,
) -> Usage:
    root = files.settings.proxy_access_path
    result = Usage()
    rest = {f: text for f, text in (snippet_files(files) if snippets is None else snippets) if f != f"{name}.conf"}
    paths, new = [], [f"{name}.conf"]  # the list, the snippets that include it, those that include them, ...
    while new:
        paths += [f"{root}/{f}" for f in new]
        new = [f for f, text in rest.items() if any(includes(text, path) for path in paths)]
        for f in new:
            del rest[f]
            result.files.append(f.removesuffix(".conf"))
    for site, text in site_texts(files) if sites is None else sites:
        if any(includes(text, path) for path in paths):
            result.files.append(site)
            result.by_ui |= used_by_host(text, ui_host, paths)
    return result


def list_items(files: ProxyHostFiles, ui_host: str) -> list[ListItem]:
    sites, snippets = site_texts(files), snippet_files(files)
    return [
        ListItem(
            access,
            file_version(text),
            files.is_writable(files.access_dir, os.path.join(files.access_dir, f"{access.name}.conf")),
            usage(files, access.name, ui_host, sites, snippets),
        )
        for access, text in access_lists.read_lists(files.access_dir)
    ]


def list_item(files: ProxyHostFiles, name: str, ui_host: str) -> ListItem | None:
    return next((item for item in list_items(files, ui_host) if item.access.name == name), None)


async def apply_access_change(
    files: ProxyHostFiles,
    reloader: Watcher,
    name: str,
    access: AccessList | None,
    *,
    new: bool = False,
    expected: str | None = None,
    ui_host: str = "",
    client: IPAddress | None = None,
    confirmed: bool = False,
    test_only: bool = False,
    guard: Callable[[], None] | None = None,
) -> tuple[bool, str]:
    """Create, change or (with access None) remove an access list, see apply_changes.

    With `client`, a change is refused if it would deny that address and the UI's own site uses the
    list. Otherwise it raises LockoutRisk, unless the client `confirmed`: the site may be configured
    where the UI does not see it."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        filename = f"{name}.conf"
        if filename == MAP_FILE:
            raise ChangeRefused(f"{name} is a name the UI uses itself")
        path = os.path.join(files.access_dir, filename)
        if new:
            if await in_thread(os.path.lexists, path):
                raise ChangeRefused(f"{filename} already exists in the directory of the access lists")
            old, mode, current = None, 0o644, None
        else:
            old = await in_thread(read_file, path)
            current = access_lists.parse(name, old) if old is not None else None
            if old is None or current is None:
                raise ProxyHostChanged(f"{filename} was removed or is no longer an access list")
            if expected is not None and file_version(old) != expected:
                raise ProxyHostChanged(f"{filename} was changed since this page was opened")
            if not await in_thread(files.is_writable, files.access_dir, path):
                raise PermissionError(f"{filename} is read-only")
            mode = await in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode) or 0o644)
        used = await in_thread(usage, files, name, ui_host)
        if access is None and used.files:
            raise ChangeRefused(f"{name} is still used by {', '.join(used.files)}")
        if access is not None and client is not None and not access_lists.allows(access, client):
            if used.by_ui:
                raise ChangeRefused(
                    f"this would lock you out: the site of this UI uses {name}, and your address "
                    f"{client} would no longer be allowed"
                )
            if current is not None and access_lists.allows(current, client) and not confirmed:
                raise LockoutRisk(
                    f"Your address {client} would no longer be allowed by {name}. The UI does not "
                    "see that its own site uses this list, but it may be configured somewhere else. "
                    "Then this would lock you out."
                )
        text = access_lists.render(access) if access is not None else None
        change = FileChange(
            files.access_dir,
            filename,
            old,
            text,
            mode,
            need="unused" if access is None else "loaded" if used.files else "any",
        )
        return await apply_changes(files, reloader, name, [change], test_only=test_only, guard=guard)


def behind(directory: str, admins: Sequence[tuple[str, str]]) -> list[tuple[AccessList, str]]:
    """The lists that follow the admin list and do not hold its addresses, each with its text."""
    return [
        (access, text)
        for access, text in access_lists.read_lists(directory)
        if access.follows_admins and access_lists.with_admins(access, admins) != access
    ]


async def follow_admins(
    files: ProxyHostFiles, reloader: Watcher, admins_now: Callable[[], Sequence[tuple[str, str]]]
) -> dict[str, str]:
    """Bring the lists that follow the admin list up to date; {name: what went wrong}. An empty admin
    list is not taken over, it would deny everyone. The admin list is asked for again after the test,
    so that an address removed from it meanwhile is not allowed after all."""
    failed: dict[str, str] = {}
    admins = await in_thread(admins_now)

    def still_wanted() -> None:
        if list(admins_now()) != list(admins):
            raise ProxyHostChanged("the admin list was changed meanwhile")

    for access, text in await in_thread(behind, files.access_dir, admins):
        if not admins:
            failed[access.name] = "The admin list is empty. The list was left as it is, or it would deny everyone."
            continue
        wanted = access_lists.with_admins(access, admins)
        try:
            ok, output = await apply_access_change(
                files, reloader, access.name, wanted, expected=file_version(text), guard=still_wanted
            )
        except (OSError, ValueError) as exc:
            ok, output = False, str(exc)
        if not ok:
            failed[access.name] = output
    return failed
