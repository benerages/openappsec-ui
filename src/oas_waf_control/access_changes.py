"""Where access lists are used, and changing them without locking anyone out of the UI."""

from __future__ import annotations

import ipaddress
import os
import posixpath
import secrets
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import lru_cache

from . import access_lists
from .access_lists import AccessList
from .errors import ChangeRefused
from .nginx_syntax import ParseError, Statement, parse
from .proxy_hosts import (
    MAP_FILES,
    Access,
    FileChange,
    ProxyHost,
    ProxyHostChanged,
    ProxyHostFiles,
    Watcher,
    access_choices,
    apply_changes,
    blocked,
    covers_host_config,
    current_access,
    directives,
    file_version,
    open_to_all,
    parse_host_file,
    render,
    resolved_access,
)
from .site_text import MAX_SNIPPET
from .textfiles import read_file, read_regular
from .threads import in_thread

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class LockoutRisk(ChangeRefused):
    """The change denies the client, and the UI does not see its own site among the users of the list."""


@dataclass
class Usage:
    files: list[str] = field(default_factory=list)  # names of the sites and snippets that use the list
    by_ui: bool = False  # one of them serves the UI itself
    included: bool = False  # at least one file includes the list directly or through a snippet
    by_ui_include: bool = False  # the UI's own site includes the list directly or through a snippet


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
            if name.endswith(".conf") and name not in MAP_FILES:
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


@lru_cache(maxsize=512)
def include_arguments(text: str) -> tuple[str, ...]:
    """What a configuration includes. Kept, as every list is looked for in the same files."""
    return tuple(d[1] for d in directives(text) if d[0] == "include" and len(d) == 2)


def includes(text: str, path: str) -> bool:
    """Whether a configuration includes this file."""
    return any(include_matches(argument, path) for argument in include_arguments(text))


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


def _norm_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _choice_keys(files: ProxyHostFiles, name: str, choices: Sequence[Access] | None = None) -> set[str]:
    """Access choice keys that correspond to the access list `name` in OAS_CONTROL_PROXY_ACCESS_DIR."""
    all_choices = access_choices(files.settings) if choices is None else choices
    return {c.key for c in all_choices if c.list_name == name} | {f"file:{name}"}


def _site(text: str, name: str, choices: Sequence[Access]) -> ProxyHost | None:
    host = parse_host_file(text, name)
    return current_access(host, choices) if host is not None else None


def usage(
    files: ProxyHostFiles,
    name: str,
    ui_host: str,
    sites: Sequence[tuple[str, str]] | None = None,
    snippets: Sequence[tuple[str, str]] | None = None,
    choices: Sequence[Access] | None = None,
) -> Usage:
    ui_host = _norm_host(ui_host)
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
    all_choices = access_choices(files.settings) if choices is None else choices
    choice_keys = _choice_keys(files, name, all_choices)
    for site, text in site_texts(files) if sites is None else sites:
        is_included = any(includes(text, path) for path in paths)
        host = _site(text, site, all_choices)
        in_marker = host is not None and bool(set(host.accesses) & choice_keys)
        if is_included or in_marker:
            if site not in result.files:
                result.files.append(site)
            if is_included:
                result.included = True
                ui_inc = used_by_host(text, ui_host, paths)
                result.by_ui |= ui_inc
                result.by_ui_include |= ui_inc
            if (
                in_marker
                and ui_host
                and host is not None
                and (host.host == ui_host or covers_host_config(text, ui_host))
            ):
                result.by_ui = True
    return result


def list_items(files: ProxyHostFiles, ui_host: str) -> list[ListItem]:
    sites, snippets = site_texts(files), snippet_files(files)
    choices = access_choices(files.settings)
    return [
        ListItem(
            access,
            file_version(text),
            files.is_writable(files.access_dir, os.path.join(files.access_dir, f"{access.name}.conf")),
            usage(files, access.name, ui_host, sites, snippets, choices),
        )
        for access, text in access_lists.read_lists(files.access_dir)
    ]


def list_item(files: ProxyHostFiles, name: str, ui_host: str) -> ListItem | None:
    return next((item for item in list_items(files, ui_host) if item.access.name == name), None)


def _ui_still_allowed(
    files: ProxyHostFiles,
    name: str,
    access: AccessList,
    ui_host: str,
    used: Usage,
    client: IPAddress,
    choices: Sequence[Access] | None = None,
) -> bool | None:
    """Whether `client` is still allowed on the UI's own site after replacing `name` with `access`.

    Returns True if allowed, False if denied, or None if a combined UI site references another list
    whose rules the UI cannot read."""
    ui_host = _norm_host(ui_host)
    if used.by_ui_include and not access_lists.allows(access, client):
        return False
    if ui_host:
        all_choices = access_choices(files.settings) if choices is None else choices
        by_key = {c.key: c for c in all_choices}
        keys = _choice_keys(files, name, all_choices)
        for site, text in site_texts(files):
            host = _site(text, site, all_choices)
            if host is None or not host.holds_rules or not (set(host.accesses) & keys):
                continue
            if host.host != ui_host and not covers_host_config(text, ui_host):
                continue
            try:
                combined = resolved_access(host.accesses, files.settings, overrides={name: access}, choices=by_key)
            except ChangeRefused as exc:
                raise ChangeRefused(
                    f"{host.host} combines {name} with other lists and cannot be updated: {exc}"
                ) from exc
            if combined is None:
                return None
            if not access_lists.allows(combined, client):
                return False
    return True


def _affected_site_changes(
    files: ProxyHostFiles,
    name: str,
    access: AccessList,
    choices: Sequence[Access],
) -> tuple[list[FileChange], list[str]]:
    """Managed multi-list sites that use `name` and need to be re-rendered with its new rules; and why
    others cannot be. `choices` must offer the list itself, also if it is only being created."""
    if not os.path.isdir(files.dir):
        return [], []
    keys = _choice_keys(files, name, choices)
    changes: list[FileChange] = []
    refused: list[str] = []
    for host, _version in files.entries(choices):
        if not host.holds_rules or not (set(host.accesses) & keys):
            continue
        old_text = files.read_raw(host.host)
        if old_text is None:
            continue
        try:
            if render(host, files.settings, {name: access}, choices) == old_text:
                continue
            new_text = render(replace(host, rev=secrets.token_hex(8)), files.settings, {name: access}, choices)
        except ValueError as exc:
            refused.append(f"{host.host} combines {name} with other lists and cannot be updated: {exc}")
            continue
        changes.append(FileChange(files.dir, f"{host.host}.conf", old_text, new_text))
    return changes, refused


def _opened_sites(files: ProxyHostFiles, written: AccessList, choices: Sequence[Access]) -> list[str]:
    """Managed sites whose sign-in would ask nobody any more with this list, see open_to_all."""
    if written.everyone_else != "allow":
        return []
    keys, by_key = _choice_keys(files, written.name, choices), {c.key: c for c in choices}
    return [
        host.host
        for host, _version in files.entries(choices)
        if set(host.accesses) & keys and open_to_all(host, files.settings, by_key, {written.name: written})
    ]


def _outdated_sites(files: ProxyHostFiles, access: AccessList) -> tuple[bool, list[str]]:
    """Whether a site that combines this unchanged list has other rules than it should; and why sites
    cannot be updated. Only the rules count: a new version of the UI does not rewrite every site."""

    def rules(text: str) -> list[list[str]]:
        return [d for d in directives(text) if d[0] in ("allow", "deny")]

    choices = access_choices(files.settings)
    changes, refused = _affected_site_changes(files, access.name, access, choices)
    return any(rules(c.old or "") != rules(c.new or "") for c in changes), refused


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
    left_out: list[str] | None = None,
) -> tuple[bool, str]:
    """Create, change or (with access None) remove an access list, see apply_changes.

    With `client`, a change is refused if it would deny that address and the UI's own site uses the
    list. Otherwise it raises LockoutRisk, unless the client `confirmed`: the site may be configured
    where the UI does not see it. Managed sites that combine this list with others are updated in
    the same atomic change. One that cannot be updated refuses it, or with `left_out` keeps its rules
    and is named there."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        filename = f"{name}.conf"
        if filename in MAP_FILES:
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
        choices = await in_thread(access_choices, files.settings, name if access is not None else "")
        used = await in_thread(usage, files, name, ui_host, None, None, choices)
        if access is None and used.files:
            sites = ", ".join(used.files)
            raise ChangeRefused(
                f"{name} is still used by {sites}; remove it there first before deleting this access list"
            )
        if access is not None and client is not None:
            if used.by_ui:
                allowed = await in_thread(_ui_still_allowed, files, name, access, ui_host, used, client, choices)
                if allowed is False:
                    raise ChangeRefused(
                        f"this would lock you out: the site of this UI uses {name}, and your address "
                        f"{client} would no longer be allowed"
                    )
                if allowed is None and not confirmed:
                    raise LockoutRisk(
                        f"The site of this UI combines {name} with another access list whose rules the UI cannot "
                        f"read. If the combined rules do not allow your address {client}, this would lock you out."
                    )
            elif (
                not access_lists.allows(access, client)
                and current is not None
                and access_lists.allows(current, client)
                and not confirmed
            ):
                raise LockoutRisk(
                    f"Your address {client} would no longer be allowed by {name}. The UI does not "
                    "see that its own site uses this list, but it may be configured somewhere else. "
                    "Then this would lock you out."
                )
        text = access_lists.render(access) if access is not None else None
        written = access_lists.parse(name, text) if text is not None else None
        if written is not None and (opened := await in_thread(_opened_sites, files, written, choices)):
            raise ChangeRefused(
                f"{', '.join(opened)} would let everyone in without signing in: with satisfy any, the access list is "
                f"enough there, and without entries {name} allows everyone. Keep an entry, or take the list or "
                "satisfy any out of the site first"
            )
        change = FileChange(
            files.access_dir,
            filename,
            old,
            text,
            mode,
            need="unused" if access is None else "loaded" if used.included else "any",
        )
        site_changes: list[FileChange] = []
        if access is not None:
            site_changes, refused = await in_thread(_affected_site_changes, files, name, access, choices)
            if refused and left_out is None:
                raise ChangeRefused("; ".join(refused))
            if left_out is not None:
                left_out += refused
        return await apply_changes(files, reloader, name, [change, *site_changes], test_only=test_only, guard=guard)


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

    for access, text in await in_thread(access_lists.read_lists, files.access_dir):
        if not access.follows_admins:
            continue
        wanted = access_lists.with_admins(access, admins)
        if wanted == access:
            outdated, refused = await in_thread(_outdated_sites, files, access)
            if refused:
                failed[access.name] = "\n".join(refused)
            if not outdated:
                continue
        elif not admins:
            failed[access.name] = "The admin list is empty. The list was left as it is, or it would deny everyone."
            continue
        left_out: list[str] = []
        try:
            ok, output = await apply_access_change(
                files,
                reloader,
                access.name,
                wanted,
                expected=file_version(text),
                guard=still_wanted,
                left_out=left_out,
            )
        except (OSError, ValueError) as exc:
            ok, output = False, str(exc)
        if not ok:
            failed[access.name] = output
        elif left_out:
            failed[access.name] = "\n".join(left_out)
    return failed
