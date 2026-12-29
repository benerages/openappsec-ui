"""A change from start to end: test it, write it, have nginx load it, and put the old files back
when that is not confirmed."""

from __future__ import annotations

import logging
import os
import stat
from collections.abc import Callable, Sequence

from ..errors import ChangeRefused
from ..textfiles import read_regular
from ..threads import in_thread
from .files import FileChange, ProxyHostChanged, ProxyHostFiles
from .model import file_version
from .reload import MIN_SECONDS_TO_APPLY, Watcher, time_left
from .site import ProxyHost, parse_host_file
from .text import covers_host_config, has_default_server, server_names

log = logging.getLogger(__name__)


async def settle(files: ProxyHostFiles, reloader: Watcher) -> tuple[bool | None, str]:
    """Undo a change that was not confirmed, and have nginx load the files from before it. The
    record is removed only when the watcher confirms. It answers requests one after the other, so
    then no earlier request is still at work. To be called with files.lock held.
    (True, ...) settled or nothing to do, otherwise the answer of Reloader.reload."""
    if await in_thread(files.restore) is None:
        return True, ""
    ok, output = await reloader.reload()
    if ok:
        await in_thread(files.finish)
    return ok, output


NOT_SETTLED = (
    "\noas-waf-control: an earlier change was undone, and nginx has not confirmed that it loaded the files "
    "from before it. No other change is made until it does."
)
NOT_TESTED = (
    "oas-waf-control: nginx has not confirmed an earlier change yet, so nothing can be tested now. The nginx "
    "page shows when that is done."
)


async def blocked(files: ProxyHostFiles, reloader: Watcher, test_only: bool) -> str | None:
    """Why no change can be made now, None if nothing is in the way. A test changes nothing, so it
    does not undo an unfinished change either, it waits for that."""
    if test_only:
        return None if await in_thread(files.unsettled) is None else NOT_TESTED
    settled, output = await settle(files, reloader)
    return None if settled else output + NOT_SETTLED


def _with_clashes(output: str, names: Sequence[str]) -> str:
    clashes = [n for n in names if f'conflicting server name "{n}"' in output]
    if not clashes:
        return output
    return output + (
        f"\noas-waf-control: another server block uses the same host name ({', '.join(clashes)}), so "
        "nginx would ignore one of them."
    )


async def apply_changes(
    files: ProxyHostFiles,
    reloader: Watcher,
    label: str,
    changes: Sequence[FileChange],
    names: Sequence[str] = (),
    test_only: bool = False,
    guard: Callable[[], None] | None = None,
) -> tuple[bool, str]:
    """Test the changes in a copy of the configuration, then write them and have nginx load them.
    If the test fails, nothing is written. Without a confirmation, and on any error, the files are
    put back (see settle). Returns (ok, nginx output). With `test_only` it ends after the test.

    `names`: host names that no other server block may use. To be called with files.lock held and
    earlier changes settled. `guard` is called after the test and raises if the change is no longer wanted."""
    changes = sorted(changes, key=lambda c: c.new is None)  # a host that moves is there before it goes
    ok, output = await reloader.check(files, changes, names)
    if not ok or test_only:
        return bool(ok), _with_clashes(output, names)
    for change in changes:  # the test took a moment, and others may edit these files too
        if not await in_thread(files.unchanged, change):
            raise ProxyHostChanged(f"{change.filename} was changed by someone else during the test")
    if guard is not None:
        await in_thread(guard)
    left = time_left()
    if left is not None and left < MIN_SECONDS_TO_APPLY:
        return False, (
            "oas-waf-control: the test took most of the time a page waits, so nothing was written. Try again."
        )
    files.applying = True
    try:
        await in_thread(files.begin, label, changes)
        await in_thread(files.put_all, label, changes)
        ok, output = await reloader.reload(names)
        if ok:
            await in_thread(files.finish)
            return True, output
    except BaseException:
        try:  # at once, as far as possible; the record stays until settle() has a confirmation
            await in_thread(files.restore)
            await reloader.request()
        except (OSError, ValueError):
            log.exception("undoing the change of %s failed; it is tried again", label)
        raise
    finally:
        files.applying = False
    output = _with_clashes(output, names)
    # also after a refusal: something else may have reloaded nginx while the change was in place
    settled, settle_output = await settle(files, reloader)
    if settled is None:
        output += (
            "\noas-waf-control: the previous files are back, but the watcher did not answer, so nginx "
            "may still run the changed configuration. oas-waf-control keeps trying to reload it."
        )
    elif not settled:
        output += "\noas-waf-control: reloading the previous files failed too:\n" + settle_output
    return False, output


async def apply_change(
    files: ProxyHostFiles,
    reloader: Watcher,
    host: str,
    content: str | Callable[[], str] | None,
    new: bool = False,
    expected: str | None = None,
    test_only: bool = False,
    guard: Callable[[ProxyHost | None], None] | None = None,
) -> tuple[bool, str]:
    """Write (or with content None remove) a host's file, see apply_changes. A function is asked for the
    text under the lock: what it reads, such as access lists, cannot change until the file is written.

    Checked under the lock: an earlier change must be settled; with `new` the host must not exist
    yet; otherwise it must be a file the UI wrote, and with `expected` (see file_version) still the
    one the request was based on. `guard` gets the host as it is now and raises to refuse the change."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        old = await in_thread(files.read_raw, host)
        current = parse_host_file(old, host) if old is not None else None
        if new and old is not None:
            raise ChangeRefused(
                f"{host} already exists"
                if current is not None
                else f"{host}.conf exists in the proxy host directory and was not written by oas-waf-control"
            )
        if not new:
            if old is None or current is None:
                raise ProxyHostChanged(f"{host} was removed or replaced in the meantime")
            if expected is not None and file_version(old) != expected:
                raise ProxyHostChanged(f"{host} was changed since this page was opened")
        if guard is not None:
            await in_thread(guard, current)
        text = await in_thread(content) if callable(content) else content
        changes = [FileChange(files.dir, f"{host}.conf", old, text)]
        if text is not None:
            changes = [*files.map_change(), *changes]
        names = server_names(text) if text is not None else []  # a removal cannot cause a name clash
        return await apply_changes(files, reloader, host, changes, names, test_only)


async def manual_file(
    files: ProxyHostFiles, filename: str, expected: str | None, *, check_writable: bool
) -> tuple[str, str]:
    """The path and text of a hand-written file in OAS_CONTROL_PROXY_EXTRA_CONF_DIR that a change is about to
    replace or remove; with files.lock held. Raises ProxyHostChanged if it is gone, written by the
    UI or not of version `expected` (None: any), and PermissionError if `check_writable` and the UI
    may not write it."""
    path = files.manual_path(filename)
    old = await in_thread(read_regular, path)
    if old is None:
        raise ProxyHostChanged(f"{filename} was removed or is no longer a regular file")
    if files.is_managed_in_extra(filename, old):
        raise ProxyHostChanged(f"{filename} is managed by oas-waf-control; edit it from the list of hosts")
    if expected is not None and file_version(old) != expected:
        raise ProxyHostChanged(f"{filename} was changed since this page was opened")
    if check_writable and not await in_thread(files.is_writable, files.extra_dir, path):
        raise PermissionError(f"{filename} is read-only")
    return path, old


def manual_refusal(old: str, text: str | None, ui_host: str) -> str:
    """Why changing a hand-written file from `old` to `text` (None: removing it) is refused, as the
    rest of a sentence that starts with its name; "" if it is not. Its pages check this before they
    ask, to answer on the form; apply_manual_change checks it again under the lock."""
    if text is None:
        if ui_host and covers_host_config(old, ui_host):
            return f"serves this UI ({ui_host}) and cannot be removed from here"
        if has_default_server(old):
            return "defines a default_server block and cannot be removed from here"
    elif ui_host and covers_host_config(old, ui_host) and not covers_host_config(text, ui_host):
        return f"serves this UI ({ui_host}), and the edited configuration no longer matches {ui_host}"
    return ""


async def apply_manual_change(
    files: ProxyHostFiles,
    reloader: Watcher,
    filename: str,
    text: str | None,
    *,
    expected: str | None = None,
    ui_host: str = "",
    check_writable: bool = False,
    test_only: bool = False,
) -> tuple[bool, str]:
    """Update or remove an existing hand-written nginx .conf file in OAS_CONTROL_PROXY_EXTRA_CONF_DIR, see
    apply_changes."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only):
            return False, reason
        path, old = await manual_file(files, filename, expected, check_writable=check_writable)
        if reason := manual_refusal(old, text, ui_host):
            raise ChangeRefused(f"{filename} {reason}")
        mode = await in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode) or 0o644)
        # Only check server names newly added by this edit so existing catch-all (_) or pre-existing
        # configs can still be edited safely.
        old_names = set(server_names(old))
        names = [n for n in server_names(text) if n != "_" and n not in old_names] if text is not None else []
        return await apply_changes(
            files, reloader, filename, [FileChange(files.extra_dir, filename, old, text, mode)], names, test_only
        )


async def reload_nginx(files: ProxyHostFiles, reloader: Watcher) -> tuple[bool, str]:
    """Ask the watcher in the nginx container to run nginx -t and reload nginx."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + (
                "\noas-waf-control: an earlier change was undone, and nginx has not confirmed that "
                "it loaded the files from before it."
            )
        ok, output = await reloader.reload()
        return bool(ok), output
