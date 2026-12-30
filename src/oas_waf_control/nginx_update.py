"""Bringing all nginx files up to date together, those of the form and those written by hand.

nginx does not start while one of them has a directive that its module does not know, and then the UI cannot be
reached through it. So this is also a command, for before the start of a new nginx image:

    python -m oas_waf_control.nginx_update          # changes the files and keeps copies
    python -m oas_waf_control.nginx_update --check  # only says what it would change
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import stat
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from .config import Settings
from .errors import ChangeRefused
from .proxy_hosts import (
    MAP_FILES,
    FileChange,
    ProxyHost,
    ProxyHostFiles,
    Watcher,
    apply_changes,
    blocked,
    lifted_waf,
    parse_host_file,
    render,
)
from .proxy_hosts.older import converted, outdated, silent, switched_on
from .textfiles import read_regular
from .threads import in_thread

OLD, SILENT = "old", "silent"  # what to change: what is out of date, or sites that do not say "waf on;"
LABEL = "all nginx files"


@dataclass
class Plan:
    changes: list[FileChange] = field(default_factory=list)
    refused: list[tuple[str, str]] = field(default_factory=list)  # (file, why it cannot be changed here)

    @property
    def names(self) -> list[str]:
        """The files with sites or snippets, without those that only the UI uses."""
        return [change.filename for change in self.changes if change.filename not in MAP_FILES]


def _texts(files: ProxyHostFiles) -> Iterator[tuple[str, str, str]]:
    """(directory, name, text) of each file that nginx may read and the UI knows."""
    seen = set()
    for directory in (files.dir, files.extra_dir, files.access_dir):
        if not directory or os.path.realpath(directory) in seen or not os.path.isdir(directory):
            continue
        seen.add(os.path.realpath(directory))
        for name in sorted(os.listdir(directory)):
            if name.endswith(".conf") and name not in MAP_FILES:
                text = read_regular(os.path.join(directory, name))
                if text is not None:
                    yield directory, name, text


def _host_text(h: ProxyHost, settings: Settings) -> str:
    h = replace(h, custom_server=converted(h.custom_server), custom_location=converted(h.custom_location))
    return render(replace(lifted_waf(h, settings), rev=secrets.token_hex(8)), settings)


def plan(files: ProxyHostFiles, what: str = OLD) -> Plan:
    found = Plan()
    has_hosts = False
    for directory, name, text in _texts(files):
        if not (outdated(text) if what == OLD else silent(text)):
            continue
        path = os.path.join(directory, name)
        h = parse_host_file(text, name.removesuffix(".conf")) if directory != files.access_dir else None
        try:
            if what == SILENT:
                new = switched_on(text)
            else:
                new = _host_text(h, files.settings) if h else converted(text)
            has_hosts |= h is not None
            if not files.is_writable(directory, path):
                raise ChangeRefused("it is read-only for the UI (UID 10001)")
        except ChangeRefused as exc:  # also a ParseError
            found.refused.append((name, str(exc)))
            continue
        mode = stat.S_IMODE(os.stat(path).st_mode)
        found.changes.append(FileChange(directory, name, text, new, mode, need="any"))
    if has_hosts or any("$oas_control_connection" in (change.new or "") for change in found.changes):
        found.changes += files.map_change()
    old_map = os.path.join(files.dir, MAP_FILES[1])
    unused = read_regular(old_map) if what == OLD and not found.refused else None
    if unused is not None:
        found.changes.append(FileChange(files.dir, MAP_FILES[1], unused, None, need="any"))
    return found


def keep_copies(files: ProxyHostFiles, changes: list[FileChange], now: datetime | None = None) -> str:
    """Copies of the files as they are, in a directory of their own; its path."""
    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H%M%SZ")
    root = os.path.join(files.settings.data_dir, "nginx-files", stamp)
    for change in changes:
        if change.old is not None:
            directory = os.path.join(root, os.path.basename(change.dir))
            os.makedirs(directory, mode=0o700, exist_ok=True)
            shutil.copy2(os.path.join(change.dir, change.filename), directory)
    return root


async def update_files(files: ProxyHostFiles, reloader: Watcher, what: str) -> tuple[bool, str]:
    """Change them all, with the test and the way back of every other change (see apply_changes)."""
    async with files.lock:
        if reason := await blocked(files, reloader, test_only=False):
            return False, reason
        found = await in_thread(plan, files, what)
        if not found.changes:
            raise ChangeRefused("there is nothing to change any more")
        await in_thread(keep_copies, files, found.changes)
        return await apply_changes(files, reloader, LABEL, found.changes)


def write_untested(files: ProxyHostFiles, changes: list[FileChange]) -> None:
    """For an nginx that does not run: all of them or none."""
    files.begin(LABEL, changes)
    try:
        files.put_all(LABEL, changes)
    except BaseException:
        files.restore()
        files.finish()
        raise
    files.finish()


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m oas_waf_control.nginx_update", description=(__doc__ or "").split("\n")[0]
    )
    parser.add_argument("--check", action="store_true", help="change nothing")
    parser.add_argument(
        "--waf-on",
        action="store_true",
        help='write "waf on;" into server blocks that do not say whether their requests are checked',
    )
    options = parser.parse_args(arguments)
    try:
        settings = Settings.from_env(os.environ)
    except ValueError as exc:
        print(f"The settings cannot be used: {exc}", file=sys.stderr)
        return 1
    if not settings.proxy_conf_dir:
        print("OAS_CONTROL_PROXY_CONF_DIR is not set, so there are no files to look at.")
        return 0
    files = ProxyHostFiles(settings)
    if (unsettled := files.unsettled()) is not None:
        print(f"A change of {unsettled} was not finished. Start the UI and nginx first, so that it is undone.")
        return 1
    found = plan(files, SILENT if options.waf_on else OLD)
    for name, why in found.refused:
        print(f"{name}: cannot be changed here: {why}", file=sys.stderr)
    for name in found.names:
        print(f"{name}: {'would change' if options.check else 'changed'}")
    if not found.changes and not found.refused:
        print("All files are up to date.")
    if found.changes and not options.check:
        copies = keep_copies(files, found.changes)
        write_untested(files, found.changes)
        print(f"The files from before are in {copies}. nginx reads the new ones when it starts or reloads.")
    return 1 if found.refused else 0


if __name__ == "__main__":
    sys.exit(main())
