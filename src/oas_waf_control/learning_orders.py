"""What a person tells the agent to forget: a file of its own beside the policy.

{"version": 1, "sites": {asset: {"begin": time, "fields": {key of a field: time}}}}

What was learned before `begin` goes, for a field what was learned before its time. The agent does each order once and
says so in its line about the site, see learned.py. Times are in UTC."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

from .learned import KEY_PATTERN
from .proxy_hosts.files import sync_dir
from .textfiles import read_file
from .timefmt import normalize_ts, parse_agent_time, to_agent_ts

NAME = "learning.json"
VERSION = 1
# the agent reads no more
MOST_BYTES = 1024 * 1024
MOST_SITES = 10_000
MOST_FIELDS = 1000
NAME_BYTES = 4096  # of an asset
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"  # the only one that it reads
KEPT_DAYS = 90
ANSWER_TAKES = timedelta(minutes=2)
# the agent does no order that is more than five minutes ahead of its clock
MOST_AHEAD = timedelta(minutes=4)

WAITS, LATE, DONE, REFUSED = "waits", "late", "done", "refused"

# what the agent has done: asset -> key of a field, "" for all of it -> the time of the order
type AllDone = Mapping[str, Mapping[str, str]]
NOTHING_DONE: AllDone = MappingProxyType({})

_LOCK = threading.Lock()


class OrdersUnreadable(Exception):
    """The file has another form, so nothing is written over it."""


class OrdersNotWritten(Exception):
    """The file could not be written, or has no place for more."""


class OrdersTooEarly(OrdersNotWritten):
    """A clock was ahead when the last one was done. The agent skips an order that is not later than that one."""

    def __init__(self, possible_at: datetime) -> None:
        super().__init__(f"not before {possible_at.isoformat()}")
        self.possible_at = possible_at


@dataclass
class Orders:
    """For one asset; the times as in the lines of the agent."""

    begin: str = ""
    fields: dict[str, str] = field(default_factory=dict)


def _checked(text: str) -> dict[str, Any]:
    def ensure(is_right: bool) -> None:
        if not is_right:
            raise ValueError("another form")

    doc = json.loads(text)
    ensure(isinstance(doc, dict) and type(doc.get("version")) is int and isinstance(doc.get("sites"), dict))
    if doc["version"] != VERSION:
        raise ValueError(f"version {doc['version']}")
    for asset, site in doc["sites"].items():
        ensure(len(asset.encode()) <= NAME_BYTES)
        ensure(isinstance(site, dict) and isinstance(site.get("fields", {}), dict))
        ensure("begin" not in site or _is_time(site["begin"]))
        ensure(all(KEY_PATTERN.fullmatch(key) and _is_time(at) for key, at in site.get("fields", {}).items()))
    return doc


def _is_time(value: Any) -> bool:
    """In the form that the agent takes. With a single time in another one it refuses the whole file."""
    try:
        return datetime.strptime(value, TIME_FORMAT).strftime(TIME_FORMAT) == value and value >= "1970"
    except (TypeError, ValueError):
        return False


def _next(given: Iterable[str | None], done: Iterable[str | None], now: datetime) -> str:
    """The time of an order, in seconds: later than those that were given or done before. One that was given further
    ahead than the agent takes it does not count."""
    at = now.astimezone(UTC).replace(microsecond=0)
    before = [then for text in given if (then := parse_agent_time(text or "")) and then <= at + MOST_AHEAD]
    before += [then for text in done if (then := parse_agent_time(text or ""))]
    if before and max(before) >= at:
        after = max(before).replace(microsecond=0) + timedelta(seconds=1)
        if after > at + MOST_AHEAD:
            raise OrdersTooEarly(after - MOST_AHEAD)
        at = after
    return at.strftime(TIME_FORMAT)


class OrdersFile:
    def __init__(self, path: str) -> None:
        self.path = path

    def _document(self) -> dict[str, Any]:
        if not os.path.lexists(self.path):
            return {"version": VERSION, "sites": {}}
        text = read_file(self.path, MOST_BYTES)
        if text is None:
            raise OrdersUnreadable("no file that can be read, or a large one")
        try:
            return _checked(text)
        except (ValueError, RecursionError) as exc:
            raise OrdersUnreadable(str(exc)) from exc

    def read(self) -> dict[str, Orders]:
        return {
            asset: Orders(
                normalize_ts(site.get("begin", "")), {k: normalize_ts(at) for k, at in site.get("fields", {}).items()}
            )
            for asset, site in self._document()["sites"].items()
        }

    def _change(self, mutate: Callable[[dict[str, Any]], object]) -> None:
        with _LOCK:
            doc = self._document()
            before = json.dumps(doc)
            mutate(doc["sites"])
            if json.dumps(doc) == before:
                return
            if len(doc["sites"]) > MOST_SITES or any(
                len(site.get("fields", {})) > MOST_FIELDS for site in doc["sites"].values()
            ):
                raise OrdersNotWritten("there are too many already")
            if any(len(asset.encode("utf-8", "surrogatepass")) > NAME_BYTES for asset in doc["sites"]):
                raise OrdersNotWritten("the name is too long")
            text = json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"
            if len(text.encode("utf-8", "surrogatepass")) > MOST_BYTES:
                raise OrdersNotWritten("the file would be too large")
            self._write(text)

    def _write(self, text: str) -> None:
        directory = os.path.dirname(self.path) or "."
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{NAME}.")
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.path)
        except (OSError, UnicodeEncodeError) as exc:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
            reason = getattr(exc, "strerror", None) or str(exc)
            raise OrdersNotWritten(f"{reason} ({directory})") from exc
        sync_dir(self.path)

    def begin(self, assets: Iterable[str], now: datetime | None = None, done: AllDone = NOTHING_DONE) -> None:
        """Everything that was learned for these goes."""
        now = now or datetime.now(UTC)

        def mutate(sites: dict[str, Any]) -> None:
            for asset in assets:
                site = sites.setdefault(asset, {})
                site["begin"] = _next([site.get("begin")], [done.get(asset, {}).get("")], now)
                site.pop("fields", None)

        self._change(mutate)

    def forget(
        self, asset: str, keys: Iterable[str], now: datetime | None = None, done: AllDone = NOTHING_DONE
    ) -> None:
        """What was learned for this field goes. `keys`: see learned.keys()."""
        now = now or datetime.now(UTC)

        def mutate(sites: dict[str, Any]) -> None:
            site, was = sites.setdefault(asset, {}), done.get(asset, {})
            fields = site.setdefault("fields", {})
            for key in keys:
                fields[key] = _next([site.get("begin"), fields.get(key)], [was.get(""), was.get(key)], now)

        self._change(mutate)

    def tidy(
        self,
        is_done: Callable[[str, str, str], bool],
        is_site: Callable[[str], bool],
        kept: timedelta,
        now: datetime | None = None,
    ) -> int:
        """Drop the old orders that are done, and those of a site that is gone. How many went. `is_done`: asked with
        the asset, the key of the field, "" for all of it, and the time of the order."""
        cutoff = to_agent_ts((now or datetime.now(UTC)) - kept)
        removed = 0

        def mutate(sites: dict[str, Any]) -> None:
            nonlocal removed

            def is_over(asset: str, key: str, at: str) -> bool:
                at = normalize_ts(at)
                return at < cutoff and (not is_site(asset) or is_done(asset, key, at))

            for asset, site in list(sites.items()):
                if "begin" in site and is_over(asset, "", site["begin"]):
                    del site["begin"]
                    removed += 1
                for key, at in list(site.get("fields", {}).items()):
                    if is_over(asset, key, at):
                        del site["fields"][key]
                        removed += 1
                if not site.get("begin") and not site.get("fields"):
                    del sites[asset]

        self._change(mutate)
        return removed


def how_far(given: str, until: str, refused_at: str, now: datetime) -> str:
    """How far an order is. `given`: its time. `until`: the time of the last such order that the agent has done; another
    time than the one given is that of another order. `refused_at`: when the agent said last that it does none."""
    if until and until == given:
        return DONE
    if refused_at and refused_at >= given:
        return REFUSED
    then = parse_agent_time(given)
    return LATE if then is not None and now - then > ANSWER_TAKES else WAITS
