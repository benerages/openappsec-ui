"""Sorting and filtering of a list on the server, the same on every page that has one.

A page says which columns sort and which facets filter. The choice is in the address, so it works without scripts, can
be kept as a bookmark and survives a change of a row. Only keys and values that the page knows are taken from there."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode

from fastapi import Request

from ..app_state import state

log = logging.getLogger(__name__)

TEXT_MAX = 100  # characters of a search
KEEP_SECONDS = 1800  # so long the filters come back after a row was changed


@dataclass(frozen=True)
class Column[T]:
    key: str
    label: str
    value: Callable[[T], Any]  # of one type for all rows
    falling: bool = False  # the first click puts the most first


@dataclass(frozen=True)
class Facet[T]:
    key: str
    label: str
    choices: Mapping[str, str]  # value in the address -> what it is called
    of: Callable[[T], Iterable[str]]  # the values of a row


@dataclass
class Query:
    """What the address asks for."""

    sort: str = ""  # the key of a column
    falling: bool = False
    text: str = ""
    chosen: dict[str, str] = field(default_factory=dict)  # facet -> value
    prefix: str = ""

    @classmethod
    def read(
        cls, params: Iterable[tuple[str, str]], columns: Sequence[Column], facets: Sequence[Facet], prefix: str = ""
    ) -> Query:
        """What is not known is left out."""
        found = cls(prefix=prefix)
        choices = {facet.key: facet.choices for facet in facets}
        for name, value in params:
            if not name.startswith(prefix):
                continue
            key = name[len(prefix) :]
            if key == "sort" and value.removeprefix("-") in {c.key for c in columns}:
                found.sort, found.falling = value.removeprefix("-"), value.startswith("-")
            elif key == "q":
                found.text = " ".join(value[:TEXT_MAX].split())
            elif value in choices.get(key, ()):
                found.chosen[key] = value
        found.chosen = {key: found.chosen[key] for key in choices if key in found.chosen}
        return found

    def pairs(self, **other: str | None) -> list[tuple[str, str]]:
        """For an address. `other`: values that are to be different there, None for without."""
        sort = ("-" if self.falling else "") + self.sort if self.sort else ""
        values = {"sort": sort, "q": self.text, **self.chosen, **other}
        return [(self.prefix + key, value) for key, value in values.items() if value]

    @property
    def is_narrowed(self) -> bool:
        return bool(self.text or self.chosen)


@dataclass(frozen=True)
class Title:
    """The head of a column."""

    label: str
    href: str
    aria: str  # aria-sort: ascending, descending or none


@dataclass(frozen=True)
class Chip:
    label: str
    value: str
    href: str  # the list without it


class Listing[T]:
    def __init__(
        self,
        path: str,
        rows: Sequence[T],
        columns: Sequence[Column[T]],
        facets: Sequence[Facet[T]],
        query: Query,
        *,
        tie: Callable[[T], Any],
        text: Callable[[T], str] | None = None,
        first: Callable[[T], Any] | None = None,
        pin: Callable[[T], int] | None = None,
        keep: Sequence[tuple[str, str]] = (),
        anchor: str = "",
        total: int | None = None,
    ) -> None:
        """`tie`: the order of rows that are equal. `first`: the default order, before `tie`. `text`: what the search
        looks at. `pin`: -1 for rows that stay on top, 1 for those that stay at the end. `keep`: other parts of the
        address. `anchor`: the place of the list on its page, such as #log. `total`: the database has filtered and
        sorted, and `rows` are one page of so many."""
        self.path, self.columns, self.query, self.keep, self.anchor = path, columns, query, list(keep), anchor
        self.labels = {facet.key: facet.label for facet in facets}
        self._choices = {facet.key: facet.choices for facet in facets}
        if total is not None:
            self.facets = [(facet, facet.choices) for facet in facets]
            self.rows, self.shown, self.total = list(rows), total, total
            return
        # a choice that no row has is not offered, unless it is the one that is set
        there = {facet.key: {value for row in rows for value in facet.of(row)} for facet in facets}
        self.facets = [
            (
                facet,
                {v: t for v, t in facet.choices.items() if v in there[facet.key] or query.chosen.get(facet.key) == v},
            )
            for facet in facets
            if there[facet.key] or facet.key in query.chosen
        ]
        words = query.text.lower().split()
        found = [
            row
            for row in rows
            if all(query.chosen[f.key] in f.of(row) for f in facets if f.key in query.chosen)
            and (not words or text is None or all(word in text(row).lower() for word in words))
        ]
        found.sort(key=tie)
        column = next((c for c in columns if c.key == query.sort), None)
        if column is not None:
            found.sort(key=column.value, reverse=query.falling)
        elif first is not None:
            found.sort(key=first)
        if pin is not None:
            found.sort(key=pin)
        self.rows, self.shown, self.total = found, len(found), len(rows)

    def _url(self, pairs: list[tuple[str, str]]) -> str:
        every = [*self.keep, *pairs]
        return self.path + ("?" + urlencode(every) if every else "") + self.anchor

    @property
    def titles(self) -> dict[str, Title]:
        found = {}
        for c in self.columns:
            is_sorted = c.key == self.query.sort
            falling = not self.query.falling if is_sorted else c.falling
            aria = ("descending" if self.query.falling else "ascending") if is_sorted else "none"
            found[c.key] = Title(c.label, self._url(self.query.pairs(sort=("-" if falling else "") + c.key)), aria)
        return found

    @property
    def orders(self) -> list[tuple[str, str]]:
        """(value, words) for the choice of an order where there are no titles, as on a phone."""
        found = [("", "The usual order")]
        for c in self.columns:
            both = [(c.key, f"{c.label}, rising"), ("-" + c.key, f"{c.label}, falling")]
            found += reversed(both) if c.falling else both
        return found

    @property
    def order(self) -> str:
        return dict(self.query.pairs()).get(self.query.prefix + "sort", "")

    @property
    def chips(self) -> list[Chip]:
        found = [Chip("Search", self.query.text, self._url(self.query.pairs(q=None)))] if self.query.text else []
        for key, value in self.query.chosen.items():
            without = self._url(self.query.pairs(**{key: None}))
            found.append(Chip(self.labels[key], self._choices[key][value], without))
        return found

    @property
    def clear(self) -> str:
        """The whole list, in the same order."""
        sort = (("-" if self.query.falling else "") + self.query.sort) if self.query.sort else ""
        return self._url([(self.query.prefix + "sort", sort)] if sort else [])

    def only(self, key: str, value: str) -> str:
        """The address with this value chosen too; "" if nothing in the list has it."""
        if value not in self._choices.get(key, ()):
            return ""
        chosen = {k: (value if k == key else self.query.chosen.get(k)) for k in self._choices}
        return self._url(self.query.pairs(**chosen))


def _slot(request: Request, path: str) -> str:
    return f"list:{path}:{getattr(request.state, 'user', '')}"


def _kept(request: Request, path: str) -> dict[str, Any]:
    try:
        data = json.loads(state(request).store.get_state(_slot(request, path)) or "{}")
        return data if isinstance(data, dict) else {}
    except (ValueError, sqlite3.Error):
        return {}


def before(request: Request, path: str) -> str:
    """This address with the filters that the user had a moment ago; "" if there were none, or it has them already. The
    page checks them as it does any address."""
    kept = _kept(request, path)
    query, at, now = str(kept.get("query") or ""), kept.get("at"), int(time.time())
    pairs = parse_qsl(query)
    here = request.query_params.multi_items()
    pairs = [(key, value) for key, value in pairs if key not in {k for k, _v in here}]
    if not any(key != "sort" for key, _value in pairs):
        return ""
    if not isinstance(at, int) or not 0 <= now - at <= KEEP_SECONDS:
        return ""
    return f"{path}?{urlencode([*here, *pairs])}"


def remember(
    request: Request, path: str, columns: Sequence[Column], facets: Sequence[Facet], *, changed: bool = False
) -> Query:
    """The query of this address. The order that this user chose last counts where the address names none. After a
    row was `changed` nothing is kept anew, and an answer that has no address of its own gets the filters of before."""
    query = Query.read(request.query_params.multi_items(), columns, facets)
    kept = _kept(request, path)
    now = int(time.time())
    last = Query.read(parse_qsl(str(kept.get("query") or "")), columns, facets)
    if changed and not query.pairs():
        at = kept.get("at")
        fresh = isinstance(at, int) and 0 <= now - at <= KEEP_SECONDS
        return last if fresh and request.method != "GET" else Query(last.sort, last.falling)
    if not query.sort and "sort" not in request.query_params:
        query.sort, query.falling = last.sort, last.falling
    text = urlencode(query.pairs())
    if text != kept.get("query", "") or (query.is_narrowed and now - int(kept.get("at") or 0) > 60):
        try:
            state(request).store.set_state(_slot(request, path), json.dumps({"query": text, "at": now}))
        except sqlite3.Error as exc:  # the list itself does not depend on it
            log.warning("cannot keep the order of a list: %s", exc)
    return query
