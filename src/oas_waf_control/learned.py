"""What the agent has learned about each site.

It writes a line for each asset, or several with the same time if the list is long: the numbers, and which words and
types of content are ordinary in which field. Here the newest numbers are kept, and for each word and type since when it
is ordinary and when it went. All of it comes from outside: a line that is not as expected changes nothing."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from .timefmt import normalize_ts, parse_agent_time, to_agent_ts

if TYPE_CHECKING:
    from .db import Store

KIND = "learned"
# such lines in the log of the agent, where a version before this one kept them
IN_THE_LOG = f"""kind = 'system' AND name = '' AND raw LIKE '{{"kind":"{KIND}"%'"""
WORD, TYPE = "w", "t"
WAITING, IN_FORCE, GONE = 0, 1, 2

# what is taken from one line; the agent stays far below
MOST_PARTS = 500
MOST_FIELDS = 1000
MOST_IN_A_FIELD = 100
MOST_NUMBER = 10**9
KEY_PATTERN = re.compile(r"[0-9a-f]{16}")  # of a field, by which it can be forgotten
ASSET_LENGTH, PLACE_LENGTH, NAME_LENGTH, WORD_LENGTH = 2000, 100, 100, 100
# and what is kept
MOST_SITES = 5000
MOST_WORDS = 20_000  # of one site
SHORTENED = 20  # the agent names so many words and so many types of a field, the first ones by the alphabet

CLOCK_TOLERANCE = timedelta(minutes=1)  # a time further ahead of the clock here is wrong
WEEK = timedelta(days=7)
FIRST_DAYS = timedelta(days=3)  # a word needs so many before it is ordinary
LEAST_VISITORS = 3
WELL_DAYS = timedelta(days=14)
WELL_NEW, WELL_SHARE = 2, 0.03  # so many new ones in a week are little, or this share of all

KNOWN_WELL, LEARNING, STARTED, FEW, UNKNOWN = "well", "learning", "started", "few", "unknown"


# --- a line -----------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    place: str
    name: str
    kind: str  # WORD or TYPE
    word: str
    in_force: bool
    sources: int
    days: int
    key: str = ""


@dataclass(frozen=True)
class Learned:
    time: str
    asset: str
    part: int
    parts: int
    since: str  # "" if the agent does not know it
    visitors: int
    visitors_full: bool
    learned: int
    waiting: int
    left_out: int
    entries: tuple[Entry, ...]
    avoided: int | None = None  # false alarms of the last 7 days
    # up to when it has forgotten what it knew, see learning_orders.py: all of it, and by the key of a field
    done_begin: str = ""
    done_fields: Mapping[str, str] = MappingProxyType({})
    refused: bool = False  # it forgets nothing, because it does not learn alone
    takes_orders: bool = False  # an agent of a version that can forget


@dataclass(frozen=True)
class LearnedLine:
    """A line of this kind. `said` is None if it is broken."""

    said: Learned | None


def _number(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MOST_NUMBER:
        raise ValueError("no number")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("no text")
    return value.encode("utf-8", "replace").decode()  # JSON can name half of a surrogate pair


def _flag(value: Any) -> bool:
    if not isinstance(value, bool):
        raise ValueError("neither true nor false")
    return value


def _list(value: Any, most: int) -> list[Any]:
    if not isinstance(value, list) or len(value) > most:
        raise ValueError("no list, or a long one")
    return value


def _time(value: Any) -> str:
    found = normalize_ts(_text(value))
    if not found:
        raise ValueError("no time")
    return found


def _key(value: Any) -> str:
    if not KEY_PATTERN.fullmatch(_text(value)):
        raise ValueError("no key")
    return value


def _done(value: Any) -> tuple[str, dict[str, str]]:
    if value is None:
        return "", {}
    if not isinstance(value, dict):
        raise ValueError("no orders")
    begin, fields = value.get("begin"), value.get("fields") or {}
    if not isinstance(fields, dict) or len(fields) > MOST_FIELDS:
        raise ValueError("no fields")
    return "" if begin is None else _time(begin), {_key(key): _time(at) for key, at in fields.items()}


def _entries(fields: Any) -> Iterable[Entry]:
    for one in _list(fields, MOST_FIELDS):
        place, name = _text(one["place"])[:PLACE_LENGTH], _text(one["name"])[:NAME_LENGTH]
        in_force = _flag(one["in_force"])
        sources, days = _number(one.get("sources", 0)), _number(one.get("days", 0))
        field_key = _key(one["id"]) if "id" in one else ""
        for kind, key in ((WORD, "words"), (TYPE, "types")):
            for word in _list(one.get(key, []), MOST_IN_A_FIELD):
                yield Entry(place, name, kind, _text(word)[:WORD_LENGTH], in_force, sources, days, field_key)


def read(doc: dict[str, Any]) -> LearnedLine:
    try:
        since, avoided = doc.get("since"), doc.get("avoided")
        said = Learned(
            _time(doc["time"]),
            _text(doc["asset"]),
            _number(doc["part"]),
            _number(doc["parts"]),
            "" if since is None else _time(since),
            _number(doc["visitors"]),
            _flag(doc.get("visitors_full", False)),
            _number(doc["learned"]),
            _number(doc["waiting"]),
            _number(doc.get("left_out", 0)),
            tuple(_entries(doc["fields"])),
            None if avoided is None else _number(avoided),
            *_done(doc.get("done")),
            bool(_text(doc.get("refused", ""))),
            bool({"avoided", "done", "refused"} & doc.keys()) or any("id" in one for one in doc["fields"]),
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        return LearnedLine(None)
    is_whole = 1 <= said.part <= said.parts <= MOST_PARTS and 0 < len(said.asset) <= ASSET_LENGTH
    return LearnedLine(said if is_whole else None)


# --- what is kept ---------------------------------------------------------------------------------------------


def create_tables(db: sqlite3.Connection) -> None:
    """`whole_at`: the time of the first list that was there in all its parts. What it names was known before.
    `cut_after`: the last field of a list that had no place for all the ordinary ones, as JSON, or empty.
    `changed_at`: since when a word is ordinary or waits, or when it went.
    `was_hidden`: it may have been ordinary before that already, without a place in the list."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS learned_sites (
            id INTEGER PRIMARY KEY,
            asset TEXT NOT NULL UNIQUE,
            at TEXT NOT NULL,
            parts TEXT NOT NULL,
            first_at TEXT NOT NULL,
            whole_at TEXT NOT NULL DEFAULT '',
            since TEXT NOT NULL,
            visitors INTEGER NOT NULL,
            visitors_full INTEGER NOT NULL,
            learned INTEGER NOT NULL,
            waiting INTEGER NOT NULL,
            left_out INTEGER NOT NULL,
            cut_after TEXT NOT NULL DEFAULT ''
        )"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS learned_words (
            site INTEGER NOT NULL,
            place TEXT NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            word TEXT NOT NULL,
            state INTEGER NOT NULL,
            changed_at TEXT NOT NULL,
            said_at TEXT NOT NULL,
            sources INTEGER NOT NULL,
            days INTEGER NOT NULL,
            was_hidden INTEGER NOT NULL,
            PRIMARY KEY (site, place, name, kind, word)
        ) WITHOUT ROWID"""
    )
    db.execute("CREATE INDEX IF NOT EXISTS learned_words_site ON learned_words(site, state, changed_at)")
    db.execute("CREATE INDEX IF NOT EXISTS learned_words_time ON learned_words(state, changed_at, site, place, name)")


def add_orders(db: sqlite3.Connection) -> None:
    """What a person had forgotten, and what the agent says about it. `forgotten`: a word went for that reason.
    `refused_at`: when the agent said last that it forgets nothing."""
    for table, column in (
        ("learned_sites", "avoided INTEGER"),
        ("learned_sites", "takes_orders INTEGER NOT NULL DEFAULT 0"),
        ("learned_sites", "refused_at TEXT NOT NULL DEFAULT ''"),
        ("learned_words", "forgotten INTEGER NOT NULL DEFAULT 0"),
    ):
        if column.split()[0] not in {row[1] for row in db.execute(f"PRAGMA table_info({table})")}:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    db.execute(
        """CREATE TABLE IF NOT EXISTS learned_keys (
            site INTEGER NOT NULL,
            place TEXT NOT NULL,
            name TEXT NOT NULL,
            key TEXT NOT NULL,
            PRIMARY KEY (site, place, name, key)
        ) WITHOUT ROWID"""
    )
    # until: the time of the order; at: when the agent said that it is done; key: "" for the whole site
    db.execute(
        """CREATE TABLE IF NOT EXISTS learned_done (
            site INTEGER NOT NULL,
            key TEXT NOT NULL,
            until TEXT NOT NULL,
            at TEXT NOT NULL,
            PRIMARY KEY (site, key)
        ) WITHOUT ROWID"""
    )


def take(db: sqlite3.Connection, said: Learned, horizon: str) -> None:
    """Keep what a line says; the caller has begun a transaction. One that was read before changes nothing, and neither
    does an older one, unless the one that is kept is from after `horizon`: then a clock was wrong."""
    row = db.execute(
        "SELECT id, at, parts, whole_at, cut_after FROM learned_sites WHERE asset = ?", (said.asset,)
    ).fetchone()
    parts: set[int] = set()
    whole_at = cut_after = ""
    if row is not None:
        site, at, seen, whole_at, cut_after = row
        parts = {int(n) for n in seen.split()} if at == said.time else set()
        if said.part in parts or (said.time < at and (at <= horizon or said.time > horizon)):
            return
        if at > horizon and said.time <= horizon:
            if whole_at > horizon:
                whole_at = ""
            db.execute(
                "UPDATE learned_sites SET first_at = min(first_at, ?), whole_at = ? WHERE id = ?",
                (said.time, whole_at, site),
            )
            db.execute(
                "UPDATE learned_words SET changed_at = ? WHERE site = ? AND changed_at > ?", (said.time, site, horizon)
            )
    else:
        if db.execute("SELECT count(*) FROM learned_sites").fetchone()[0] >= MOST_SITES:
            return
        site = db.execute(
            "INSERT INTO learned_sites (asset, at, parts, first_at, since, visitors, visitors_full, learned, waiting, "
            "left_out) VALUES (?, '', '', ?, '', 0, 0, 0, 0, 0)",
            (said.asset, said.time),
        ).lastrowid
    parts.add(said.part)
    db.execute(
        "UPDATE learned_sites SET at = ?, parts = ?, since = ?, visitors = ?, visitors_full = ?, learned = ?, "
        "waiting = ?, left_out = ?, avoided = ?, takes_orders = ? WHERE id = ?",
        (
            said.time,
            " ".join(map(str, sorted(parts))),
            said.since,
            said.visitors,
            said.visitors_full,
            said.learned,
            said.waiting,
            said.left_out,
            said.avoided,
            said.takes_orders,
            site,
        ),
    )
    if _note_done(db, site, said):
        cut_after = ""
    db.executemany(
        "INSERT OR IGNORE INTO learned_keys (site, place, name, key) VALUES (?, ?, ?, ?)",
        {(site, e.place, e.name, e.key) for e in said.entries if e.key},
    )
    _add_words(db, site, said, cut_after)
    if len(parts) >= said.parts:
        _note_gone(db, site, said)
        if not whole_at:
            db.execute("UPDATE learned_sites SET whole_at = ? WHERE id = ?", (said.time, site))
    _keep_the_limit(db, site)


def _note_done(db: sqlite3.Connection, site: int, said: Learned) -> bool:
    """Keep what the agent has forgotten on an order, with the words that went by it. Whether it was the whole site."""
    if said.refused:
        db.execute("UPDATE learned_sites SET refused_at = ? WHERE id = ?", (said.time, site))
    known = dict(db.execute("SELECT key, until FROM learned_done WHERE site = ?", (site,)).fetchall())
    orders = {**({"": said.done_begin} if said.done_begin else {}), **said.done_fields}
    new = {key: until for key, until in orders.items() if until > known.get(key, "")}
    for key, until in new.items():
        db.execute(
            "INSERT OR REPLACE INTO learned_done (site, key, until, at) VALUES (?, ?, ?, ?)",
            (site, key, until, said.time),
        )
        # The agent forgets all that it knows when it does the order, so also what it learned after `until`
        of_field = (
            "AND EXISTS (SELECT 1 FROM learned_keys k WHERE k.site = learned_words.site AND k.place = learned_words.place"
            " AND k.name = learned_words.name AND k.key = ?)"
        )
        where = f"site = ? AND said_at != ? {of_field if key else ''}"
        params = (site, said.time, *([key] if key else []))
        db.execute(f"DELETE FROM learned_words WHERE state = {WAITING} AND {where}", params)
        db.execute(
            f"UPDATE learned_words SET state = {GONE}, changed_at = ?, forgotten = 1 WHERE state = {IN_FORCE} AND {where}",
            (said.time, *params),
        )
        # these went by it too: the agent may say what it knows before it can say that the order is done
        db.execute(
            f"UPDATE learned_words SET forgotten = 1 WHERE state = {GONE} AND changed_at >= ? AND {where}",
            (until, *params),
        )
    return "" in new


def _add_words(db: sqlite3.Connection, site: int, said: Learned, cut_after: str) -> None:
    """`cut_after`: see create_tables(), of the complete list before."""
    last_field = tuple(json.loads(cut_after)) if cut_after else None
    last_words = _last_words(db, site, said.time)

    def was_hidden(e: Entry) -> bool:
        field = (e.place, e.name)
        last_word = last_words.get((*field, e.kind))
        if last_word is not None:
            return e.word > last_word
        return last_field is not None and field > last_field and (*field, e.kind) not in last_words

    # one that is in the same list in force and as waiting is in force; one that waited was not ordinary
    db.executemany(
        f"""INSERT INTO learned_words (site, place, name, kind, word, state, changed_at, said_at, sources, days,
                                       was_hidden)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT DO UPDATE SET
             changed_at = CASE WHEN state = excluded.state OR (said_at = excluded.said_at AND state = {IN_FORCE})
                               THEN changed_at ELSE excluded.changed_at END,
             was_hidden = CASE state WHEN {IN_FORCE} THEN was_hidden WHEN {WAITING} THEN 0
                               ELSE excluded.was_hidden END,
             forgotten = 0,
             state = CASE WHEN said_at = excluded.said_at THEN max(state, excluded.state) ELSE excluded.state END,
             said_at = excluded.said_at, sources = excluded.sources, days = excluded.days""",
        [
            (
                *(site, e.place, e.name, e.kind, e.word, int(e.in_force), said.time, said.time, e.sources, e.days),
                e.in_force and was_hidden(e),
            )
            for e in said.entries
        ],
    )


def _last_words(db: sqlite3.Connection, site: int, now: str) -> dict[tuple[str, str, str], str | None]:
    """Place, name and kind of what was ordinary -> the last word that the list before `now` named, None if it named all of
    them."""
    rows = db.execute(
        f"""SELECT place, name, kind, said_at, count(*), max(word) FROM learned_words
            WHERE site = ? AND state = {IN_FORCE} AND said_at != ? GROUP BY place, name, kind, said_at
            ORDER BY said_at""",
        (site, now),
    )
    return {(r[0], r[1], r[2]): r[5] if r[4] >= SHORTENED else None for r in rows}


def _note_gone(db: sqlite3.Connection, site: int, said: Learned) -> None:
    """The list is complete. What it does not name is gone, but for what may only have had no place in it. What is
    ordinary comes first, by the alphabet, so what stands before the last one named would have had a place. One that
    waited was never ordinary, so nothing is kept about it."""
    db.execute(f"DELETE FROM learned_words WHERE site = ? AND state = {WAITING} AND said_at != ?", (site, said.time))
    named = {
        (r[0], r[1], r[2]): r[4] if r[3] >= SHORTENED else None
        for r in db.execute(
            f"""SELECT place, name, kind, count(*), max(word) FROM learned_words
                WHERE site = ? AND state = {IN_FORCE} AND said_at = ? GROUP BY place, name, kind""",
            (site, said.time),
        )
    }
    is_cut = (
        said.left_out > 0
        and not db.execute(
            f"SELECT 1 FROM learned_words WHERE site = ? AND state = {WAITING} LIMIT 1", (site,)
        ).fetchone()
    )
    fields = {key[:2] for key in named}
    last_field = max(fields) if is_cut and fields else None
    db.execute(
        "UPDATE learned_sites SET cut_after = ? WHERE id = ?", (json.dumps(last_field) if last_field else "", site)
    )

    def is_gone(place: str, name: str, kind: str, word: str) -> bool:
        if (place, name) in fields:
            last_word = named.get((place, name, kind))
            return last_word is None or word < last_word
        return last_field is None or (place, name) < last_field

    missing = db.execute(
        f"SELECT place, name, kind, word FROM learned_words WHERE site = ? AND state = {IN_FORCE} AND said_at != ?",
        (site, said.time),
    ).fetchall()
    db.executemany(
        f"""UPDATE learned_words SET state = {GONE}, changed_at = ?
            WHERE site = ? AND place = ? AND name = ? AND kind = ? AND word = ?""",
        [(said.time, site, *key) for key in missing if is_gone(*key)],
    )


def _keep_the_limit(db: sqlite3.Connection, site: int) -> None:
    """What waits leaves first, then what is gone, then what was not named for the longest time."""
    count = db.execute("SELECT count(*) FROM learned_words WHERE site = ?", (site,)).fetchone()[0]
    if count > MOST_WORDS:
        db.execute(
            f"""DELETE FROM learned_words WHERE site = ? AND (place, name, kind, word) IN (
                SELECT place, name, kind, word FROM learned_words WHERE site = ?
                ORDER BY CASE state WHEN {WAITING} THEN 0 WHEN {GONE} THEN 1 ELSE 2 END, said_at LIMIT ?)""",
            (site, site, count - MOST_WORDS),
        )


def lines_to_take(db: sqlite3.Connection, now: datetime) -> list[int]:
    """Of the lines that a version before kept in the log of the agent, those that are enough, the oldest first: of
    each site the first complete list, the last one of each of the last days, and the last one before them."""
    first_day = to_agent_ts(now - WEEK)[:10]
    lists: dict[str, dict[str, tuple[int, dict[int, int]]]] = {}  # asset -> time -> how many parts, part -> row
    for row in db.execute(
        f"""SELECT id, json_extract(raw, '$.asset', '$.time', '$.parts', '$.part') FROM agent_log
            WHERE {IN_THE_LOG} AND CASE WHEN json_valid(raw) THEN
                json_type(raw, '$.asset') = 'text' AND json_type(raw, '$.time') = 'text'
                AND json_type(raw, '$.parts') = 'integer' AND json_type(raw, '$.part') = 'integer' END"""
    ):
        asset, at, parts, part = json.loads(row[1])
        if 1 <= part <= parts:
            lists.setdefault(asset, {}).setdefault(at, (parts, {}))[1].setdefault(part, row[0])
    wanted: list[tuple[str, int]] = []
    for of_asset in lists.values():
        times = sorted(of_asset)
        whole = [at for at in times if len(of_asset[at][1]) >= of_asset[at][0]]
        chosen = {at[:10] if at >= first_day else "": at for at in whole}  # the last one of each
        # the other parts of the newest one may still come
        for at in {*whole[:1], *chosen.values(), times[-1]}:
            wanted += [(at, row) for row in of_asset[at][1].values()]
    return [row for _at, row in sorted(wanted)]


def purge(store: Store, days: int, now: datetime | None = None) -> int:
    """Words that went so long ago. What the agent has done stays: it goes on saying it, and it would count as new."""
    cutoff = to_agent_ts((now or datetime.now(UTC)) - timedelta(days=days))
    with store.change() as db:
        removed = db.execute("DELETE FROM learned_words WHERE state = ? AND changed_at < ?", (GONE, cutoff)).rowcount
        db.execute(
            "DELETE FROM learned_keys WHERE NOT EXISTS (SELECT 1 FROM learned_words w WHERE w.site = learned_keys.site"
            " AND w.place = learned_keys.place AND w.name = learned_keys.name)"
        )
        return removed


# --- the sites ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Site:
    asset: str
    at: str  # of the newest line
    since: str
    is_least: bool  # it may have begun earlier than `since`
    visitors: int
    visitors_full: bool
    learned: int
    waiting: int
    left_out: int
    new: int  # words and types of the last 7 days
    avoided: int | None = None  # false alarms of the last 7 days, None if the agent does not count them
    takes_orders: bool = False
    refuses: bool = False  # said with the newest line


def sites(store: Store, now: datetime | None = None) -> dict[str, Site]:
    cutoff = to_agent_ts((now or datetime.now(UTC)) - WEEK)
    rows = store.short(
        f"""SELECT asset, at, CASE since WHEN '' THEN first_at ELSE since END, since = '', visitors, visitors_full,
                   learned, waiting, left_out,
                   (SELECT count(*) FROM learned_words w WHERE w.site = s.id AND w.state = {IN_FORCE}
                    AND w.changed_at > max(s.whole_at, ?) AND s.whole_at != '' AND NOT w.was_hidden),
                   avoided, takes_orders, refused_at = at
            FROM learned_sites s""",
        (cutoff,),
    )
    return {
        r[0]: Site(
            r[0], r[1], r[2], bool(r[3]), r[4], bool(r[5]), r[6], r[7], r[8], r[9], r[10], bool(r[11]), bool(r[12])
        )
        for r in rows
    }


@dataclass(frozen=True)
class Done:
    """What the agent has forgotten on an order: up to when, and when it said so."""

    begin: tuple[str, str] | None
    fields: Mapping[str, tuple[str, str]]  # by the key of the field
    refused_at: str


def done(store: Store, asset: str) -> Done:
    rows = store.short(
        "SELECT d.key, d.until, d.at FROM learned_done d JOIN learned_sites s ON s.id = d.site WHERE s.asset = ?",
        (asset,),
    )
    found = {key: (until, at) for key, until, at in rows}
    refused = store.short("SELECT refused_at FROM learned_sites WHERE asset = ?", (asset,))
    return Done(found.pop("", None), found, refused[0][0] if refused else "")


def all_done(store: Store, assets: Collection[str]) -> dict[str, dict[str, str]]:
    """Asset -> key of a field, "" for all of it -> up to when the agent has forgotten it."""
    found: dict[str, dict[str, str]] = {}
    for asset, key, until in store.short(
        "SELECT s.asset, d.key, d.until FROM learned_done d JOIN learned_sites s ON s.id = d.site "
        "WHERE s.asset IN (SELECT value FROM json_each(?))",
        (json.dumps(sorted(assets)),),
    ):
        found.setdefault(asset, {})[key] = until
    return found


def keys(store: Store, asset: str) -> dict[tuple[str, str], set[str]]:
    """Place and name of a field -> its keys. Several, if the agent tells more fields apart than their names do."""
    found: dict[tuple[str, str], set[str]] = {}
    for place, name, key in store.short(
        "SELECT place, name, key FROM learned_keys k JOIN learned_sites s ON s.id = k.site WHERE s.asset = ?", (asset,)
    ):
        found.setdefault((place, name), set()).add(key)
    return found


def state_of(site: Site | None, now: datetime, is_current: bool = True) -> str:
    """How well the agent knows a site. Not `is_current`: the numbers are of before, so nobody knows how many visit it
    now, and what is new."""
    if site is None:
        return UNKNOWN
    begin = parse_agent_time(site.since) or now
    age = now - begin
    if age < FIRST_DAYS:
        return LEARNING if site.learned else STARTED
    if not is_current:
        return LEARNING
    if site.visitors < LEAST_VISITORS and not site.visitors_full:
        return FEW
    is_quiet = site.new <= max(WELL_NEW, WELL_SHARE * site.learned)
    return KNOWN_WELL if age >= WELL_DAYS and site.learned and is_quiet else LEARNING


# --- the words ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Group:
    """The words and types of a field that have the same state since the same time."""

    at: str
    asset: str
    place: str
    name: str
    state: int
    words: tuple[str, ...]
    types: tuple[str, ...]
    sources: int
    days: int
    forgotten: bool = False  # gone because a person said so


ORDERS = {"time": "w.changed_at", "site": "lower(s.asset)", "field": "lower(w.name)"}
_GROUPS = """SELECT w.changed_at, s.asset, w.place, w.name, w.state, json_group_array(w.kind || w.word), max(w.sources),
    max(w.days), max(w.forgotten)
    FROM learned_words w JOIN learned_sites s ON s.id = w.site WHERE """
_BY = " GROUP BY w.changed_at, w.site, w.place, w.name, w.state"


def _group(row: Sequence[Any]) -> Group:
    said = sorted(json.loads(row[5]))
    words, types = (tuple(x[1:] for x in said if x[0] == kind) for kind in (WORD, TYPE))
    at, asset, place, name, state = row[:5]
    return Group(at, asset, place, name, state, words, types, row[6], row[7], bool(row[8]))


def _only(assets: Collection[str] | None) -> tuple[str, list[Any]]:
    """`assets`: the sites that there are, None for all."""
    if assets is None:
        return "1", []
    return "w.site IN (SELECT id FROM learned_sites WHERE asset IN (SELECT value FROM json_each(?)))", [
        json.dumps(sorted(assets))
    ]


def newest(store: Store, assets: Collection[str] | None, limit: int) -> list[Group]:
    """What was learned last."""
    where, params = _only(assets)
    rows = store.longer(
        f"{_GROUPS} w.state = {IN_FORCE} AND w.changed_at > s.whole_at AND s.whole_at != '' "
        f"AND NOT w.was_hidden AND {where} {_BY} "
        "ORDER BY w.changed_at DESC, w.site DESC, w.place DESC, w.name DESC LIMIT ?",
        (*params, limit),
    )
    return [_group(r) for r in rows]


def groups(
    store: Store,
    assets: Collection[str] | None,
    *,
    asset: str = "",
    state: int | None = None,
    text: str = "",
    order: str = "time",
    falling: bool | None = None,
    page: int = 1,
    per_page: int = 100,
    types: Mapping[str, str] = MappingProxyType({}),
    begins: Mapping[str, str] = MappingProxyType({}),
) -> tuple[list[Group], int]:
    """One page of what is known about the fields, and how many there are. `order`: a key of ORDERS; the newest first if
    nothing is said. `types`, `begins`: what the types and the beginnings of words are called, for the search."""
    where, params = _only(assets)
    if asset:
        where, params = f"{where} AND s.asset = ?", [*params, asset]
    if state is not None:
        where, params = f"{where} AND w.state = ?", [*params, state]
    for word in text.lower().split():
        called = [
            json.dumps([key for key, label in names.items() if word in label.lower()]) for names in (types, begins)
        ]
        where += (
            " AND (instr(lower(s.asset || ' ' || w.name), ?) > 0 OR (w.site, w.place, w.name, w.state, w.changed_at)"
            " IN (SELECT o.site, o.place, o.name, o.state, o.changed_at FROM learned_words o"
            " WHERE (instr(lower(o.word), ?) > 0"
            f" OR (o.kind = '{TYPE}' AND o.word IN (SELECT value FROM json_each(?)))"
            f" OR (o.kind = '{WORD}' AND substr(o.word, 1, instr(o.word, '_') - 1) IN (SELECT value FROM json_each(?))))))"
        )
        params += [word, word, *called]
    way = "DESC" if (order == "time" if falling is None else falling) else "ASC"
    ordered = f"{ORDERS[order]} {way}, w.changed_at DESC, lower(s.asset), lower(w.name), w.place, w.state"
    rows = store.longer(
        f"{_GROUPS} {where} {_BY} ORDER BY {ordered} LIMIT ? OFFSET ?",
        (*params, per_page, (max(page, 1) - 1) * per_page),
    )
    total = store.longer(
        "SELECT count(*) FROM (SELECT 1 FROM learned_words w JOIN learned_sites s ON s.id = w.site "
        f"WHERE {where} {_BY})",
        tuple(params),
    )[0][0]
    return [_group(r) for r in rows], total


def fields(store: Store, asset: str) -> list[Group]:
    """Each field of a site with all that is ordinary there, then what still waits."""
    rows = store.longer(
        f"""SELECT min(w.changed_at), s.asset, w.place, w.name, w.state, json_group_array(w.kind || w.word),
                   max(w.sources), max(w.days), 0
            FROM learned_words w JOIN learned_sites s ON s.id = w.site WHERE s.asset = ? AND w.state != {GONE}
            GROUP BY w.state, w.place, w.name ORDER BY w.state DESC, lower(w.name), w.place""",
        (asset,),
    )
    return [_group(r) for r in rows]
