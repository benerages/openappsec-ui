"""The check address of a site on the pages: what the field holds, and what a question there tells about the app."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ..app_state import AppState
from ..asked_sites import BY_NGINX, ELSEWHERE, FILES, SIGN_IN, asked, servers_of
from ..site_asker import (
    START_PAGE,
    check_paths,
    door,
    forget_check_paths,
    is_on,
    keep_check_path,
    last_questions,
    path_of,
)
from ..site_health import APP_ANSWERED, ago, said_of
from .common import nginx_texts
from .own_rule import own_names
from .site_rows import nginx_sites
from .site_states import answers_of, plain_names


@dataclass(frozen=True)
class Note:
    text: str
    level: str = ""  # "warn" for something that somebody has to change
    link: tuple[str, str] | None = None


@dataclass(frozen=True)
class Check:
    value: str = ""  # what the field holds
    kept: str = ""
    notes: tuple[Note, ...] = ()

    @property
    def unsaved(self) -> bool:
        return self.value != self.kept

    @property
    def needs_somebody(self) -> bool:
        return any(note.level for note in self.notes)


def _askable(app: AppState, names: Sequence[str]) -> list[str]:
    """The names that Control can ask for. None for a site that it never asks: this interface, and one without a plain
    name."""
    return plain_names(names) if own_names(app).isdisjoint(name.lower() for name in names) else []


def _in_the_way(app: AppState, names: Sequence[str], path: str, kept: str) -> tuple[Note | None, bool]:
    """What the files of nginx say about a question there, and whether it is asked at all."""
    way = door(app.settings, app.store)
    if not is_on(app.store) or way is None:
        why = "is switched off" if way is not None else "does not know where nginx is"
        said = f"OAS WAF Control asks no sites now: “Find outages” {why}."
        return Note(said, link=("/settings/outages", "Settings")), False
    _name, found = asked(servers_of(nginx_texts(app), app.settings), names, path, way.url)
    level = "warn" if kept else ""
    if found == BY_NGINX:
        note = Note(
            f"nginx answers {path} by itself, without the app. So OAS WAF Control does not ask there, and does not know "
            "whether the app is online while nobody visits the site. Enter a path that nginx passes on to the app.",
            "warn",
        )
        return note, False
    if found == FILES:
        note = Note(
            f"nginx answers {path} from files, without the app. So an answer there does not tell whether the app is "
            "online. A path that nginx passes on to the app tells more."
        )
        return note, True
    if found == SIGN_IN:
        note = Note(
            f"nginx asks for a sign-in at {path}, and OAS WAF Control has none. The answer can come from the sign-in and "
            "then says little about the app. A path that needs no sign-in tells more.",
            level,
        )
        return note, True
    if found == ELSEWHERE:
        return Note(f"This site cannot be asked: it does not listen where nginx is asked, at {way.url}.", level), False
    return None, True


def _last(app: AppState, names: Sequence[str], is_app: bool) -> Note:
    """`is_app`: whether it is surely the app that answers there."""
    answers, questions = answers_of(app, names), last_questions(app.store)
    last = max((questions[key] for key in answers if key in questions), key=lambda q: q.at, default=None)
    at = max([a.asked for a in answers.values()] + [last.at if last else 0])
    if not at:
        return Note("Not asked yet. The first question comes when nobody has visited the site for 15 minutes.")
    since = ago(timedelta(seconds=max(0, int(datetime.now(UTC).timestamp()) - at)))
    if last is None or last.at < at:
        return Note(f"Last question: {since} ago. What it got is not known.")
    said = said_of(last.said.status, last.said.by_nginx)
    if said == APP_ANSWERED and not is_app:
        said = "an answer came"
    refused = last.said.by_nginx and last.said.status > 1
    way_out = " Let its address in there, or enter a path that is open to it." if refused else ""
    return Note(f"Last question: {said}, {since} ago.{way_out}")


def check_of(app: AppState, names: Sequence[str], value: str | None = None) -> Check | None:
    """The field of a site that nginx has, None if there is nothing to enter. `value`: what a form brought back."""
    plain = _askable(app, names)
    if not plain:
        return None
    kept = path_of(check_paths(app.store), names)
    if value is not None and value != kept:
        return Check(value, kept)
    note, is_asked = _in_the_way(app, plain, kept or START_PAGE, kept)
    if note is not None and not is_asked:
        return Check(kept, kept, (note,))
    last = _last(app, names, note is None)
    return Check(kept, kept, (note, last) if note is not None else (last,))


def keep_check(app: AppState, names: Sequence[str], path: str) -> None:
    """The next question about the site with these names goes to that path. nginx has nothing to do with it."""
    keep_check_path(app.store, plain_names(names), path, answers_of(app, names))
    app.site_asker.look_again()


def move_check(app: AppState, before: Sequence[str], names: Sequence[str]) -> None:
    """The names of a site have changed: its check address stays with it, and not with names that nobody serves."""
    files = app.proxy_files
    path = path_of(check_paths(app.store), before)
    if not path or files is None or {n.lower() for n in before} == {n.lower() for n in names}:
        return
    served = {name.lower() for row in nginx_sites(files) for name in row.names}
    forget_check_paths(app.store, {name.lower() for name in before} - served)
    keep_check(app, names, path)
