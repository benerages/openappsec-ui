"""The check address of a site on the pages: what the field holds, and what a question there tells about the app."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ..app_state import AppState
from ..asked_sites import BY_NGINX, ELSEWHERE, SIGN_IN, about
from ..proxy_hosts import HOST_RE
from ..site_asker import START_PAGE, check_paths, door, is_on, path_of
from ..site_health import APP_ANSWERED, Answers, ago, said_of, stored
from .common import nginx_texts
from .own_rule import own_names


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


def asked_name(app: AppState, names: Sequence[str]) -> str:
    """The name that Control asks for, "" for a site that it never asks: this interface, and one without a plain name."""
    if not own_names(app).isdisjoint(name.lower() for name in names):
        return ""
    return next((name for name in names if HOST_RE.fullmatch(name.lower())), "")


def _in_the_way(app: AppState, name: str, path: str, kept: str) -> tuple[Note | None, bool]:
    """What the files of nginx say about a question there, and whether it is asked at all."""
    way = door(app.settings, app.store)
    if not is_on(app.store) or way is None:
        why = "is switched off" if way is not None else "does not know where nginx is"
        said = f"OAS WAF Control asks no sites now: “Find outages” {why}."
        return Note(said, link=("/settings/outages", "Settings")), False
    found = about(name, path, nginx_texts(app), way.url, app.settings)
    level = "warn" if kept else ""
    if found == BY_NGINX:
        note = Note(
            f"nginx answers {path} by itself, without the app. So OAS WAF Control does not ask there, and does not know "
            "whether the app is online while nobody visits the site. Enter a path that nginx passes on to the app.",
            "warn",
        )
        return note, False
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


def _last(answers: Answers | None, now: datetime, behind_sign_in: bool) -> Note:
    if answers is None or not answers.asked:
        return Note("Not asked yet. The first question comes when nobody has visited the site for 15 minutes.")
    since = ago(timedelta(seconds=max(0, int(now.timestamp()) - answers.asked)))
    said = said_of(answers)
    if said == APP_ANSWERED and behind_sign_in:
        said = "an answer came"
    way_out = " Let its address in there, or enter a path that is open to it." if answers.refused > 1 else ""
    return Note(f"Last question: {said}, {since} ago.{way_out}")


def check_of(app: AppState, names: Sequence[str], value: str | None = None) -> Check | None:
    """The field of a site that nginx has, None if there is nothing to enter. `value`: what a form brought back."""
    name = asked_name(app, names)
    if not name:
        return None
    kept = path_of(check_paths(app.store), names)
    if value is not None and value != kept:
        return Check(value, kept)
    note, is_asked = _in_the_way(app, name, kept or START_PAGE, kept)
    if note is not None and not is_asked:
        return Check(kept, kept, (note,))
    own = {n.lower() for n in names}
    answers = [a for key, a in stored(app.store).items() if key.lower() in own]
    last = _last(max(answers, key=lambda a: a.asked, default=None), datetime.now(UTC), note is not None)
    return Check(kept, kept, (note, last) if note is not None else (last,))
