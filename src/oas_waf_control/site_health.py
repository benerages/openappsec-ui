"""Whether a site runs: nginx serves it, the service behind it answers, its requests are examined.

It goes by the answers in the access log of the site, and by those that site_asker.py gets if nobody visits it. 502, 503 and
504 are what nginx says when it gets no usable answer from the service. Every other answer that nginx does not give by
itself comes from the service, also an error of its own, and a sign-in in front of it. Without an answer nothing is
known, and that is what it says then."""

from __future__ import annotations

import json
from collections.abc import Iterable, MutableMapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .db import Store
from .protection_state import EXAMINED, NOT_EXAMINED, SiteState

PREFIX = "answers:"  # of the keys in the table "state", one for each site
FORGOTTEN = "-"  # instead of the answers of a site that was removed: nothing is taken from its old lines again

NO_ANSWER = frozenset({502, 503, 504})
NO_ANSWER_IN_TIME = 0  # to a question of Control
NGINX_GONE = -1  # nginx itself did not answer a question of Control
# what nginx or the agent can answer without the service: redirects to HTTPS, refusals, limits, visitors who leave
NGINX_ALONE = frozenset({301, 308, 400, 403, 408, 413, 414, 429, 431, 444, 494, 495, 496, 497, 499})

SETTLE = 30  # seconds without an answer before a site is called unreachable, so that a restart changes nothing
FRESH = timedelta(hours=1)  # so long an answer counts as one of now
WINDOW = 5  # minutes in which failures are compared with answers
SOME, SOME_SHARE = 3, 0.05  # failures among answers that are worth a word
MOST, MOST_SHARE = 5, 0.8  # and those that amount to an outage
AHEAD = timedelta(minutes=5)  # a line from further ahead is from a wrong clock


def ago(length: timedelta) -> str:
    seconds = max(0, int(length.total_seconds()))
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {name}{'' if n == 1 else 's'}"
    return "a moment"


@dataclass
class Answers:
    """What the log of one site says, in seconds since 1970; 0 stands for never."""

    line: int = 0  # the last line at all
    answer: int = 0  # the last answer of the service
    since: int = 0  # since when it has answered without an outage
    failed_first: int = 0  # the failures after the last answer
    failed_last: int = 0
    failed: int = 0
    status: int = 0  # of the last one
    over: int = 0  # 1: an outage has ended and nothing has failed since: its failures say nothing about now
    visited: int = 0  # the last visitor whose answer says something about the service
    asked: int = 0  # when Control asked the last time, see site_asker.py
    refused: int = 0  # with this status nginx itself answered the last question
    minutes: dict[int, tuple[int, int]] = field(default_factory=dict)  # minute -> (answers, failures)

    def _count(self, at: int, answers: int, failures: int) -> None:
        minute = at // 60
        a, f = self.minutes.get(minute, (0, 0))
        self.minutes[minute] = (a + answers, f + failures)
        oldest = max(self.minutes) - WINDOW
        if len(self.minutes) > WINDOW + 1:
            self.minutes = {m: n for m, n in self.minutes.items() if m >= oldest}

    @property
    def is_outage(self) -> bool:
        return self.failed > 1 and self.failed_last - self.failed_first >= SETTLE

    def add(self, when: datetime, status: int) -> None:
        at = int(when.timestamp())
        self.line = max(self.line, at)
        if status in NGINX_ALONE:
            return
        self.visited = max(self.visited, at)
        if status in NO_ANSWER:
            self._failure(at, status)
        else:
            self._answer(at)

    def note_asked(self, when: datetime, status: int, by_nginx: bool = False) -> None:
        """What a question of Control got: every answer of the service counts, also a redirect. `by_nginx`: nginx gave
        the answer itself, for example because of an access list, so it says nothing about the service."""
        at = int(when.timestamp())
        self.asked = max(self.asked, at)
        if status != NGINX_GONE:
            self.line = max(self.line, at)
        self.refused = status if by_nginx else 0
        if by_nginx:
            return
        if status in NO_ANSWER or status <= 0:
            self._failure(at, status)
        else:
            self._answer(at)

    def _failure(self, at: int, status: int) -> None:
        self._count(at, 0, 1)
        self.over = int(self.over and at < self.answer)
        if at < self.answer:  # an answer came later
            return
        self.failed_first = min(self.failed_first, at) if self.failed else at
        if at >= self.failed_last:
            self.failed_last, self.status = at, status
        self.failed += 1

    def _answer(self, at: int) -> None:
        if self.failed and at < self.failed_first:  # it is from before the failures
            self._count(at, 1, 0)
            return
        if self.is_outage:
            self.over = 1
        self._count(at, 1, 0)
        if not self.since or self.is_outage:
            self.since = at
        self.answer = max(self.answer, at)
        self.failed = self.failed_first = self.failed_last = self.status = 0

    def recent(self, now: datetime) -> tuple[int, int]:
        """Answers and failures in the last minutes."""
        first = int(now.timestamp()) // 60 - WINDOW
        found = [n for minute, n in self.minutes.items() if minute >= first]
        return sum(a for a, _f in found), 0 if self.over else sum(f for _a, f in found)

    def dump(self) -> str:
        data = {k: v for k, v in vars(self).items() if k != "minutes"}
        return json.dumps({**data, "minutes": [[m, a, f] for m, (a, f) in self.minutes.items()]})

    @classmethod
    def load(cls, text: str | None) -> Answers:
        try:
            data = json.loads(text or "{}")
            minutes = {int(m): (int(a), int(f)) for m, a, f in data.pop("minutes", [])}
            return cls(**{k: int(v) for k, v in data.items()}, minutes=minutes)
        except (ValueError, TypeError, AttributeError, RecursionError):
            return cls()


def stored(store: Store) -> dict[str, Answers]:
    """Site -> what its log says."""
    return {
        key[len(PREFIX) :]: Answers.load(value)
        for key, value in store.states(PREFIX).items()
        if value not in ("", FORGOTTEN)
    }


@dataclass(frozen=True)
class Mark:
    """One of the three things that make up the state. `state`: ok, warn, bad, unknown, or off (not meant to be)."""

    name: str
    state: str
    text: str


@dataclass(frozen=True)
class Health:
    key: str  # for filters
    level: str  # ok, warn, bad, unknown
    label: str
    why: str
    marks: tuple[Mark, Mark, Mark]
    since: datetime | None = None
    todo: str = ""
    last: datetime | None = None  # the last answer of the service

    @property
    def rank(self) -> int:
        """What needs somebody comes first."""
        return ("bad", "warn", "unknown", "ok").index(self.level)


# of a container behind the site: nginx would not start without it, see app_containers.py
MISSING, STOPPED = "container-missing", "container-stopped"

# key -> what a filter calls it, the worst first
STATES = {
    "nginx-gone": "Offline",
    "unreachable": "App offline",
    "error-page": "Visitors get an error page",
    MISSING: "Container missing",
    STOPPED: "Container stopped",
    "failing": "Some requests fail",
    "not-examined": "Not checked",
    "unknown": "Not known yet",
    "running": "Online",
}

CHECK_SERVICE = (
    "Check that the app runs, and that the address and port of the site in nginx are right. The error log of nginx "
    "has the reason."
)
GET_A_LOG = (
    "nginx has to write a file <site>.access.log for it, in the folder that OAS WAF Control reads. The README says how."
)


LET_IN = (
    "To let OAS WAF Control ask whether the app runs, allow its address in the access list of the site. The page "
    "Settings has the address."
)


CHECK_ADDRESS = (
    "OAS WAF Control asks the app itself if nginx passes the question on. If nginx answers by itself, a check address "
    "of the site helps, such as /health."
)


def _at(seconds: int) -> datetime | None:
    return datetime.fromtimestamp(seconds, UTC) if seconds else None


@dataclass(frozen=True)
class _Service:
    state: str
    key: str
    label: str
    why: str
    since: datetime | None = None
    todo: str = ""


def _which_error(status: int) -> str:
    return {NO_ANSWER_IN_TIME: "none in time", NGINX_GONE: "nginx did not answer"}.get(status, str(status))


APP_ANSWERED = "the app answered"


def said_of(status: int, by_nginx: bool) -> str:
    """What a question of Control got."""
    if by_nginx:
        how = "does not know this name" if status == 1 else f"itself answered ({status})"
        return f"nginx {how}, which says nothing about the app"
    if status == NGINX_GONE:
        return "nginx did not answer"
    if status in NO_ANSWER or status <= 0:
        return f"the app did not answer ({_which_error(status)})"
    return APP_ANSWERED


def _service(a: Answers, now: datetime, reading: bool, log: bool, closed: bool, can_ask: bool) -> _Service:
    def unknown(why: str, todo: str = "") -> _Service:
        return _Service("unknown", "unknown", STATES["unknown"], why, None, todo)

    if not reading and not a.asked:
        return unknown("The access logs of nginx cannot be read, so nothing is known about the answers.", GET_A_LOG)
    last = max(a.answer, a.failed_last)
    refused = ""
    if a.refused and a.asked >= last:
        what = (
            "does not know this name for OAS WAF Control"
            if a.refused == 1
            else f"answered OAS WAF Control ({a.refused})"
        )
        refused = f"nginx itself {what}, which says nothing about the app. "
    if not last or last > (now + AHEAD).timestamp():
        if refused:
            return unknown(refused.strip(), LET_IN)
        if log:
            way_out = CHECK_ADDRESS if can_ask else ""
            return unknown("No visitor has got an answer yet, so nothing is known. The next one tells.", way_out)
        return unknown("There is no access log for this site, so nothing is known about it.", GET_A_LOG)
    seconds = int(now.timestamp())
    is_fresh = seconds - last <= FRESH.total_seconds()
    answers, failures = a.recent(now)
    if a.failed:
        mostly = failures >= MOST and failures >= MOST_SHARE * (answers + failures)
        since = _at(a.failed_first)
        long_enough = mostly or (a.failed > 1 and seconds - a.failed_first >= SETTLE)
        status = _which_error(a.status)
        if long_enough and is_fresh and a.status == NGINX_GONE:
            why = "nginx did not answer OAS WAF Control, so nobody reaches the site."
            return _Service("bad", "nginx-gone", STATES["nginx-gone"], why, since, "Check that nginx runs.")
        if is_fresh and a.status == 503 and closed:  # no need to wait: both sides say so
            why = "OAS WAF is away, and this site is set to answer with 503 then (waf_agent_down block;)."
            todo = "Start OAS WAF again. Visitors get in without it if the site says waf_agent_down pass;."
            return _Service("closed", "error-page", STATES["error-page"], why, since, todo)
        if long_enough and is_fresh:
            many = f"the last {a.failed}" if a.failed > 1 else f"{failures} of {answers + failures}"
            why = f"nginx gets no usable answer from the app: {many} answers were errors ({status})."
            return _Service("bad", "unreachable", STATES["unreachable"], why, since, CHECK_SERVICE)
        if seconds - a.failed_first >= SETTLE:
            when = ago(timedelta(seconds=seconds - last))
            why = f"The last answer, {when} ago, was an error ({status}). The next visitor tells whether it is over."
            return _Service("warn", "failing", "Last answer was an error", why, since, CHECK_SERVICE)
    if not is_fresh:
        gone = ago(timedelta(seconds=seconds - last))
        if refused:
            return unknown(f"{refused}The last answer came {gone} ago.", LET_IN)
        way_out = CHECK_ADDRESS if can_ask else ""
        return unknown(f"The last visitor came {gone} ago and got an answer. Nobody has asked since.", way_out)
    if failures >= SOME and failures >= SOME_SHARE * (answers + failures):
        why = (
            f"{failures} of {answers + failures} answers in the last {WINDOW} minutes were errors (502, 503 or 504). "
            + ("" if a.failed else "The last one was not. ")
            + f"After a restart of the app this goes away by itself within {WINDOW} minutes."
        )
        return _Service("warn", "failing", STATES["failing"], why, None, CHECK_SERVICE)
    why = f"The app answered {ago(timedelta(seconds=max(0, seconds - a.answer)))} ago."
    return _Service("ok", "running", STATES["running"], why, _at(a.since))


def _examined(examined: SiteState | None, own: bool) -> Mark:
    name = "Checked"
    if own:
        return Mark(name, "off", "never checked, so that you do not lock yourself out")
    if examined is None:
        return Mark(name, "unknown", "not known whether requests are checked")
    if examined.state == EXAMINED:
        return Mark(name, "ok", "requests are checked" + (f", {examined.why}" if examined.why else ""))
    if examined.state == NOT_EXAMINED:
        text = f"requests are not checked: {examined.why}"
        return Mark(name, "off" if examined.meant else "bad", text)
    return Mark(name, "unknown", f"not known whether requests are checked: {examined.why}")


def health(
    answers: Answers | None,
    examined: SiteState | None,
    now: datetime,
    *,
    own: bool = False,
    closed: bool = False,
    log: bool = True,
    reading: bool = True,
    can_ask: bool = False,
) -> Health:
    """`own`: the site of this interface. `closed`: nginx answers with 503 while the agent is away, and it is away.
    `log`: the site has an access log. `reading`: the logs can be read.
    `can_ask`: Control asks sites without visitors, and this is one that a check address can be entered for."""
    a = answers or Answers()
    service = _service(a, now, reading, log, closed, can_ask)
    checked = _examined(examined, own)
    is_served = (
        (reading or a.asked > 0)
        and 0 < a.line <= (now + AHEAD).timestamp()
        and now.timestamp() - a.line <= FRESH.total_seconds()
    )
    nginx = Mark(
        "nginx",
        "ok" if is_served else "unknown",
        f"nginx served it {ago(timedelta(seconds=max(0, int(now.timestamp()) - a.line)))} ago"
        if is_served
        else "nginx did not answer"
        if service.key == "nginx-gone"
        else "nobody asked nginx for it in the last hour",
    )
    marks = (nginx, Mark("App", {"closed": "unknown"}.get(service.state, service.state), service.why), checked)
    if service.state == "ok" and checked.state == "bad":
        why = f"It is online, but its {checked.text}."
        todo = "The page Status says whether OAS WAF works."
        return Health("not-examined", "warn", STATES["not-examined"], why, marks, None, todo, _at(a.answer))
    if service.state == "ok" and checked.state == "off" and not own:  # on purpose, so nothing is wrong
        why = f"{service.why} Its {checked.text}."
        return Health("not-examined", "ok", "Online, not checked", why, marks, last=_at(a.answer))
    if service.state == "ok" and checked.state == "unknown":
        why = f"{service.why} But it is {checked.text}."
        return Health("unknown", "unknown", "Online, but not known whether checked", why, marks, last=_at(a.answer))
    level = "bad" if service.state == "closed" else service.state
    return Health(service.key, level, service.label, service.why, marks, service.since, service.todo, _at(a.answer))


def without_container(
    h: Health, name: str, is_stopped: bool, since: datetime | None, nginx_runs: bool = True
) -> Health:
    """The state of a site whose container nginx would not find any more. It says more than that the app is offline."""
    if h.key in ("nginx-gone", "error-page"):  # nobody reaches the site now
        return h
    key = STOPPED if is_stopped else MISSING
    what = (
        f"The container “{name}” is stopped." if is_stopped else f"nginx does not find the container “{name}” any more."
    )
    state = (
        "goes on running, but it would not start again"
        if nginx_runs
        else "does not run either, and it would not start like this"
    )
    why = f"{what} nginx {state}, for any site."
    todo = "Start the container, or change or remove the site."
    return Health(key, "bad" if h.level == "bad" else "warn", STATES[key], why, h.marks, since, todo, h.last)


Hours = MutableMapping[str, list[int]]  # "YYYY-MM-DDTHH" in UTC -> answers, failures, and down: 0, 1 or 2 for nginx


def note_hour(hours: Hours, answers: Answers, when: datetime, status: int) -> None:
    """After an answer was added to `answers`: what it means for its hour. An hour was down if the site was, by the
    same rule as its state now."""

    def hour(at: datetime) -> list[int]:
        return hours.setdefault(at.astimezone(UTC).strftime("%Y-%m-%dT%H"), [0, 0, 0])

    if status not in NO_ANSWER and status > 0:
        hour(when)[0] += 1
        return
    hour(when)[1] += 1
    first = _at(answers.failed_first)
    if answers.is_outage and first is not None and first <= when:
        for at in (first, when):
            hour(at)[2] = max(hour(at)[2], 2 if status == NGINX_GONE else 1)


def hour_state(row: Iterable[int] | None) -> str:
    """ok, warn (the service did not answer), bad (nothing did) or unknown."""
    answers, failures, down = row or (0, 0, 0)
    if down:
        return "bad" if down > 1 else "warn"
    if failures >= MOST and failures >= MOST_SHARE * (answers + failures):
        return "warn"
    return "ok" if answers else "unknown"


def read_answers(
    lines: list[tuple[datetime, int]], into: Answers, now: datetime, hours: Hours | None = None
) -> Answers:
    """The lines of the log, as time and status. `hours`: is filled with what they say about each hour."""
    for when, status in lines:
        if when <= now + AHEAD:
            into.add(when, status)
            if hours is not None and status not in NGINX_ALONE:
                note_hour(hours, into, when, status)
    return into
