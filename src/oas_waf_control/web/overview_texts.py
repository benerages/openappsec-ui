"""Every word of the overview, so that it can be translated in one place."""

from __future__ import annotations

from datetime import datetime, timedelta

from ..site_problems import ERROR_PAGE, ERRORS, GONE, NO_ANSWER, NOT_EXAMINED

TITLE = "Overview"
TODAY = "Today"
SITES_RUNNING = "Sites running"
REQUESTS = "Requests in 24 hours"
BLOCKED = "Blocked"
TO_DO = "To do"
ALL_NUMBERS = "All numbers"
SHOW_BLOCKED = "Show blocked"
SHOW_OPEN = "Show open"
NOTHING_OPEN = "Nothing open"
NOT_COUNTED = "Not counted"

NO_SITE = "No site yet"
NOTHING_EXAMINED = "Nothing is examined"
MAYBE_EXAMINED = "Examination not known"
SOME_NOT_EXAMINED = "Some not examined"
REFUSED = "Policy was refused"
NO_POLICY = "Protection not known"

PASSED = "passed"
WAS_BLOCKED = "blocked"
REPORTED = "only reported"
NOT_CHECKED = "not examined"
PART_NOT_CHECKED = "partly not examined"

REQUESTS_HELP = (
    "Each bar is 30 minutes: passed requests below, blocked ones above.",
    "Hatched is a time in which nginx let requests pass without an examination.",
)
FOUND = "Blocked and reported"
FOUND_HELP = (
    "The same 24 hours with a scale of their own, because these requests are hardly visible above.",
    "Only reported: a site that does not block yet, or a finding that is too weak for it.",
)
NO_LOGS = (
    "Requests are counted from the access logs of nginx. Set OAS_CONTROL_NGINX_LOG_DIR and give each site a file "
    "<site>.access.log, see the README."
)

SITES = "Sites"
SITES_HELP = (
    "Each bar is one hour, the last one on the right.",
    "Green: the site runs and the service behind it answers. Yellow: the service does not answer. Red: visitors do not "
    "reach the site at all. Grey: not known.",
    "“only reports” means: attacks are reported, but not blocked yet.",
)
HOUR = {"ok": "answers", "warn": "no answer", "bad": "down", "unknown": "not known"}
ONLY_REPORTS = "only reports"
WORDS = {
    NO_ANSWER: "no answer",
    ERRORS: "some errors",
    ERROR_PAGE: "error page",
    GONE: "down",
    NOT_EXAMINED: "not examined",
}

KINDS = "Attack types"
COUNTRIES = "Countries"
OTHERS = "Others"

NOBODY_TOLD = "Nobody gets a message when the protection is gone"
NOTIFICATIONS = "Notifications"
CLOSE = "Close"
ALL = "All sites"
POLICY = "Policy"
LOGS = "Access logs"
CONTROL = "OAS WAF Control"
POLICY_UNREAD = "Cannot be read, so what is open is not known"
LOGS_UNREAD = "Cannot be read, so requests are missing"
OPEN_TO_EVERYBODY = "Can be reached from everywhere"
HELP = "Help"


def all_sites(n: int) -> str:
    return f"All {n}"


def running(n: int) -> str:
    return f"{n:,} running"


def no_answer(n: int) -> str:
    return f"{n:,} no answer"


def only_report(n: int) -> str:
    return f"{n:,} only report{'s' if n == 1 else ''}"


def not_known(n: int) -> str:
    return f"{n:,} not known"


def of_kind(kind: str, n: int) -> str:
    """For the foot of the first tile, in three words."""
    return f"{n:,} {'with errors' if kind == ERRORS else WORDS[kind]}"


def protected(blocking: int, reporting: int, left_out: int) -> str:
    """`left_out`: not examined on purpose. There is room for two, and those that only report stand beside the sites."""
    parts = [f"{blocking:,} protected"] if blocking or not (reporting or left_out) else []
    if left_out:
        parts.append(f"{left_out:,} {NOT_CHECKED}")
    elif reporting:
        parts.append(only_report(reporting))
    return ", ".join(parts)


def last_answer(at: str) -> str:
    return f"last answer {at}" if at else "not known"


def more(n: int) -> str:
    return f"{n:,} more"


def span(start: str, end: str) -> str:
    return f"{start} to {end}"


def bar(label: str, parts: list[tuple[str, int]]) -> str:
    return f"{label}: " + ", ".join(f"{n:,} {name}" for name, n in parts)


def hours_said(times: dict[str, list[str]]) -> str:
    """The bars of a site for a screen reader: what was not good, and when."""
    said = [f"{HOUR[state]} {', '.join(spans)}" for state, spans in times.items() if spans]
    return "24 hours: " + ("; ".join(said) if said else HOUR["ok"])


def site_since(kind: str, at: str) -> str:
    text = {
        NO_ANSWER: "The service does not answer",
        ERRORS: "Some requests fail",
        ERROR_PAGE: "Visitors get an error page",
        GONE: "nginx does not answer",
        NOT_EXAMINED: "Its requests are not examined",
    }[kind]
    return f"{text} since {at}" if at else text


def length(time: timedelta) -> str:
    minutes = max(1, round(time.total_seconds() / 60))
    if minutes < 120:
        return f"{minutes} minute{'' if minutes == 1 else 's'}"
    return f"{round(minutes / 60)} hours"


def gap(time: timedelta, at: str, part: bool) -> str:
    return f"{length(time)} {PART_NOT_CHECKED if part else NOT_CHECKED}, {at}"


def gaps(n: int, time: timedelta, at: str) -> str:
    return f"{n} times {NOT_CHECKED}, {length(time)} in all, last {at}"


def still_not_examined(at: str, why: str) -> str:
    return f"Not examined since {at}" if at else f"Not examined: {why}"


def group(count: int, blocked: bool, kind: str) -> str:
    what = f"{count:,} request{'' if count == 1 else 's'} {'blocked' if blocked else 'reported'}"
    return f"{what}, {kind}" if kind else what


def requests_chart(total: int) -> str:
    return f"Requests per half hour, passed and blocked, {total:,} in all"


def found_chart(blocked: int, reported: int) -> str:
    return f"Blocked and only reported per half hour, {blocked:,} and {reported:,}"


def clock(at: datetime) -> str:
    return f"{TODAY} {at:%H:%M}"
