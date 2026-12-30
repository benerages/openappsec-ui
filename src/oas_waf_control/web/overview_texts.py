"""Every word of the overview, so that it can be translated in one place."""

from __future__ import annotations

from datetime import datetime, timedelta

from ..site_health import MISSING, STOPPED
from ..site_problems import ERROR_PAGE, ERRORS, GONE, NO_ANSWER, NOT_EXAMINED

TITLE = "Overview"
TODAY = "Today"
SITES_RUNNING = "Sites online"
REQUESTS = "Requests in 24 hours"
BLOCKED = "Blocked"
OPEN_EVENTS = "Open events"
ATTENTION = "What needs attention"
ALL_NUMBERS = "Statistics"
SHOW_BLOCKED = "Show blocked"
SHOW_OPEN = "Show open"
NOTHING_OPEN = "Nothing open"
OPEN_UNKNOWN = "Not known"
NOT_COUNTED = "Not counted"

NO_SITE = "No site yet"
NOTHING_EXAMINED = "Nothing is checked"
MAYBE_EXAMINED = "Not known if checked"
SOME_NOT_EXAMINED = "Some not checked"
REFUSED = "Protection settings refused"
NO_POLICY = "Protection not known"

PASSED = "passed"
WAS_BLOCKED = "blocked"
REPORTED = "found, not blocked"
NOT_CHECKED = "not checked"
PART_NOT_CHECKED = "partly not checked"

REQUESTS_HELP = (
    "Each bar is 30 minutes: passed requests below, blocked ones above.",
    "Hatched is a time in which nginx let requests pass without a check.",
)
FOUND = "Suspicious requests"
FOUND_HELP = (
    "The same 24 hours with a scale of their own, because these requests are hardly visible above.",
    "Found, not blocked: the site is set to “Watch only”, or it is not sure enough that it is an attack.",
)
NO_LOGS = (
    "Requests are counted from the access logs of nginx. Set OAS_CONTROL_NGINX_LOG_DIR and give each site a file "
    "<site>.access.log, see the README."
)

SITES = "Sites"
CHOOSE = "Choose sites"
CHOOSE_TITLE = "Sites on the overview"
CHOOSE_LEAD = (
    "Take the tick away from a site that should not count under “Sites online”, for example an internal one or one that "
    "hardly anybody visits. This is the same for all users."
)
CHOOSE_SAME = "The site stays protected, its events are counted, and notifications about it come as before."
CHOOSE_SHOWN, CHOOSE_STATE, CHOOSE_REQUESTS = "Site", "Now", "Requests in 24 hours"
CHOOSE_SAVE, CHOOSE_BACK = "Save", "Overview"
CHOOSE_NEW = "A new site is on the overview until you take it away here."
SITES_HELP = (
    "Each bar is one hour, the last one on the right.",
    "Green: online. Yellow: the app behind nginx is offline. Red: the site is offline, visitors do not reach it at all. "
    "Grey: not known.",
    "“watch only” means: attacks are found, but not blocked yet.",
)
HOUR = {"ok": "online", "warn": "app offline", "bad": "offline", "unknown": "not known"}
ONLY_REPORTS = "watch only"
WORDS = {
    NO_ANSWER: "app offline",
    ERRORS: "some errors",
    ERROR_PAGE: "error page",
    GONE: "offline",
    NOT_EXAMINED: "not checked",
    MISSING: "container missing",
    STOPPED: "container stopped",
}

KINDS = "Attack types"
COUNTRIES = "Countries"
OTHERS = "Others"

NOBODY_TOLD = "Nobody is notified when the protection is down"
NOTIFICATIONS = "Notifications"
CLOSE = "Hide"
ALL = "All sites"
POLICY = "Protection settings"
LOGS = "Access logs"
CONTROL = "OAS WAF Control"
POLICY_UNREAD = "Cannot be read, so what is open is not known"
LOGS_UNREAD = "Cannot be read, so requests are missing"
OPEN_TO_EVERYBODY = "Can be reached from everywhere"
HELP = "Help"


def all_sites(n: int) -> str:
    return f"All {n}"


def hidden(n: int) -> str:
    return f"{n:,} hidden"


def running(n: int) -> str:
    return f"{n:,} online"


def no_answer(n: int) -> str:
    """Of these, nginx answers for some, so “offline” would be wrong for them."""
    return f"{n:,} not online"


def only_report(n: int) -> str:
    return f"{n:,} {ONLY_REPORTS}"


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


def more_events(n: int, others: bool) -> str:
    """`others`: some of them stand above."""
    return f"{n:,} {'more ' if others else ''}open event{'' if n == 1 else 's'}"


def more_problems(n: int) -> str:
    return f"{n:,} more problem{'' if n == 1 else 's'}"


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
        NO_ANSWER: "App offline",
        ERRORS: "Some requests fail",
        ERROR_PAGE: "Visitors get an error page",
        GONE: "Site offline",
        NOT_EXAMINED: "Its requests are not checked",
        MISSING: f"nginx would not start again: {WORDS[MISSING]}",
        STOPPED: f"nginx would not start again: {WORDS[STOPPED]}",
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
    return f"Not checked since {at}" if at else f"Not checked: {why}"


def group(count: int, blocked: bool, kind: str) -> str:
    what = f"{count:,} request{'' if count == 1 else 's'} {WAS_BLOCKED if blocked else REPORTED}"
    return f"{what}, {kind}" if kind else what


def requests_chart(total: int) -> str:
    return f"Requests per half hour, passed and blocked, {total:,} in all"


def found_chart(blocked: int, reported: int) -> str:
    return f"Suspicious requests per half hour, {blocked:,} blocked and {reported:,} not blocked"


def clock(at: datetime) -> str:
    return f"{TODAY} {at:%H:%M}"
