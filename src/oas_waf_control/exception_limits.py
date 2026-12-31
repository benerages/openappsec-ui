"""What makes an exception narrower: the place, the method and an end. OAS WAF says in its
numbers that it reads these keys; an older version refuses the whole policy because of one of them. What it accepts is in
docs/behaviour/exceptions.md of its repository."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

import regex

from .events import Event
from .policy import PolicyException

if TYPE_CHECKING:
    from .protection_state import Numbers

PLACE, METHOD, END = "paramLocation", "method", "expires"
LIMIT_KEYS = (PLACE, METHOD, END)
LIMIT_WORDS = {PLACE: "a place", METHOD: "a method", END: "an end"}
LIMIT_LABELS = {PLACE: "Place", METHOD: "Method", END: "End"}

# the word in the file -> what it is called, and how it stands in a sentence
PLACES: Mapping[str, tuple[str, str]] = {
    "url": ("URL parameters", "in the URL parameters"),
    "body": ("Fields of the body", "in the fields of the body"),
    "raw-body": ("Body without fields", "in a body without fields"),
    "cookie": ("Cookie", "in a cookie"),
    "header": ("Header", "in a header"),
    "referer": ("Referer", "in the referer"),
    "path": ("Path", "in the path"),
}
SHORT_PLACES = {"body": "in the body"}  # in a title, beside the name of the field
NAMELESS_PLACES = frozenset({"path", "raw-body"})
_OF_AN_EVENT = {
    "url parameter": "url",
    "url": "path",
    "cookie": "cookie",
    "header": "header",
    "referer": "referer",
    "referer parameter": "referer",
}

OFFERED_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
METHODS = frozenset(
    "GET POST DELETE PATCH PUT CONNECT OPTIONS HEAD TRACE MKCOL COPY MOVE PROPFIND PROPPATCH LOCK UNLOCK "
    "VERSION-CONTROL REPORT INDEX CHECKOUT CHECKIN UNCHECKOUT MKWORKSPACE UPDATE LABEL MERGE BASELINE-CONTROL "
    "MKACTIVITY ORDERPATCH ACL SEARCH MKREDIRECTREF BIND UNBIND REBIND MKCALENDAR QUERY LINK UNLINK "
    "UPDATEREDIRECTREF".split()
)

UNTIL, KEEP, FOREVER = "until", "keep", "no"
HOURS = {"1": "1 hour", "4": "4 hours", "24": "24 hours"}
_HAS_ZONE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)")
_IS_LOCAL = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?")
NEEDS_SOME = (
    "An exception with an end has to name a site or an address, and not all of them. "
    "Without that it would open every site for that time."
)


# --- the place -----------------------------------------------------------------------------------
def place_of(e: Event) -> str:
    """Where the finding of an event stands, as an exception writes it; "" if the event does not say it."""
    if e.matched_location == "body":
        return "body" if e.matched_parameter else "raw-body"
    return _OF_AN_EVENT.get(e.matched_location, "")


def in_places(places: Iterable[str], *, short: bool = False) -> str:
    """in the URL parameters or in a cookie"""
    words = [
        (SHORT_PLACES.get(place) if short else None) or PLACES.get(place, ("", f"in {place}"))[1] for place in places
    ]
    return " or ".join(words)


# --- the end -------------------------------------------------------------------------------------
GRACE = timedelta(minutes=1)  # from the end of an exception until it is deleted


def _parsed(value: str) -> datetime | None:
    if not _HAS_ZONE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def end_of(exc: PolicyException) -> datetime | None:
    """None without an end. One that cannot be read counts as over: OAS WAF refuses such an exception."""
    if END not in exc.conditions:
        return None
    values = exc.conditions[END]
    found = _parsed(values[0]) if len(values) == 1 else None
    return found or datetime.min.replace(tzinfo=UTC)


def has_ended(exc: PolicyException, now: datetime | None = None) -> bool:
    end = end_of(exc)
    return end is not None and end <= (now or datetime.now(UTC))


def end_is_unreadable(exc: PolicyException) -> bool:
    return end_of(exc) == datetime.min.replace(tzinfo=UTC)


def is_over(exc: PolicyException, now: datetime | None = None, *, grace: bool = True) -> bool:
    """Whether to delete it. Not one with an end that cannot be read: that is a mistake by hand, not over. `grace`: a
    little later, so that a clock that is put right by some seconds deletes nothing too early."""
    end = end_of(exc)
    if end is None or end_is_unreadable(exc):
        return False
    return end <= (now or datetime.now(UTC)) - (GRACE if grace else timedelta(0))


def end_text(exc: PolicyException, tz: str) -> str:
    return shown_time(exc.conditions[END][0], tz) if exc.conditions.get(END) else ""


def shown_time(value: str, tz: str) -> str:
    """An end as the pages write times; what cannot be read stays as it is."""
    found = _parsed(value)
    try:
        return found.astimezone(ZoneInfo(tz)).strftime("%d.%m.%Y %H:%M") if found else value
    except OverflowError:
        return value


def time_left(exc: PolicyException, now: datetime) -> str:
    """3 hours"""
    end = end_of(exc)
    minutes = max(0, round((end - now).total_seconds() / 60)) if end else 0
    if minutes < 1:
        return "less than a minute"
    hours = round(minutes / 60)
    if minutes < 60:
        number, unit = minutes, "minute"
    elif hours < 48:
        number, unit = hours, "hour"
    else:
        number, unit = round(hours / 24), "day"
    return f"{number} {unit}{'' if number == 1 else 's'}"


def read_end(lasts: str, until: str, now: datetime, tz: str) -> str:
    """The end that a form asks for, with its zone; "" for none. Whatever cannot be read is a ValueError, so that no
    mistake makes an exception that lasts for ever."""
    if lasts == FOREVER or not (lasts or until):
        return ""
    zone = ZoneInfo(tz)
    if lasts in HOURS:
        end = (now.astimezone(UTC) + timedelta(hours=int(lasts))).astimezone(zone)
        return end.isoformat(timespec="seconds")
    if lasts != UNTIL:
        raise ValueError("Choose how long the exception lasts.")
    until = until.strip()
    try:
        if not _IS_LOCAL.fullmatch(until):
            raise ValueError(until)
        end = datetime.fromisoformat(until).replace(tzinfo=zone)
        if end.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != end.replace(tzinfo=None):
            raise ValueError("There is no such time: the clock is set forward that night. Enter a later one.")
    except (ValueError, OverflowError) as err:
        if "clock" in str(err):
            raise
        raise ValueError("Enter a day and a time until which the exception lasts.") from None
    # In UTC, as two times of one zone are compared as the clock shows them. An hour that comes twice is the first one
    # as long as that is still to come.
    for one in (end, end.replace(fold=1)):
        if one.astimezone(UTC) > now.astimezone(UTC):
            return one.isoformat(timespec="seconds")
    raise ValueError("This end is over already. Enter a later time.")


# --- what OAS WAF would refuse -------------------------------------------------------------------
# Two names with nothing in common: a pattern for both of a pair is for every site, as OAS WAF sees it too.
_ANY_TWO = (
    ("kwxq.test", "vbnj.invalid"),
    ("zh.kwxq.test", "mr.vbnj.invalid"),
    ("kwxq.test:8443", "vbnj.invalid:9080"),
    ("kwxq.zz", "vbnj.qq"),
    ("zh.kwxq.zz", "mr.vbnj.qq"),
    ("kwxq.zz:8443", "vbnj.qq:9080"),
)
_MATCH_SECONDS = 0.05


def _is_for_some_hosts(patterns: Sequence[str]) -> bool:
    def has(host: str) -> bool:
        return any(regex.fullmatch(pattern, host, timeout=_MATCH_SECONDS) for pattern in patterns)

    try:
        return bool(patterns) and not has("") and not any(has(one) and has(other) for one, other in _ANY_TWO)
    except (regex.error, ValueError, TimeoutError):
        return False  # cannot tell


MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")  # every IPv4 address in the form of IPv6


def _is_for_some_addresses(networks: Sequence[str]) -> bool:
    def is_all(text: str) -> bool:
        network = ipaddress.ip_network(text, strict=False)
        # OAS WAF takes a wider one than MAPPED, but whoever writes that means everybody; see read_network in trusted.py
        return network.prefixlen == 0 or (isinstance(network, ipaddress.IPv6Network) and MAPPED.subnet_of(network))

    try:
        return bool(networks) and not any(map(is_all, networks))
    except ValueError:
        return False


def check_limits(conditions: Mapping[str, Sequence[str]]) -> None:
    """Raises ValueError for what would make OAS WAF refuse the whole policy, and for an end for nearly everybody."""
    for place in conditions.get(PLACE, ()):
        if place not in PLACES:
            raise ValueError(f"not a place in a request: {place}")
    for method in conditions.get(METHOD, ()):
        if method not in METHODS:
            raise ValueError(f"not a method: {method}")
    nameless = [PLACES[place][0] for place in conditions.get(PLACE, ()) if place in NAMELESS_PLACES]
    if nameless and conditions.get("paramName"):
        raise ValueError(
            f"{' and '.join(nameless)}: there is no name there. Take the parameter out, or choose another place."
        )
    ends = conditions.get(END, ())
    if len(ends) > 1:
        raise ValueError("An exception has one end.")
    if ends and _parsed(ends[0]) is None:
        raise ValueError(f"not a day and a time with a zone: {ends[0]}")
    if ends and not (
        _is_for_some_hosts(conditions.get("hostName", ())) or _is_for_some_addresses(conditions.get("sourceIp", ()))
    ):
        raise ValueError(NEEDS_SOME)


# --- what this OAS WAF reads ---------------------------------------------------------------------
def known_keys(numbers: Numbers | None) -> set[str] | None:
    """Which of these keys the running OAS WAF reads; None as long as it has not said it."""
    return None if numbers is None else set(LIMIT_KEYS) & numbers.exception_keys


def limits_in(exc: PolicyException) -> list[str]:
    return [key for key in LIMIT_KEYS if key in exc.conditions]


def and_so_on(words: Sequence[str]) -> str:
    """a, b and c"""
    return " and ".join(filter(None, [", ".join(words[:-1]), *words[-1:]]))


def unknown_keys(exceptions: Iterable[PolicyException], known: Collection[str] | None) -> dict[str, list[str]]:
    """Name of an exception -> its keys because of which this OAS WAF refuses the policy."""
    if known is None:
        return {}
    return {exc.name: keys for exc in exceptions if (keys := [key for key in limits_in(exc) if key not in known])}
