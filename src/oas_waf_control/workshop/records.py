"""What the workshop reads from the database: the events, put together where they are the same, and how much each
address used each site. Nothing here is asked of the agent."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from datetime import datetime

from ..db import Store
from ..events import Event, is_no_attack
from ..timefmt import to_agent_ts

DAYS = 30  # as far as the workshop looks back
MOST = 200_000  # kinds of events that are read, the newest first
# Signs that the agent never learns as ordinary, whoever sends them; compared without blanks
NEVER_ORDINARY = (
    "/environ",
    "/etc/passwd",
    "/win.ini",
    "\\win.ini",
    ".bash_history",
    ".bash_logout",
    ".ksh_history",
    ".ssh",
    "boot.ini",
)
_NEVER = " OR ".join(["instr(replace(lower(matched_sample), ' ', ''), ?) > 0"] * len(NEVER_ORDINARY))
# without the requests in which nothing was found, and those that an exception decided about
_EVENTS = f"""
    SELECT substr(event_time, 1, 13) AS hour, host, http_host, path, matched_parameter, matched_location, incident_type,
           severity, action, signature, country, source_ip,
           CASE WHEN matched_parameter = '' AND matched_location = 'body' AND signature = ''
                THEN substr(matched_sample, 1, max(0, min(instr(matched_sample, '='), 62) - 1)) ELSE '' END,
           max({_NEVER}), count(*), max(id)
    FROM events
    WHERE event_time >= ? AND event_time <= ? AND incident_type != '' AND override NOT IN ('Accept', 'Drop')
    GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 ORDER BY 16 DESC LIMIT ?"""
_TRAFFIC = """
    SELECT site, ip, substr(hour, 1, 10) AS day, sum(requests), sum(c4xx), sum(c5xx) FROM traffic
    WHERE hour >= ? AND hour <= ? GROUP BY 1, 2, 3"""


_FIELD = re.compile(r"[a-z0-9_.\[\]-]{1,60}")
# the names of the parts of a value that the agent divides, see docs/behaviour/deep.md there
_PARTS = re.compile(r"(?:\.(?:pipe|sem|asterisk|comma|amp))+$")


@dataclass(slots=True)
class Record:
    """Events of one hour that differ in nothing that counts here."""

    hour: str
    host: str
    http_host: str
    path: str
    field: str
    place: str
    types: str
    severity: str
    action: str
    signature: str
    country: str
    source: str
    only_field: str  # what stands before the first = of a body without fields
    never_ordinary: int
    count: int
    latest_id: int

    def __post_init__(self) -> None:
        # A form with one field is examined as one text. An exception with the name of the field works all the same.
        if self.only_field and not _FIELD.fullmatch(self.only_field):
            self.only_field = ""
        self.field = self.field or self.only_field

    @property
    def base_field(self) -> str:
        """The field whose value the agent has divided, if this is a part of one."""
        return _PARTS.sub("", self.field) or self.field

    @property
    def day(self) -> str:
        return self.hour[:10]

    @property
    def site(self) -> str:
        return plain_name(self.http_host or self.host)

    @property
    def is_limit(self) -> bool:
        """A country, a limit or a method was the reason."""
        return not self.signature and is_no_attack(self.types)

    def event(self) -> Event:
        """As much of an event as an exception for a site, a path, a field, a rule or a sender looks at."""
        return Event(
            "",
            "",
            self.host,
            self.http_host,
            "",
            self.path,
            "",
            self.source,
            self.types,
            self.severity,
            self.action,
            "",
            self.place,
            self.field,
            "",
            "",
            signature=self.signature,
            country=self.country,
        )


@functools.lru_cache(maxsize=4096)
def plain_name(host: str) -> str:
    """A host name as nginx compares it: in small letters, without a port and a dot at its end."""
    return re.sub(r":[0-9]*$", "", host.strip().lower()).rstrip(".")


@dataclass
class Use:
    """How much a sender used a site, from its access log."""

    requests: int = 0
    refused: int = 0  # answers from 400 to 499
    failed: int = 0
    days: set[str] = field(default_factory=set)
    by_day: dict[str, tuple[int, int]] = field(default_factory=dict)  # day -> answered, refused


type Traffic = dict[str, dict[str, Use]]  # site -> address -> its use


def read(store: Store, now: datetime, since: datetime) -> tuple[list[Record], bool, Traffic]:
    """The events, whether there were more than MOST, and the use of the sites."""
    ahead = now.replace(hour=23, minute=59, second=59)
    events, traffic = store.read_apart(
        (_EVENTS, (*NEVER_ORDINARY, to_agent_ts(since), to_agent_ts(ahead), MOST + 1)),
        (_TRAFFIC, (since.strftime("%Y-%m-%dT%H"), ahead.strftime("%Y-%m-%dT%H"))),
    )
    found: Traffic = {}
    for site, address, day, requests, refused, failed in traffic:
        use = found.setdefault(plain_name(site), {}).setdefault(address, Use())
        use.requests += requests
        use.refused += refused
        use.failed += failed
        use.days.add(day)
        use.by_day[day] = (requests - refused - failed, refused)
    return [Record(*row) for row in events[:MOST]], len(events) > MOST, found
