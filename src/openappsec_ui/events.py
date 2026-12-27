"""Parse open-appsec agent log lines (JSON on the agent's stdout)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, NamedTuple

WEB_REQUEST = "Web Request"
POLICY_LOADED = "Web AppSec Policy Loaded Successfully"
POLICY_REFUSED = "Web AppSec Policy Not Loaded"  # only oas-agent writes it
MAX_PROBLEMS = 100  # of a policy that are kept
# Types of events of oas-agent that are not about what is in the request
_NOT_AN_ATTACK = frozenset({"Geo Filter", "Request Rate Limit", "Inspection limit"})


@dataclass
class Event:
    ref_id: str
    event_time: str
    host: str
    http_host: str
    method: str
    path: str
    query: str
    source_ip: str
    incident_type: str
    severity: str
    action: str
    confidence: str
    matched_location: str
    matched_parameter: str
    matched_sample: str
    raw: str
    override: str = ""  # waapOverride: Accept or Ignore when an exception changed the verdict

    @property
    def harmless(self) -> bool:
        """The agent found nothing in this request. It logs such requests when an exception matches
        them. With Ignore it had found something, and an exception made it skip that. Only what looks
        exactly like the events measured counts, the rest stays in the lists. _HARMLESS in db.py is
        the same in SQL."""
        return (
            not (self.incident_type or self.matched_location or self.matched_parameter or self.matched_sample)
            and self.action == "Detect"
            and self.severity == "Info"
            and self.override in ("Accept", "None")
        )

    @property
    def by_country_or_limit(self) -> bool:
        """The country or a limit was the reason, not an attack. The usual exception, for the site and
        the path, would let everybody through there uninspected."""
        types = {part.strip() for part in self.incident_type.split(",") if part.strip()}
        return bool(types) and types <= _NOT_AN_ATTACK


class Problem(NamedTuple):
    weight: str  # error or warning
    at: str  # place in the file, such as practices[0].web-attacks
    text: str


class Report(NamedTuple):
    """What an agent says about a policy file."""

    problems: tuple[Problem, ...] = ()
    left_out: int = 0  # so many more


@dataclass
class PolicyLoaded:
    event_time: str
    report: Report = Report()


@dataclass
class PolicyRefused:
    """The policy before it stays in force."""

    event_time: str
    report: Report = Report()


@dataclass
class Stats:
    """The numbers that oas-agent writes once a minute."""


type Line = Event | PolicyLoaded | PolicyRefused | Stats | None


def _s(value: Any) -> str:
    # JSON can name half of a surrogate pair, which is no text that can be stored
    return "" if value is None else str(value).encode("utf-8", "replace").decode()


def _load(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError, RecursionError):  # nested too deeply
        return None


def _report(data: Any) -> Report:
    if not isinstance(data, dict):
        return Report()
    found = data.get("policyProblems")
    problems = [
        Problem(_s(item.get("weight")), _s(item.get("at")), _s(item.get("text")))
        for item in (found if isinstance(found, list) else [])
        if isinstance(item, dict)
    ]
    left_out = data.get("policyProblemsLeftOut")
    more = left_out if isinstance(left_out, int) and left_out > 0 else 0
    return Report(tuple(problems[:MAX_PROBLEMS]), more + max(0, len(problems) - MAX_PROBLEMS))


def _event(doc: Any, line: str) -> Line:
    """An Event, what an agent did with the policy, its numbers, or None for any other line."""
    if not isinstance(doc, dict):
        return None
    name = doc.get("eventName")
    if doc.get("kind") == "stats" and name is None:
        return Stats()
    if doc.get("eventAudience") != "Security":
        return None
    if name == POLICY_LOADED:
        return PolicyLoaded(_s(doc.get("eventTime")), _report(doc.get("eventData")))
    if name == POLICY_REFUSED:
        return PolicyRefused(_s(doc.get("eventTime")), _report(doc.get("eventData")))
    if name != WEB_REQUEST:
        return None
    data = doc.get("eventData")
    if not isinstance(data, dict):
        data = {}
    http_host = _s(data.get("httpHostName"))
    return Event(
        ref_id=_s(data.get("eventReferenceId")),
        event_time=_s(doc.get("eventTime")),
        host=_s(data.get("assetId")) or http_host,
        http_host=http_host,
        method=_s(data.get("httpMethod")),
        path=_s(data.get("httpUriPath")),
        query=_s(data.get("httpUriQuery")),
        source_ip=_s(data.get("sourceIP")),
        incident_type=_s(data.get("waapIncidentType")),
        severity=_s(doc.get("eventSeverity")),
        action=_s(data.get("securityAction")),
        confidence=_s(data.get("eventConfidence")),
        matched_location=_s(data.get("matchedLocation")),
        matched_parameter=_s(data.get("matchedParameter")),
        matched_sample=_s(data.get("matchedSample")),
        raw=line,
        override=_s(data.get("waapOverride")),
    )


def _kind(doc: Any) -> tuple[str, str, str]:
    """(kind, event name, severity) of any agent log line: "security" for web request events,
    "system" for other JSON events, "text" for everything else."""
    if not isinstance(doc, dict):
        return "text", "", ""
    name, severity = _s(doc.get("eventName")), _s(doc.get("eventSeverity"))
    if doc.get("eventAudience") == "Security" and name == WEB_REQUEST:
        return "security", name, severity
    return "system", name, severity


def read_line(text: str) -> tuple[tuple[str, str, str], Line]:
    """What kind of line it is and the event in it, see _kind and _event. Never raises."""
    doc = _load(text)
    return _kind(doc), _event(doc, text)
