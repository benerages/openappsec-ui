"""Parse the log lines of oas-agent (JSON on its stdout)."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from typing import Any, NamedTuple

from . import learned

WEB_REQUEST = "Web Request"
POLICY_LOADED = "Web AppSec Policy Loaded Successfully"
POLICY_REFUSED = "Web AppSec Policy Not Loaded"
MAX_PROBLEMS = 100  # of a policy that are kept
# Types of events that are not about what is in the request
GEO_FILTER = "Geo Filter"
RATE_LIMIT = "Request Rate Limit"
INSPECTION_LIMIT = "Inspection limit"
NOT_AN_ATTACK = frozenset(
    {
        GEO_FILTER,
        RATE_LIMIT,
        INSPECTION_LIMIT,
        "Http limit violation",
        "Illegal http method violation",
        "Schema Validation",
    }
)


# The requests with which an operator checks from the server itself whether requests are examined, with the program
# that sends them. Path -> how the query can stand in the log, what was found, in which parameter and value.
CHECK_AGENT = "user-agent: Mozilla/5.0 (oas livetest)"
CHECKS = {
    "/.env": (("",), "Vulnerability Scanning", "", ""),
    "/": (
        ("", "q=%3cscript%3ealert(1)%3c/script%3e", "q=<script>alert(1)</script>"),
        "Cross Site Scripting",
        "q",
        "<script>alert(1)</script>",
    ),
}
LOOPBACK = ("127.0.0.1", "::1")
PASSED_ON = frozenset({"forwarded", "x-forwarded-for", "x-real-ip"})  # headers of a program that passes requests on


def is_check(
    source_ip: str,
    method: str,
    path: str,
    query: str,
    action: str,
    override: str,
    incident_type: str,
    parameter: str,
    sample: str,
    raw: str,
) -> bool:
    """Whether the server itself sent one of CHECKS and the agent found it. Only the address of the connection makes
    it one; what else is in the event can only speak against it."""
    if source_ip not in LOOPBACK or method != "GET" or path not in CHECKS or override not in ("", "None"):
        return False
    queries, *found = CHECKS[path]
    if query.lower() not in queries or found != [incident_type, parameter, sample] or not action:
        return False
    doc = _load(raw)
    data = doc.get("eventData") if isinstance(doc, dict) else None
    if not isinstance(data, dict):
        return False
    port = data.get("sourcePort")  # 0: nginx has taken the address from a header, not from the connection
    if not isinstance(port, int) or port <= 0 or data.get("proxyIP"):
        return False
    headers = data.get("httpRequestHeaders")  # only if the policy asks for them
    if headers is None:
        return True
    lines = str(headers).strip("[]").split("; ")
    return CHECK_AGENT in lines and PASSED_ON.isdisjoint(line.partition(":")[0].lower() for line in lines)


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
    override: str = ""  # waapOverride: Accept, Drop or Ignore when an exception changed the verdict
    signature: str = ""  # the id of the rule that was the reason, such as base-env
    country: str = ""  # its code, if the country was the reason
    details: str = ""  # which limit, method or part of an API document was the reason
    exceptions: str = ""  # the ids of the exceptions that matched, see exception_id

    @property
    def site(self) -> str:
        """The name that the client asked for, else the rule. The column `site` in db.py is the same in SQL."""
        return self.http_host or self.host

    @property
    def settled(self) -> bool:
        """An exception decided about this request, so there is nothing left to decide. With Ignore only if nothing
        else was found: the finding that the exception leaves out is not in the event. _SETTLED in db.py is the same
        in SQL."""
        return self.override in ("Accept", "Drop") or (self.override == "Ignore" and not self.incident_type)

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
    def is_check(self) -> bool:
        """A check from this server, see is_check()."""
        return is_check(
            self.source_ip,
            self.method,
            self.path,
            self.query,
            self.action,
            self.override,
            self.incident_type,
            self.matched_parameter,
            self.matched_sample,
            self.raw,
        )

    @property
    def other_rules(self) -> list[tuple[str, bool]]:
        """The rules that matched too, besides the one that was the reason, and whether each only observes."""
        doc = _load(self.raw)
        data = doc.get("eventData") if isinstance(doc, dict) else None
        data = data if isinstance(data, dict) else {}
        found, observing = (
            [rule for one in ids if (rule := rule_id(one))] if isinstance(ids := data.get(key), list) else []
            for key in ("matchedRules", "matchedRulesInDetect")
        )
        return [(rule, rule in observing) for rule in found if rule != self.signature]

    @property
    def is_long_text(self) -> bool:
        """The body was longer than the site examines."""
        return self.incident_type == INSPECTION_LIMIT and "(inspection-limit-kb)" in self.details

    @property
    def lacked_memory(self) -> bool:
        """The agent did not have the memory to examine the request."""
        return self.incident_type == INSPECTION_LIMIT and self.details == "memory"

    @property
    def by_country_or_limit(self) -> bool:
        """The country or a limit was the reason, not an attack. The usual exception, for the site and
        the path, would let everybody through there uninspected."""
        types = {part.strip() for part in self.incident_type.split(",") if part.strip()}
        return bool(types) and types <= NOT_AN_ATTACK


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
    """The numbers that the agent writes once a minute."""


type Line = Event | PolicyLoaded | PolicyRefused | Stats | learned.LearnedLine | None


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


_RULE = re.compile(r"(?:base|local)-[a-z0-9-]{1,60}|OAS-[0-9]{4,6}")


def rule_id(value: Any) -> str:
    """The id of a rule of the agent, or of the operator."""
    return value if isinstance(value, str) and _RULE.fullmatch(value) else ""


def exception_id(name: str) -> str:
    """The id of an exception in the events of the agent: a UUID of version 8 from its name."""
    raw = bytearray(hashlib.sha256(b"exception\0" + name.encode()).digest()[:16])
    raw[6], raw[8] = raw[6] & 0x0F | 0x80, raw[8] & 0x3F | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def exception_ids(value: Any) -> str:
    """The ids in an event, with a blank between them."""
    return " ".join(one for one in value if isinstance(one, str)) if isinstance(value, list) else ""


def country_of(incident_type: Any, details: Any) -> str:
    """The country that was the reason of an event."""
    known = incident_type == GEO_FILTER and isinstance(details, str) and re.fullmatch("[A-Z]{2}", details)
    return details if known else ""


def _event(doc: Any, line: str) -> Line:
    """An Event, what an agent did with the policy, its numbers, what it learned, or None for any other line."""
    if not isinstance(doc, dict):
        return None
    name = doc.get("eventName")
    if doc.get("kind") == "stats" and name is None:
        return Stats()
    if doc.get("kind") == learned.KIND and name is None:
        return learned.read(doc)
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
    source = doc.get("eventSource")
    if not isinstance(source, dict):
        source = {}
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
        signature=rule_id(data.get("matchedSignature")),
        country=country_of(data.get("waapIncidentType"), data.get("waapIncidentDetails")),
        details=_s(data.get("waapIncidentDetails")),
        exceptions=_s(exception_ids(source.get("exceptionIdList"))),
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
