"""Parse open-appsec agent log lines (JSON on the agent's stdout)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

WEB_REQUEST = "Web Request"
POLICY_LOADED = "Web AppSec Policy Loaded Successfully"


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


@dataclass
class PolicyLoaded:
    event_time: str


def _s(value: Any) -> str:
    # JSON can name half of a surrogate pair, which is no text that can be stored
    return "" if value is None else str(value).encode("utf-8", "replace").decode()


def _load(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError, RecursionError):  # nested too deeply
        return None


def _event(doc: Any, line: str) -> Event | PolicyLoaded | None:
    if not isinstance(doc, dict) or doc.get("eventAudience") != "Security":
        return None
    name = doc.get("eventName")
    if name == POLICY_LOADED:
        return PolicyLoaded(event_time=_s(doc.get("eventTime")))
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
    if not isinstance(doc, dict):
        return "text", "", ""
    name, severity = _s(doc.get("eventName")), _s(doc.get("eventSeverity"))
    if doc.get("eventAudience") == "Security" and name == WEB_REQUEST:
        return "security", name, severity
    return "system", name, severity


def parse_line(line: str) -> Event | PolicyLoaded | None:
    """Return an Event, a PolicyLoaded marker or None. Never raises."""
    return _event(_load(line), line)


def classify_line(text: str) -> tuple[str, str, str]:
    """(kind, event name, severity) of any agent log line: "security" for web request events,
    "system" for other JSON events, "text" for everything else."""
    return _kind(_load(text))


def read_line(text: str) -> tuple[tuple[str, str, str], Event | PolicyLoaded | None]:
    """classify_line and parse_line of one line, reading its JSON once."""
    doc = _load(text)
    return _kind(doc), _event(doc, text)
