"""Helpers that several test modules share. Fixtures stay in conftest.py."""

import json
import os
from datetime import UTC, datetime, timedelta

import bcrypt

from conftest import BASE_URL
from oas_waf_control.csrf import COOKIE as CSRF_COOKIE
from oas_waf_control.db import EventFilter, EventGroup
from oas_waf_control.events import Event, read_line
from oas_waf_control.proxy_hosts import file_version
from oas_waf_control.service_profile import parse_profile
from oas_waf_control.timefmt import to_agent_ts


class ChecksPass:
    """Base for stand-ins of the Reloader: the test in the copy of the configuration passes."""

    async def check(self, files, changes, names=()):
        self.checked = list(changes)
        return True, ""


class FakeReloader(ChecksPass):
    """Stand-in for the Reloader. `ok` and `output` are what a reload answers; `checks` is
    whether the test in the copy of the configuration passes."""

    def __init__(self, ok=True, output="nginx: the configuration file syntax is ok", checks=True):
        self.ok, self.output, self.checks, self.calls = ok, output, checks, 0

    async def check(self, files, changes, names=()):
        await super().check(files, changes, names)
        return self.checks, "" if self.checks else "nginx: [emerg] no"

    async def reload(self, names=()):
        self.calls += 1
        return self.ok, self.output

    async def request(self, names=()):
        return "token"


def pending_from_0_10(files, host, old, new, map_written, *, target_dir="", filename="", mode=0o644):
    """The record of an unfinished change as versions before 0.11 wrote it."""
    record = {
        "host": host,
        "old": old,
        "written": file_version(new) if new is not None else None,
        "map_written": map_written,
    }
    if target_dir:
        record.update(dir=target_dir, filename=filename)
    if mode != 0o644:
        record["mode"] = mode
    with open(files.pending, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    os.chmod(files.pending, 0o600)


def write_htpasswd(path, user="admin", password="secret-pw"):
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=4)).decode()
    path.write_text(f"{user}:{hashed}\n")
    return path


def login(client, password="secret-pw", user="admin", next_url="/", headers=None):
    client.get("/login")
    data = {"username": user, "password": password, "next": next_url, "csrf": client.cookies.get(CSRF_COOKIE)}
    return client.post("/login", data=data, headers=headers or {"Origin": BASE_URL}, follow_redirects=False)


def insert_event(store, docker_ts, line_hash, e):
    """Store one event the way the log follower does; whether it was new."""
    count = "SELECT count(*) FROM events"
    before = store._q(count, [])[0][0]
    store.ingest([], [(docker_ts, line_hash, e)], {})
    return store._q(count, [])[0][0] > before


def insert_agent_line(store, *line):
    """Store one agent line (docker_ts, line_hash, log_time, kind, name, severity, raw); whether it was new."""
    count = "SELECT count(*) FROM agent_log"
    before = store._q(count, [])[0][0]
    store.ingest([line], [], {})
    return store._q(count, [])[0][0] > before


def parse_line(line):
    return read_line(line)[1]


def classify_line(line):
    return read_line(line)[0]


def ev(minutes_ago=5, **kw):
    t = to_agent_ts(datetime.now(UTC) - timedelta(minutes=minutes_ago))
    base = dict(
        ref_id="r-1",
        event_time=t,
        host="app.example.com",
        http_host="app.example.com",
        method="GET",
        path="/search",
        query="id=1",
        source_ip="192.0.2.7",
        incident_type="SQL Injection",
        severity="Critical",
        action="Prevent",
        confidence="Very High",
        matched_location="url parameter",
        matched_parameter="id",
        matched_sample="1' or 1=1--",
        raw="",
    )
    base.update(kw)
    if not base["raw"]:
        base["raw"] = json.dumps({"eventName": "Web Request", "eventData": {"httpUriPath": base["path"]}})
    return Event(**base)


# what the agent writes about the two requests with which an operator checks a site from the server itself
CHECKS = {
    "/.env": {
        "query": "",
        "incident_type": "Vulnerability Scanning",
        "severity": "High",
        "matched_location": "url",
        "matched_parameter": "",
        "matched_sample": "",
        "signature": "base-env",
    },
    "/": {
        "query": "q=%3Cscript%3Ealert(1)%3C/script%3E",
        "incident_type": "Cross Site Scripting",
        "matched_parameter": "q",
        "matched_sample": "<script>alert(1)</script>",
    },
}


def check(path="/.env", data=None, **kw):
    """`data`: further fields in the line of the agent."""
    source = kw.setdefault("source_ip", "127.0.0.1")
    raw = {"eventName": "Web Request", "eventData": {"sourceIP": source, "sourcePort": 40856, **(data or {})}}
    kw.setdefault("ref_id", f"check{source}{kw.get('http_host')}")
    return ev(path=path, override="None", raw=json.dumps(raw), **{**CHECKS[path], **kw})


def add(client, *events):
    store = client.app.state.store
    ids = []
    for i, e in enumerate(events):
        insert_event(store, f"ts{i}{e.ref_id}{e.path}", f"h{i}{e.ref_id}{e.path}", e)
    for e in store.query_events(EventFilter(since=None, until=None), per_page=500)[0]:
        ids.append(e.id)
    return ids


# service profiles

REPO = "https://github.com/example/app"


def route(path="/items/{id}", methods=("GET",), **kw):
    base = {"path": path, "methods": list(methods), "methods_complete": True, "admin": False, "evidence": "app.py:1"}
    return {**base, "auth": "unknown", "condition": "", **kw}


def answer(*routes, **kw):
    base = {"schema": 1, "source": [{"repo": REPO, "ref": "v1", "commit": "abc"}], "routes": list(routes) or [route()]}
    return {**base, "fields": [], "uploads": [], "unresolved": [], **kw}


def parse(value):
    return parse_profile(json.dumps(value).encode())


def text_field(name="body", path="/items/{id}", method="GET", **kw):
    return {"path": path, "method": method, "in": "body", "name": name, "type": "text", "evidence": "a.py:2", **kw}


def group(path, param="content", http_host="app.example.com", **kw):
    base = dict(
        host="app.example.com",
        http_host=http_host,
        path=path,
        incident_type="SQL Injection",
        matched_parameter=param,
        count=2,
        first_seen="2026-12-24T10:00:00.000",
        last_seen="2026-12-24T11:00:00.000",
        source_ips=1,
        last_action="Detect",
        latest_id=1,
        latest_source="192.0.2.7",
    )
    return EventGroup(**{**base, **kw})


# what the agent says about its learning


def field(name, words=(), types=(), place="body", waits=None, key=""):
    """`waits`: from so many senders, on so many days. `key`: the one that the agent gives a field to forget it by."""
    more = {} if waits is None else {"sources": waits[0], "days": waits[1]}
    if key:
        more["id"] = key
    return {"place": place, "name": name, "words": list(words), "types": list(types), "in_force": waits is None, **more}


def _time(value):
    return to_agent_ts(value)[:19] if isinstance(value, datetime) else value


def learned_line(at, asset="wiki.example.com", since="2026-12-01T09:33:00", fields=(), **more):
    said = {
        "kind": "learned",
        "time": _time(at),
        "asset": asset,
        "part": 1,
        "parts": 1,
        "since": _time(since),
        "visitors": 63,
        "visitors_full": False,
        "learned": sum(len(f["words"]) + len(f["types"]) for f in fields if isinstance(f, dict) and "types" in f),
        "waiting": 0,
        "fields": fields,
        "left_out": 0,
    }
    return json.dumps({**said, **more}, separators=(",", ":"))  # as the agent writes it


def add_learned(store, at, horizon=None, **kw):
    """Store such a line the way the log follower does."""
    said = read_line(learned_line(at, **kw))[1].said
    assert said is not None
    store.ingest([], [], {}, [said], to_agent_ts(horizon) if horizon else "9999")
