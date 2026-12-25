"""Sessions, tokens and passwords of the requests must not get into the database."""

import json
import os
import sqlite3
import stat

import pytest

from openappsec_ui.config import Settings
from openappsec_ui.db import Store
from openappsec_ui.ingest import LogFollower
from openappsec_ui.log_secrets import header_for_log, line_for_storage, query_for_log
from support import ev, insert_agent_line, insert_event

SECRET = "Zm9yLXRoZS10ZXN0"


def line(headers="", query="", **more):
    return json.dumps(
        {
            "eventTime": "2099-01-01T00:00:00.000",
            "eventName": "Web Request",
            "eventAudience": "Security",
            "eventData": {"httpUriPath": "/a", "httpUriQuery": query, "httpRequestHeaders": headers, **more},
        }
    )


def stored_headers(text):
    return json.loads(line_for_storage(text))["eventData"]["httpRequestHeaders"]


@pytest.mark.parametrize(
    "name",
    ["authorization", "Proxy-Authorization", "cookie", "Set-Cookie", "x-api-key", "X-ApiKey", "x-csrf-token"]
    + ["Private-Token", "X-Vault-Token", "CF-Access-Client-Secret", "Cf-Access-Jwt-Assertion", "X-Auth-Key"]
    + ["X-Session-Id", "x-amz-credential"],
)
def test_headers_with_credentials(name):
    assert header_for_log(name, "abc") == "***"


@pytest.mark.parametrize("name", ["host", ":authority", "user-agent", "x-forwarded-for", "sec-websocket-key"])
def test_other_headers_stay(name):
    assert header_for_log(name, "abc") == "abc"


def test_address_in_a_header():
    assert header_for_log("Referer", "https://a.b/c?token=x&d=1#e") == "https://a.b/c?token=***&d=1#e"


@pytest.mark.parametrize(
    "query, expected",
    [
        ("", ""),
        ("a=1&b", "a=1&b"),
        ("auth=QmFz=&a=1&Access_Token=x", "auth=***&a=1&Access_Token=***"),
        ("author=me&tokens=3&page_token", "author=me&tokens=3&page_token"),
        ("password=&token", "password=***&token"),
    ],
)
def test_query(query, expected):
    assert query_for_log(query) == expected


def test_headers_as_the_agent_writes_them():
    text = line(f"[accept: */*; authorization: Bearer {SECRET}; cookie: a=1; session={SECRET}; host: x.y; x-z: 1]")
    assert stored_headers(text) == "[accept: */*; authorization: ***; cookie: ***; host: x.y; x-z: 1]"


def test_secret_header_at_the_end():
    assert stored_headers(line(f"[accept: */*; cookie: a={SECRET}]")) == "[accept: */*; cookie: ***]"


def test_headers_of_the_other_parts_of_the_agent():
    assert (
        stored_headers(line(f"Host: x.y, Cookie: a={SECRET}, b=2, Accept: */*"))
        == "Host: x.y, Cookie: ***, Accept: */*"
    )
    assert stored_headers(line(f"Host: x.y\r\nCookie: a={SECRET}\r\nAccept: */*\r\n")) == (
        "Host: x.y\r\nCookie: ***\r\nAccept: */*\r\n"
    )


def test_quotes_and_backslashes_in_a_header():
    text = line(
        f'[cookie: a="{SECRET}\\"; b={SECRET}; user-agent: "x\\y"]', matchedSample='x", "httpRequestHeaders": "'
    )
    assert SECRET not in line_for_storage(text)
    before, after = json.loads(text), json.loads(line_for_storage(text))
    assert after["eventData"].pop("httpRequestHeaders") == '[cookie: ***; user-agent: "x\\y"]'
    del before["eventData"]["httpRequestHeaders"]
    assert after == before


def test_a_line_that_is_cut():
    assert SECRET not in line_for_storage(line(f"[cookie: a={SECRET}; host: x]").split("; host")[0])


def test_a_header_text_that_cannot_be_read_is_not_kept():
    assert line_for_storage(f'{{"httpRequestHeaders": "\\q {SECRET}"}}') == '{"httpRequestHeaders": "***"}'


def test_other_lines_stay_exactly_the_same():
    for text in ("", "Check Point Nano Agent started", '{"a":  1}', line("[host:  x]", "id=1' or 1=1--")):
        assert line_for_storage(text) == text
    done = line_for_storage(line(f"[cookie: {SECRET}]", f"auth={SECRET}"))
    assert line_for_storage(done) == done


def everything(path):
    db = sqlite3.connect(path)
    try:
        return "\n".join(db.iterdump())
    finally:
        db.close()


def test_the_log_follower_stores_no_credentials(tmp_path):
    path = str(tmp_path / "t.db")
    store = Store(path)
    text = line(f"[cookie: {SECRET}; host: x]", f"auth={SECRET}&page=2")
    settings = Settings(base_url="https://appsec.example.com", docker_host="tcp://socket-proxy:2375")
    follower = LogFollower(settings, store)
    follower._handle_lines([f"2026-12-25T10:00:00.000000000Z {text}"])
    follower._handle_lines([f"2026-12-25T10:00:00.000000000Z {text}"])  # read again: still the same line
    events = store.get_events([1, 2])
    assert list(events) == [1] and events[1].query == "auth=***&page=2"
    assert "host: x" in events[1].raw
    store.close()
    assert SECRET not in everything(path)


def test_what_earlier_versions_stored_is_cleaned(tmp_path):
    path = str(tmp_path / "t.db")
    store = Store(path)
    text = line(f"[cookie: {SECRET}; host: x]", f"auth={SECRET}")
    for i in range(7):
        insert_event(store, "t", f"h{i}", ev(raw=text, query=f"auth={SECRET}"))
        insert_agent_line(store, "t", f"h{i}", "2099-01-01T00:00:00.000", "security", "Web Request", "Info", text)
    insert_event(store, "t", "plain", ev(query="id=1"))
    store.close()

    store = Store(path)
    assert store.get_events([1])[1].query == "auth=***"
    assert "host: x" in store.get_events([7])[7].raw
    assert store.get_events([8])[8].query == "id=1"
    assert SECRET not in everything(path)
    # nor in pages of the file that are no longer used, or in the write-ahead log
    for name in os.listdir(tmp_path):
        assert SECRET.encode() not in (tmp_path / name).read_bytes(), name

    insert_event(store, "t", "later", ev(raw=text))  # as an older version would write it
    store.close()
    Store(path).close()
    assert SECRET not in everything(path)


def test_only_the_ui_can_read_the_database(tmp_path):
    path = tmp_path / "t.db"
    path.touch(0o644)
    path.chmod(0o644)
    store = Store(str(path))
    insert_event(store, "t", "h", ev())
    modes = {name: stat.S_IMODE(os.stat(tmp_path / name).st_mode) for name in os.listdir(tmp_path)}
    store.close()
    assert set(modes.values()) == {0o600}, modes
