"""Take sessions, tokens and passwords out of the agent's log lines.

The agent writes the headers of a request into its event, for every request that an exception matches even if
the policy does not ask for them. Whoever can read the database or a backup could then use the sessions in it. Our own
agent leaves the credentials out from 1.1.38-7 on (http_log_secrets.h, with the same lists); this is for the agents of
upstream, older ones and the lines they have written already."""

from __future__ import annotations

import json
import re

MASKED = "***"

_SECRET_HEADER = re.compile(
    "authorization|cookie|token|secret|password|passwd|api-key|apikey|x-auth-|session|jwt|credential", re.IGNORECASE
)
_SECRET_PARAMETERS = frozenset(
    "auth authorization token access_token id_token refresh_token auth_token api_key apikey api-key password passwd "
    "secret client_secret jwt session sessionid session_id".split()
)
# A string in the JSON of a line; without its end if the line is cut. Inside of another string the quotes have a
# backslash, so a request cannot place such a field there.
_FIELD = re.compile(r'"(httpRequestHeaders|httpUriQuery)":(\s*)"((?:[^"\\]|\\.)*+)("|\\?$)', re.DOTALL)
# "[name: value; name: value]", or with ", " or line breaks between the headers, depending on the part of the agent
_HEADER = re.compile(r"(^\[?|; |, |\r\n)(:?[!#$%&'*+.^_`|~0-9A-Za-z-]+): ")


def query_for_log(query: str) -> str:
    """The query of a URL, without the "?"."""
    parts = []
    for part in query.split("&"):
        name, equals, _ = part.partition("=")
        parts.append(f"{name}={MASKED}" if equals and name.lower() in _SECRET_PARAMETERS else part)
    return "&".join(parts)


def header_for_log(name: str, value: str) -> str:
    if _SECRET_HEADER.search(name):
        return MASKED
    before, question_mark, rest = value.partition("?")  # an address, such as in Referer
    query, fragment, after = rest.partition("#")
    return before + question_mark + query_for_log(query) + fragment + after


def _headers(text: str) -> str:
    end = ""
    if text.startswith("[") and text.endswith("]"):
        text, end = text[:-1], "]"
    elif text.endswith("\r\n"):
        text, end = text[:-2], "\r\n"
    starts = list(_HEADER.finditer(text))
    if not starts:
        return text + end
    result = [text[: starts[0].start()]]
    for start, following in zip(starts, [*starts[1:], None], strict=True):
        value = text[start.end() : following.start() if following else len(text)]
        result.append(start.group() + header_for_log(start[2], value))
    return "".join(result) + end


def _field(match: re.Match[str]) -> str:
    name, space, text, end = match.groups()
    try:
        value = json.loads(f'"{text}"', strict=False)
    except ValueError:
        return f'"{name}":{space}"{MASKED}{end}'
    masked = _headers(value) if name == "httpRequestHeaders" else query_for_log(value)
    if masked == value:
        return match.group()  # not a character of the other lines changes
    return f'"{name}":{space}{json.dumps(masked)[:-1]}{end}'


def line_for_storage(line: str) -> str:
    """A line of the agent's log without the credentials."""
    return _FIELD.sub(_field, line)
