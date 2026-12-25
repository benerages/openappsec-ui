"""Take sessions, tokens and passwords out of the agent's log lines.

The agent writes the headers of a request into its event, for every request that an exception matches even if
the policy does not ask for them. Whoever can read the database or a backup could then use the sessions in it. Our own
agent leaves the credentials out from 1.1.38-7 on (http_log_secrets.h, with the same lists); this is for the agents of
upstream, older ones and the lines they have written already."""

from __future__ import annotations

import json
import re
from urllib.parse import unquote_plus

MASKED = "***"

# in names with "-" instead of "_"
_SECRET_HEADER = re.compile(
    "authorization|authentication|cookie|token|secret|password|passwd|api-key|apikey|^x-auth$|x-auth-|session|jwt"
    "|credential",
    re.IGNORECASE | re.ASCII,
)
# in names with "_" instead of "-"
_SECRET_PARAMETER = re.compile(
    "(?:auth|authorization|jwt|session|sid|sig|pass|pwd"
    "|.*(?:token|password|passwd|secret|signature|sessionid|session_id|sessid|api_key|apikey))",
    re.IGNORECASE | re.DOTALL | re.ASCII,
)
_NAME_PARTS = re.compile(r"[\[\].+\s]+", re.ASCII)  # of "user[password]"
# "https://user:password@host"; within a query, "&" ends the address
_USERINFO = re.compile(r"""(://)[^/?#\s"<>]*@""", re.ASCII)
_USERINFO_IN_QUERY = re.compile(r"""(://)[^/?#&\s"<>]*@""", re.ASCII)
# A string in the JSON of a line; without its end if the line is cut. Inside of another string the quotes have a
# backslash, so a request cannot place such a field there.
_FIELD = re.compile(r'"(httpRequestHeaders|httpUriQuery|httpUriPath)":(\s*)"((?:[^"\\]|\\.)*+)("|\\?$)', re.DOTALL)
_NAME = r"(:?[!#$%&'*+.^_`|~0-9A-Za-z-]+): "


def _is_secret_parameter(name: str) -> bool:
    parts = _NAME_PARTS.split(unquote_plus(name).replace("-", "_"))
    return any(_SECRET_PARAMETER.fullmatch(part) for part in parts)


def _parameter(text: str) -> str:
    """What is between two "&". Some applications also separate parameters with ";", and a "?" may start another
    address; but both may be part of a value, so a credential reaches to the end."""
    start = 0
    for part in re.split("([;?])", text):
        name, equals, _ = part.partition("=")
        if equals and _is_secret_parameter(name):
            return text[: start + len(name)] + "=" + MASKED
        start += len(part)
    return text


def _parameters(text: str) -> str:
    return "".join(part if part in ("&", "#") else _parameter(part) for part in re.split("([&#])", text))


def query_for_log(query: str) -> str:
    """The query of a URL, without the "?"."""
    return _parameters(_USERINFO_IN_QUERY.sub(rf"\1{MASKED}@", query))


def url_for_log(url: str) -> str:
    """A URL or its path; parameters are what follows the first "?", ";" or "#"."""
    query = re.search("[?#]|$", url)
    split = query.start() if query else len(url)
    url = _USERINFO.sub(rf"\1{MASKED}@", url[:split]) + _USERINFO_IN_QUERY.sub(rf"\1{MASKED}@", url[split:])
    start = re.search("[?;#]", url)
    return url[: start.end()] + _parameters(url[start.end() :]) if start else url


def _is_secret_header(name: str) -> bool:
    return bool(_SECRET_HEADER.search(name.replace("_", "-")))


def header_for_log(name: str, value: str) -> str:
    return MASKED if _is_secret_header(name) else url_for_log(value)


def _headers(text: str) -> str:
    """The headers as one of the parts of the agent writes them: "[name: value; name: value]" with the names in
    order, or with line breaks or ", " between the headers."""
    begin, separator, end = "", ", ", ""
    if text.startswith("["):
        begin, separator, text = "[", "; ", text[1:]
        if text.endswith("]"):
            text, end = text[:-1], "]"
    elif "\r\n" in text:
        separator = "\r\n"
        if text.endswith("\r\n"):
            text, end = text[:-2], "\r\n"
    starts: list[re.Match[str]] = []
    for match in re.finditer(f"(?:^|{separator}){_NAME}", text):
        # a value may contain something that looks like a header; in the ordered list it is one only after the last
        if begin and starts and _is_secret_header(starts[-1][1]) and match[1] <= starts[-1][1]:
            continue
        starts.append(match)
    if not starts:
        return begin + url_for_log(text) + end
    result = [begin, url_for_log(text[: starts[0].start()])]
    for start, following in zip(starts, [*starts[1:], None], strict=True):
        value = text[start.end() : following.start() if following else len(text)]
        result.append(start.group() + header_for_log(start[1], value))
    return "".join(result) + end


_MASK = {"httpRequestHeaders": _headers, "httpUriQuery": query_for_log, "httpUriPath": url_for_log}


def _field(match: re.Match[str]) -> str:
    name, space, text, end = match.groups()
    try:
        value = json.loads(f'"{text}"', strict=False)
    except ValueError:
        return f'"{name}":{space}"{MASKED}{end}'
    masked = _MASK[name](value)
    if masked == value:
        return match.group()  # not a character of the other lines changes
    return f'"{name}":{space}{json.dumps(masked)[:-1]}{end}'


def line_for_storage(line: str) -> str:
    """A line of the agent's log without the credentials."""
    return _FIELD.sub(_field, line)
