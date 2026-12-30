"""What the form of a site says beside its fields: the settings that are folded in say in their heads what is
set, a message of the check stands at its field, and the facts above the form are those of the saved site."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fastapi import Request

from ..config import Settings
from ..nginx_syntax import ParseError, Statement, parse
from ..proxy_hosts import ProxyHost, lifted, render
from ..proxy_hosts.text import manual_waf

if TYPE_CHECKING:
    from .check_address import Check  # it takes from common.py, which needs this module

# what is true whatever these lines do; for all that they can change and nobody looked into
UNLESS = ", unless nginx lines of your own say otherwise"
# what says it if the lines of the site do not
ELSEWHERE = "an included file or the template"
OWN = "nginx lines of your own"
# the groups that are folded in: key, name, and the fields of the site
GROUPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("waf", "Checks by OAS WAF", ("waf", "agent_down")),
    ("browser", "HTTPS and browsers", ("redirect_http", "http3", "hsts", "frame", "noindex")),
    (
        "app",
        "Connection to the app",
        ("max_body", "websockets", "upstream_host", "request_buffering", "response_buffering"),
    ),
    ("own", "nginx lines of your own", ("custom_location", "custom_server")),
)
# the fields that stand open, in the boxes above the groups
ALWAYS = ("upstream", "cert", "accesses", "sign_in", "client_ca", "client_cert_optional")
# how a message of validation.py, or a refusal that comes after it, begins -> the field of the form it is about
AT: tuple[tuple[str, str], ...] = (
    ("Host name:", "host"),
    ("Address of the app:", "upstream"),
    ("Certificate:", "cert"),
    ("Who may open the site:", "access"),
    ("no access choice", "access"),
    ("the access choice", "access"),
    ("Public cannot be combined", "access"),
    ("with satisfy any,", "access"),
    ("Sign-in", "sign_in"),
    ("OAS_CONTROL_PROXY_SIGN_IN does not offer", "sign_in"),
    ("Client certificate:", "client_ca"),
    ("OAS_CONTROL_PROXY_CLIENT_CA does not offer", "client_ca"),
    ("Maximum body size:", "max_body"),
    ("Check address:", "check_path"),
    ("HSTS", "hsts"),
    ("OAS WAF:", "waf"),
    ("HTTP/3:", "http3"),
    ("Custom location configuration", "custom_location"),
    ("Custom server configuration", "custom_server"),
)


@dataclass(frozen=True)
class Group:
    key: str
    name: str
    said: str  # what the head says while the group is folded
    open: bool
    errors: int


@dataclass(frozen=True)
class Fact:
    name: str
    said: str
    level: str = ""  # "ok" or "warn" for a sign, see _signs.html
    mono: bool = False


@dataclass(frozen=True)
class SiteForm:
    groups: dict[str, Group]
    at: dict[str, list[str]]  # the messages at each field
    unsaved: bool  # the form holds something else than the saved site
    facts: list[Fact] = field(default_factory=list)


def field_of(error: str) -> str:
    """The field a message is about, "" for one about the whole change."""
    error = re.sub(r"^Not saved: ", "", error)  # what nginx_changes.attempt() puts in front of a refusal
    if " already exists; edit it instead." in error:
        return "host"
    if error.startswith("This site is ") and "sign-in" in error:
        return "sign_in"
    if error.startswith("this would lock you out") and "the chosen access" in error:
        return "access"
    return next((name for start, name in AT if error.lower().startswith(start.lower())), "")


def _capital(words: list[str], usual: str) -> str:
    said = ", ".join(words)
    return said[:1].upper() + said[1:] if said else usual


def _own_text(h: ProxyHost) -> str:
    """The site without what the template and the choices of the form add."""
    switch = f"waf {h.waf};" if h.waf else ""
    return f"server {{\n{switch}\n{h.custom_server}\nlocation / {{\n{h.custom_location}\nproxy_pass http://app;\n}}\n}}"


def checked(h: ProxyHost, settings: Settings, text: str | None) -> tuple[str, list[str]]:
    """Whether the requests of a site are checked, by its file: "on", "off", "some" of them, or "" where nginx.conf
    says it; and the files that it includes and that cannot be read here, so they can say something else. `text`: the
    file, None for a site that is not saved like this. It goes by what would be written then."""
    if text is None:
        try:
            parse(text := render(h, settings))
        except (ValueError, LookupError):  # the form says why it cannot be saved
            state, unread = manual_waf(_own_text(h), settings, with_files=True)
            return state or h.waf, unread
    return manual_waf(text, settings, with_files=True)


def _own_statements(h: ProxyHost) -> list[Statement] | None:
    """The own lines of a site, None if they cannot be read."""
    try:
        return [*parse(h.custom_server), *parse(h.custom_location)]
    except ParseError:
        return None


def _unless(h: ProxyHost, settings: Settings, unread: list[str]) -> str:
    """What the end of a sentence says about files that nobody could look into."""
    others = [name for name in unread if name not in manual_waf(_own_text(h), settings)[1]]
    if others:
        return f", unless {' or '.join(others)} says otherwise, which cannot be read here"
    return UNLESS if unread else ""


def _who_says(h: ProxyHost, settings: Settings, state: str) -> str:
    """Where to look for what differs from the switch of the form."""
    return OWN if manual_waf(_own_text(h), settings, with_files=True)[0] == state else ELSEWHERE


def _waf(h: ProxyHost, settings: Settings, text: str | None) -> str:
    state, unread = checked(h, settings, text)
    said = _waf_said(h, state, _who_says(h, settings, state))
    return said + _unless(h, settings, unread) if state in ("on", "off") else said


def _waf_said(h: ProxyHost, state: str, by: str) -> str:
    if state == "some":
        return f"Requests are partly not checked: see {by}"
    if not state and h.waf:
        return "The template leaves this out, so it is as nginx.conf says"
    if state != h.waf:
        turn = "turn" if by == OWN else "turns"
        return f"Requests are {'' if state == 'on' else 'not '}checked: {by} {turn} the checks {state}"
    if not h.waf and not h.agent_down:
        return "As nginx.conf says"
    words = [{"on": "requests are checked", "off": "requests are not checked"}.get(h.waf, "checks as nginx.conf says")]
    if h.agent_down == "block" and h.waf != "off":
        words.append("503 if OAS WAF does not answer")
    return _capital(words, "")


def _as_written(words: list[str], names: list[str]) -> list[str]:
    """`names`: the options that a file sets which was moved here, and the form leaves as they are."""
    if not names:
        return words
    return [*words, " and ".join(filter(None, [", ".join(names[:-1]), names[-1]])) + " as written in the file"]


def _browser(h: ProxyHost, written: Mapping[str, str]) -> str:
    words, file = [], []
    if not h.redirect_http and not h.adopted:
        words.append("no redirect to HTTPS")
    if h.http3 == "on":
        words.append("HTTP/3 on")
    elif "http3" in written:
        words.append("HTTP/3 off") if h.http3 else file.append("HTTP/3")
    if h.hsts in ("on", "preload"):
        words.append("HSTS two years" if h.hsts == "on" else "HSTS with subdomains")
    elif "hsts" in written:
        words.append("HSTS off") if h.hsts else file.append("HSTS")
    if h.frame in ("SAMEORIGIN", "DENY"):
        words.append("only inside its own pages" if h.frame == "SAMEORIGIN" else "never inside other pages")
    elif "frame" in written:
        words.append("framing as the app says") if h.frame else file.append("framing")
    if h.noindex:
        words.append("not for search engines")
    elif "noindex" in written:
        file.append("search engines")
    return _capital(_as_written(words, file), "As usual")


def _app(h: ProxyHost, written: Mapping[str, str], check_path: str = "") -> str:
    words, file = [f"checked at {check_path}"] if check_path else [], []
    if h.max_body:
        words.append(f"requests up to {h.max_body}")
    if not h.websockets and not h.adopted:
        words.append("no websockets")
    if h.upstream_host:
        words.append("host name of the upstream")
    elif "upstream_host" in written:
        file.append("Host header")
    if not h.request_buffering and not h.response_buffering:
        words.append("no buffering")
    elif not h.request_buffering or not h.response_buffering:
        words.append("no request buffering" if not h.request_buffering else "no response buffering")
    file += [
        f"{name} buffering"
        for name in ("request", "response")
        if getattr(h, f"{name}_buffering") and f"{name}_buffering" in written
    ]
    return _capital(_as_written(words, file), "As usual")


def _own(h: ProxyHost, written: Mapping[str, str]) -> str:
    lines = sum(1 for line in f"{h.custom_location}\n{h.custom_server}".splitlines() if line.strip())
    return f"{lines} line{'' if lines == 1 else 's'} of your own" if lines else "None"


SAID = {"browser": _browser, "app": _app, "own": _own}


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.strip().replace("\r\n", "\n") == b.strip().replace("\r\n", "\n")
    return bool(a == b)


def _differs(h: ProxyHost, stored: ProxyHost, names: Iterable[str]) -> bool:
    return any(not _same(getattr(h, name), getattr(stored, name)) for name in names)


# directives that say nothing about who may open a site
_HARMLESS = re.compile(
    r"(?:proxy_(?!pass$)|client_|gzip|sub_filter|charset|keepalive_|send_timeout$|ssl_(?!verify|client|trusted|crl|ocsp)"
    r"|listen$|http[23]|quic_|add_header$|more_|expires$|etag$|default_type$|access_log$|error_log$|log_not_found$"
    r"|server_tokens$|waf)"
)
# and those that do not keep anybody out of a site that is open to everybody
_OPEN = ("proxy_pass", "root", "alias", "index", "try_files", "satisfy")


def _may_change_who(statements: Iterable[Statement] | None, everybody: bool) -> bool:
    """Whether the own lines of a site can say anew who may open it, or part of it. In doubt they can: the access
    lists of the form do not hold in another location, for example."""
    if statements is None:
        return True
    for s in statements:
        word = s.values[0]
        if _HARMLESS.match(word):
            continue
        if everybody and (word in _OPEN or (word.startswith("auth_") and s.values[1:] == ["off"])):
            continue
        if everybody and word == "location" and not _may_change_who(s.children, everybody):
            continue
        return True
    return False


def _who(h: ProxyHost, labels: dict[str, str]) -> Fact:
    keys = h.accesses
    gone = [key for key in keys if key not in labels]  # a list that is gone lets nobody in: it stands first
    is_public = keys == ["public"] or not keys
    if is_public:
        said = "Everybody"
    else:
        more = len(keys) - 1
        first = f"{gone[0].removeprefix('file:')} (not available any more)" if gone else labels[keys[0]]
        said = first + (f" and {more} more list{'' if more == 1 else 's'}" if more else "")
    extra = [word for word, on in (("sign-in", h.sign_in), ("client certificate", h.client_ca)) if on]
    if h.client_ca and h.client_cert_optional:  # nobody needs one then
        extra.pop()
    said += f", with {' and '.join(extra)}" if extra else ""
    said += ", client certificate optional" if h.client_ca and h.client_cert_optional else ""
    said += UNLESS if _may_change_who(_own_statements(h), is_public and not extra) else ""
    return Fact("Who may open it", said, "warn" if gone and keys != ["public"] else "")


def facts(h: ProxyHost, labels: dict[str, str], settings: Settings, text: str | None = None) -> list[Fact]:
    """What a site is, at a glance. `text`: its file."""
    state, unread = checked(h, settings, text)
    unless, by = _unless(h, settings, unread), _who_says(h, settings, state)
    off = f": {by} turns the checks off" if h.waf != "off" and by == ELSEWHERE else unless
    requests = {
        "on": Fact("Requests", f"Checked by OAS WAF{unless}", "" if unless else "ok"),
        "off": Fact("Requests", f"Not checked{off}", "warn"),
        "some": Fact("Requests", f"Partly not checked: see {by}", "warn"),
    }
    return [
        Fact("App", h.upstream, mono=True),
        _who(h, labels),
        Fact("Certificate", h.cert or "None"),
        requests.get(state, Fact("Requests", "As nginx.conf says")),
    ]


# what the form of a new site comes with, see new_form() in routes_proxy.py
NEW = ProxyHost(host="", upstream="", cert="", access="", hsts="on")


def view(
    h: ProxyHost,
    settings: Settings,
    errors: Sequence[str] = (),
    stored: ProxyHost | None = None,
    labels: dict[str, str] | None = None,
    sent: bool = False,
    written: Mapping[str, str] | None = None,
    check: Check | None = None,
    text: str | None = None,
) -> SiteForm:
    """`check`: the check address, which is no part of the file of nginx. `stored`: the site as it is saved, None for a
    new one, and `text` its file. `sent`: the form came back from the server, so what it holds is not saved. `labels`: the names of the access choices by their keys. `written`: what the file of a
    site that was moved here says about the options of the form."""
    before = stored if stored is not None else NEW if sent else None  # a new site: what was entered stays in sight
    at: dict[str, list[str]] = {}
    for error in errors:
        if name := field_of(error):
            at.setdefault(name, []).append(error)
    groups = {}
    for key, name, names in GROUPS:
        wrong = sum(len(found) for at_name, found in at.items() if at_name in names)
        changed = before is not None and _differs(h, before, names)
        said = _waf(h, settings, text if h == stored else None) if key == "waf" else SAID[key](h, written or {})
        if key == "app" and check is not None:
            said = _app(h, written or {}, check.value)
            wrong += len(at.get("check_path", ()))
            changed = changed or check.unsaved or check.needs_somebody
        groups[key] = Group(key, name, said, bool(wrong or changed), wrong)
    every = [name for _key, _name, names in GROUPS for name in names]
    unsaved = _differs(h, stored, (*ALWAYS, *every)) if stored is not None else sent
    unsaved = unsaved or (check is not None and check.unsaved)
    return SiteForm(groups, at, unsaved, facts(stored, labels or {}, settings, text) if stored is not None else [])


def site_form(
    request: Request,
    h: ProxyHost,
    errors: Sequence[str],
    accesses: Sequence[Any],
    editing: bool,
    written: Mapping[str, str] | None = None,
    check: Check | None = None,
) -> SiteForm:
    """For the template: the form of `h` on the page that answers `request`."""
    stored, sent, settings = None, request.method == "POST", request.app.state.settings
    files = request.app.state.proxy_files
    if editing and not sent:
        stored = h
    elif editing and files is not None:
        entry = files.entry(h.host)
        stored = lifted(entry[0], settings) if entry else None
    text = files.read_raw(h.host) if stored is not None and files is not None else None
    return view(h, settings, errors, stored, {a.key: a.label for a in accesses}, sent, written, check, text)
