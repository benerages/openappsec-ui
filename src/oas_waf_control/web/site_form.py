"""What the form of a site says beside its fields: the settings that are folded in say in their heads what is
set, a message of the check stands at its field, and the facts above the form are those of the saved site."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request

from ..proxy_hosts import ProxyHost, lifted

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
# how a message of validation.py begins -> the field of the form it is about
AT: tuple[tuple[str, str], ...] = (
    ("Host name:", "host"),
    ("Upstream:", "upstream"),
    ("Certificate:", "cert"),
    ("Access:", "access"),
    ("Sign-in", "sign_in"),
    ("Client certificate:", "client_ca"),
    ("Maximum body size:", "max_body"),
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
    if " already exists; edit it instead." in error:
        return "host"
    if error.startswith("This site is ") and "sign-in" in error:
        return "sign_in"
    return next((name for start, name in AT if error.startswith(start)), "")


def _capital(words: list[str], usual: str) -> str:
    said = ", ".join(words)
    return said[:1].upper() + said[1:] if said else usual


def _waf(h: ProxyHost) -> str:
    if not h.waf and not h.agent_down:
        return "As nginx.conf says"
    words = [{"on": "requests are checked", "off": "requests are not checked"}.get(h.waf, "checks as nginx.conf says")]
    if h.agent_down == "block" and h.waf != "off":
        words.append("503 if OAS WAF does not answer")
    return _capital(words, "")


def _browser(h: ProxyHost) -> str:
    words = []
    if not h.redirect_http and not h.adopted:
        words.append("no redirect to HTTPS")
    if h.http3 == "on":
        words.append("HTTP/3 on")
    if h.hsts in ("on", "preload"):
        words.append("HSTS two years" if h.hsts == "on" else "HSTS with subdomains")
    if h.frame in ("SAMEORIGIN", "DENY"):
        words.append("only inside its own pages" if h.frame == "SAMEORIGIN" else "never inside other pages")
    if h.noindex:
        words.append("not for search engines")
    return _capital(words, "As usual")


def _app(h: ProxyHost) -> str:
    words = []
    if h.max_body:
        words.append(f"requests up to {h.max_body}")
    if not h.websockets and not h.adopted:
        words.append("no websockets")
    if h.upstream_host:
        words.append("host name of the upstream")
    if not h.request_buffering and not h.response_buffering:
        words.append("no buffering")
    elif not h.request_buffering or not h.response_buffering:
        words.append("no request buffering" if not h.request_buffering else "no response buffering")
    return _capital(words, "As usual")


def _own(h: ProxyHost) -> str:
    lines = sum(1 for line in f"{h.custom_location}\n{h.custom_server}".splitlines() if line.strip())
    return f"{lines} line{'' if lines == 1 else 's'} of your own" if lines else "None"


SAID = {"waf": _waf, "browser": _browser, "app": _app, "own": _own}


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.strip().replace("\r\n", "\n") == b.strip().replace("\r\n", "\n")
    return bool(a == b)


def _differs(h: ProxyHost, stored: ProxyHost, names: Iterable[str]) -> bool:
    return any(not _same(getattr(h, name), getattr(stored, name)) for name in names)


def _who(h: ProxyHost, labels: dict[str, str]) -> str:
    keys = h.accesses
    if keys == ["public"] or not keys:
        said = "Everybody"
    else:
        more = len(keys) - 1
        said = labels.get(keys[0], keys[0]) + (f" and {more} more list{'' if more == 1 else 's'}" if more else "")
    extra = [word for word, on in (("sign-in", h.sign_in), ("client certificate", h.client_ca)) if on]
    return said + (f", with {' and '.join(extra)}" if extra else "")


def facts(h: ProxyHost, labels: dict[str, str]) -> list[Fact]:
    """What a site is, at a glance."""
    checked = {"on": Fact("Requests", "Checked by OAS WAF", "ok"), "off": Fact("Requests", "Not checked", "warn")}
    return [
        Fact("App", h.upstream, mono=True),
        Fact("Who may open it", _who(h, labels)),
        Fact("Certificate", h.cert or "None"),
        checked.get(h.waf, Fact("Requests", "As nginx.conf says")),
    ]


def view(
    h: ProxyHost,
    errors: Sequence[str] = (),
    stored: ProxyHost | None = None,
    labels: dict[str, str] | None = None,
    sent: bool = False,
) -> SiteForm:
    """`stored`: the site as it is saved, None for a new one. `sent`: the form came back from the server, so what
    it holds is not saved. `labels`: the names of the access choices by their keys."""
    at: dict[str, list[str]] = {}
    for error in errors:
        if name := field_of(error):
            at.setdefault(name, []).append(error)
    groups = {}
    for key, name, names in GROUPS:
        wrong = sum(len(found) for at_name, found in at.items() if at_name in names)
        changed = stored is not None and _differs(h, stored, names)
        groups[key] = Group(key, name, SAID[key](h), bool(wrong or changed), wrong)
    every = [name for _key, _name, names in GROUPS for name in names]
    unsaved = _differs(h, stored, (*ALWAYS, *every)) if stored is not None else sent
    return SiteForm(groups, at, unsaved, facts(stored, labels or {}) if stored is not None else [])


def site_form(
    request: Request, h: ProxyHost, errors: Sequence[str], accesses: Sequence[Any], editing: bool
) -> SiteForm:
    """For the template: the form of `h` on the page that answers `request`."""
    stored, sent = None, request.method == "POST"
    files = request.app.state.proxy_files
    if editing and not sent:
        stored = h
    elif editing and files is not None:
        entry = files.entry(h.host)
        stored = lifted(entry[0], request.app.state.settings) if entry else None
    return view(h, errors, stored, {a.key: a.label for a in accesses}, sent)
