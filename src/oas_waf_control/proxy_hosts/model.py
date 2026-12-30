"""What the site form offers and the constants of the UI's nginx files: certificates, access
choices, sign-ins, client certificate authorities and the names of the files the UI writes."""

from __future__ import annotations

import hashlib
import logging
import os
import posixpath
import re
import ssl
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from jinja2 import meta as jinja_meta
from jinja2.sandbox import SandboxedEnvironment

from .. import access_lists, before_1_0
from ..access_lists import AccessList
from ..config import Settings
from ..errors import ChangeRefused
from ..sign_in import SignIn, labelled, sign_in_choices, slug
from ..textfiles import read_file

log = logging.getLogger(__name__)


MARKER = "# oas-waf-control proxy host "
MARKER_CONT = "# oas-waf-control proxy host+ "
NOTE = "# Written by oas-waf-control. Changes made here are overwritten: edit the host on the nginx page."
MAP_FILE = "00-oas-waf-control.conf"
MAP_FILES = (MAP_FILE, before_1_0.MAP_FILE)
MAP_VARIABLE = "$oas_control_connection"
MAP_TEXT = """# Written by oas-waf-control. Changes made here are overwritten.
# Connection header for websockets, used by the proxy hosts in this directory.
map $http_upgrade $oas_control_connection {
    default upgrade;
    ''      close;
}
"""


HOST_RE = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
UPSTREAM_RE = re.compile(
    r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])"
    r"(?::(?P<port>[0-9]{1,5}))?(?:/[A-Za-z0-9._~%/-]*)?"
)
BODY_RE = re.compile(r"[0-9]{1,6}[kmgKMG]?")
CERT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
SNIPPET_RE = re.compile(r"/[A-Za-z0-9._/-]+")
MANUAL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf")
MAX_CUSTOM_LEN = 32768
PENDING_FILE = "proxy-pending.json"  # in OAS_CONTROL_DATA_DIR: how to undo the change being applied
INVALID_PENDING_PREFIX = "proxy-pending.invalid"

PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1")


HSTS = {"": "", "on": "max-age=63072000", "preload": "max-age=63072000; includeSubDomains; preload"}
FRAME = ("", "SAMEORIGIN", "DENY")
WAF = ("on", "off")  # whether nginx asks the agent about the requests of a site
AGENT_DOWN = ("pass", "block")  # what nginx does if the agent does not answer
OFF = "off"  # for a host taken over from a file, where "" leaves what the file says: take it out


@dataclass
class Certificate:
    name: str
    names: list[str]


@dataclass
class Access:
    key: str
    label: str
    lines: str  # nginx directives for the location, "" for none
    list_name: str = ""  # name in OAS_CONTROL_PROXY_ACCESS_DIR when backed by a managed access list
    combinable: bool = False  # whether this choice can be combined with other access lists


@dataclass
class ManualConfig:
    """An existing hand-written nginx .conf file in OAS_CONTROL_PROXY_EXTRA_CONF_DIR."""

    filename: str
    server_names: list[str]
    upstreams: list[str]
    cert: str
    access: str
    max_body: str
    version: str
    writable: bool
    editable_encoding: bool = True
    is_default_server: bool = False
    is_symlink: bool = False
    regex_names: list[str] = field(default_factory=list)
    waf: str = ""  # whether nginx asks the agent: on, off, "some" for a part of it, "" if the file does not say
    waf_unread: list[str] = field(default_factory=list)  # included files that can say more and cannot be read here
    serves: bool = True  # whether it may answer visitors with an app or files, see text.may_serve()
    outdated: list[str] = field(default_factory=list)  # what nginx or the UI does not know any more, see older.py


def certificates(settings: Settings) -> list[Certificate]:
    """Certificate directories (certbot's live/<name>/) with the host names they cover."""
    root = settings.proxy_cert_dir
    if not root:
        return []
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    result = []
    for name in entries:
        chain = os.path.join(root, name, "fullchain.pem")
        if not CERT_RE.fullmatch(name) or not os.path.isfile(chain):
            continue
        try:
            names = _certificate_names(chain)
        except (OSError, ssl.SSLError, ValueError):
            names = []
        result.append(Certificate(name, names))
    return result


def certificate_lives(settings: Settings) -> list[tuple[str, tuple[str, ...], float, float]]:
    """Name, host names, first and last second of each certificate whose times can be read."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return []
    found = []
    for c in certificates(settings):
        try:
            data = decode(os.path.join(settings.proxy_cert_dir, c.name, "fullchain.pem"))
            start, end = (float(ssl.cert_time_to_seconds(data[key])) for key in ("notBefore", "notAfter"))
        except (OSError, ssl.SSLError, ValueError, KeyError):
            continue
        found.append((c.name, tuple(c.names), start, end))
    return found


def _certificate_names(path: str) -> list[str]:
    """The DNS names a PEM certificate is for. Python has no public function for this; it decodes the
    file with the one its own tests use (tests/test_proxy_hosts.py fails if a Python drops it).
    Without it, certificates show no names and nothing is suggested, but the pages still work."""
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return []
    return [value for kind, value in decode(path).get("subjectAltName", ()) if kind == "DNS"]


def covers(names: list[str], host: str) -> bool:
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


@dataclass
class ClientCA:
    """An authority whose client certificates a site can ask for."""

    key: str
    label: str
    path: str  # as nginx sees it


def client_cas(settings: Settings) -> list[ClientCA]:
    """OAS_CONTROL_PROXY_CLIENT_CA: "Label=/path/ca.pem; ..."."""
    found: dict[str, ClientCA] = {}
    for item, label, path in labelled(settings.proxy_client_ca):
        key = slug(label)
        if not key or key in found or not SNIPPET_RE.fullmatch(path):
            log.warning("OAS_CONTROL_PROXY_CLIENT_CA: ignored %r (Label=/absolute/path.pem, unique labels)", item)
            continue
        found[key] = ClientCA(key, label, path)
    return list(found.values())


def sign_ins(settings: Settings) -> list[SignIn]:
    return sign_in_choices(settings.proxy_sign_in)


def _norm_path(path: str) -> str:
    return "/" + posixpath.normpath(path).lstrip("/")


def access_choices(settings: Settings, writing: str = "") -> list[Access]:
    """OAS_CONTROL_PROXY_ACCESS ("Label=/path/snippet.conf; ...") or the built-in private networks, then the other
    access lists in OAS_CONTROL_PROXY_ACCESS_DIR; Public last. `writing`: a list that is being written and counts
    as there already."""
    managed = {access.name for access, _text in access_lists.read_lists(settings.proxy_access_dir)}
    if writing:
        managed.add(writing)
    managed_by_path = (
        {_norm_path(f"{settings.proxy_access_path}/{name}.conf"): name for name in managed}
        if settings.proxy_access_dir
        else {}
    )
    choices: list[Access] = []
    for item, label, path in labelled(settings.proxy_access):
        key = slug(label) or "access"
        if not label or not SNIPPET_RE.fullmatch(path) or key == "public" or key in {c.key for c in choices}:
            log.warning(
                "OAS_CONTROL_PROXY_ACCESS: ignored %r (Label=/absolute/path.conf, unique labels, not 'Public')", item
            )
            continue
        list_name = managed_by_path.get(_norm_path(path), "")
        choices.append(Access(key, label, f"include {path};", list_name=list_name, combinable=bool(list_name)))
    if not choices:
        lines = "\n".join([*(f"allow {net};" for net in PRIVATE_NETWORKS), "deny all;"])
        choices.append(Access("private", "Private networks", lines, combinable=True))
    known_names = {c.list_name for c in choices if c.list_name}
    for name in sorted(managed - known_names):
        lines = f"include {settings.proxy_access_path}/{name}.conf;"
        choices.append(Access(f"file:{name}", name, lines, list_name=name, combinable=True))
    choices.append(Access("public", "Public", ""))
    return choices


def access_rules(
    choice: Access,
    settings: Settings,
    overrides: Mapping[str, AccessList] | None = None,
) -> AccessList | None:
    """The allow/deny rules behind an access choice, or None if the UI cannot read them."""
    if not choice.lines:
        return AccessList(choice.key, [], "allow")
    if not choice.lines.startswith("include "):
        return access_lists.parse(choice.key, choice.lines)
    if choice.list_name:
        if overrides is not None and choice.list_name in overrides:
            return overrides[choice.list_name]
        if settings.proxy_access_dir:
            text = read_file(os.path.join(settings.proxy_access_dir, f"{choice.list_name}.conf"))
            return access_lists.parse(choice.list_name, text) if text is not None else None
    return None


def combine_access(
    keys: Sequence[str],
    settings: Settings,
    overrides: Mapping[str, AccessList] | None = None,
    choices: Mapping[str, Access] | None = None,
) -> AccessList:
    """Resolve and combine two or more access choices, raising ChangeRefused if any cannot be combined."""
    by_key = {a.key: a for a in access_choices(settings)} if choices is None else choices
    if not keys:
        raise ChangeRefused("no access choice is selected; pick at least one")
    for key in keys:
        if key not in by_key:
            raise ChangeRefused(f"the access choice {key!r} is not offered (any more); pick another one")
    if len(keys) > 1 and "public" in keys:
        raise ChangeRefused("Public cannot be combined with other access lists")
    rules: list[AccessList] = []
    for key in keys:
        choice = by_key[key]
        rule = access_rules(choice, settings, overrides) if choice.combinable else None
        if rule is None:
            raise ChangeRefused(f"the access choice {choice.label!r} cannot be combined with other access lists")
        rules.append(rule)
    return access_lists.combine(rules)


def resolved_access(
    keys: Sequence[str],
    settings: Settings,
    overrides: Mapping[str, AccessList] | None = None,
    choices: Mapping[str, Access] | None = None,
) -> AccessList | None:
    """The effective rules for one or more access choices, or None if any choice cannot be read."""
    if not keys:
        return None
    by_key = {a.key: a for a in access_choices(settings)} if choices is None else choices
    if len(keys) == 1:
        choice = by_key.get(keys[0])
        return access_rules(choice, settings, overrides) if choice is not None else None
    rules: list[AccessList] = []
    for key in keys:
        choice = by_key.get(key)
        if choice is None or not choice.combinable:
            return None
        rule = access_rules(choice, settings, overrides)
        if rule is None:
            return None
        rules.append(rule)
    return access_lists.combine(rules)


def template_variables(settings: Settings) -> set[str] | None:
    """The variables OAS_CONTROL_PROXY_TEMPLATE uses; None for the built-in template, which uses them all, and
    for one that cannot be read."""
    if not settings.proxy_template:
        return None
    try:
        with open(settings.proxy_template, encoding="utf-8") as fh:
            source = fh.read()
        env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
        return jinja_meta.find_undeclared_variables(env.parse(source))
    except Exception:  # noqa: BLE001 - let render() report unreadable/broken templates
        return None


def template_lacks_access(settings: Settings, several: bool) -> str:
    """Why a site with access rules would lose them in OAS_CONTROL_PROXY_TEMPLATE, "" if it does not. A template may
    also write the rules itself, by the key of the choice, but not those of several lists."""
    known = template_variables(settings)
    if known is None or "access" in known or (not several and known & {"access_key", "access_keys"}):
        return ""
    if several:
        return (
            "your OAS_CONTROL_PROXY_TEMPLATE does not include {{ access }}, which combining multiple access lists needs; "
            "add it to the template or pick a single access list"
        )
    return (
        "your OAS_CONTROL_PROXY_TEMPLATE does not include {{ access }}, so the chosen access would have no effect; add it to "
        "the template, or pick Public if the template has rules of its own"
    )


def template_custom_support(settings: Settings) -> tuple[bool, bool]:
    """Whether the active proxy host template references custom_location and custom_server."""
    found = template_variables(settings)
    return (True, True) if found is None else ("custom_location" in found, "custom_server" in found)


def file_version(text: str) -> str:
    """Identifies the content of a host file, so a change applies only to what its author saw."""
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()
