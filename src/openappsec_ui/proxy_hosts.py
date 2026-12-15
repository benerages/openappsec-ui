"""Proxy hosts: nginx server blocks the UI writes into its own directory (PROXY_CONF_DIR).

nginx includes that directory. The UI never reloads nginx itself: it writes a request file, and
contrib/nginx-reload-watcher.sh in the nginx container runs `nginx -t`, reloads on success and
writes the result. On a failed test, or without an answer, the UI puts the old file back.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import ssl
import stat
import regex
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field, fields
from functools import partial

from jinja2 import meta as jinja_meta
from jinja2.sandbox import SandboxedEnvironment

from .config import Settings

log = logging.getLogger(__name__)

MARKER = "# openappsec-ui proxy host "
MARKER_CONT = "# openappsec-ui proxy host+ "
_MARKER_CHUNK = 3000  # stay well below nginx's 4096-byte comment token buffer
NOTE = "# Written by openappsec-ui. Changes made here are overwritten: edit the host on the Proxy hosts page."
MAP_FILE = "00-openappsec-ui.conf"
MAP_VARIABLE = "$openappsec_ui_connection"
MAP_TEXT = f"""{NOTE}
# Connection header for websockets, used by the proxy hosts in this directory.
map $http_upgrade $openappsec_ui_connection {{
    default upgrade;
    ''      close;
}}
"""
REQUEST_FILE = ".reload-request"
RESULT_FILE = ".reload-result"

HOST_RE = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
UPSTREAM_RE = re.compile(
    r"https?://(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])"
    r"(?::(?P<port>[0-9]{1,5}))?(?:/[A-Za-z0-9._~%/-]*)?")
BODY_RE = re.compile(r"[0-9]{1,6}[kmgKMG]?")
CERT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")
SNIPPET_RE = re.compile(r"/[A-Za-z0-9._/-]+")
MANUAL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.conf")
MAX_CUSTOM_LEN = 32768
PENDING_FILE = "proxy-pending.json"  # in DATA_DIR: how to undo the change being applied
INVALID_PENDING_PREFIX = "proxy-pending.invalid"

PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1")

BUILTIN_TEMPLATE = """\
{% if redirect_http %}
server {
    listen 80;
    listen [::]:80;
    server_name {{ host }};

    location / {
        return 301 https://$host$request_uri;
    }
}

{% endif %}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name {{ host }};

    ssl_certificate     {{ cert_path }}/fullchain.pem;
    ssl_certificate_key {{ cert_path }}/privkey.pem;

    access_log {{ log_dir }}/{{ host }}.access.log combined;

    location / {
{% if access %}
        {{ access | indent(8) }}
{% endif %}
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
{% if websockets %}
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $openappsec_ui_connection;
{% endif %}
{% if max_body %}
        client_max_body_size {{ max_body }};
{% endif %}
{% if custom_location %}
        {{ custom_location | indent(8) }}
{% endif %}
        proxy_pass {{ upstream }};
    }
{% if custom_server %}

    {{ custom_server | indent(4) }}
{% endif %}
}
"""


def normalize_custom_config(text: str) -> str:
    """Normalize CRLF to LF and trim outer blank lines while preserving inner indentation."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    start = 0
    end = len(lines)
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return "\n".join(lines[start:end])


@dataclass
class ProxyHost:
    host: str
    upstream: str
    cert: str
    access: str
    redirect_http: bool = True
    websockets: bool = True
    max_body: str = ""
    custom_location: str = ""
    custom_server: str = ""
    rev: str = field(default="", compare=False)  # new with every save, so no two saved files are the same

    @classmethod
    def from_form(cls, host: str, upstream: str, cert: str, access: str, redirect_http: bool = True,
                  websockets: bool = True, max_body: str = "",
                  custom_location: str = "", custom_server: str = "") -> ProxyHost:
        return cls(host.strip().lower().rstrip("."), upstream.strip(), cert.strip(), access.strip(),
                   redirect_http, websockets, max_body.strip(),
                   normalize_custom_config(custom_location), normalize_custom_config(custom_server))


@dataclass
class Certificate:
    name: str
    names: list[str]


@dataclass
class Access:
    key: str
    label: str
    lines: str  # nginx directives for the location, "" for none


@dataclass
class ManualConfig:
    """An existing hand-written nginx .conf file in PROXY_EXTRA_CONF_DIR."""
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
            decoded = ssl._ssl._test_decode_cert(chain)  # noqa: SLF001 - stdlib, no extra dependency
            names = [value for kind, value in decoded.get("subjectAltName", ()) if kind == "DNS"]
        except (OSError, ssl.SSLError, ValueError):
            names = []
        result.append(Certificate(name, names))
    return result


def covers(names: list[str], host: str) -> bool:
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def _slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") or "access"


def access_choices(settings: Settings) -> list[Access]:
    """PROXY_ACCESS ("Label=/path/snippet.conf; ...") or the built-in private networks; Public last."""
    choices: list[Access] = []
    for item in settings.proxy_access.split(";"):
        if not item.strip():
            continue
        label, _sep, path = item.partition("=")
        label, path = label.strip(), path.strip()
        key = _slug(label)
        if not label or not SNIPPET_RE.fullmatch(path) or key == "public" or key in {c.key for c in choices}:
            log.warning("PROXY_ACCESS: ignored %r (Label=/absolute/path.conf, unique labels, not 'Public')", item)
            continue
        choices.append(Access(key, label, f"include {path};"))
    if not choices:
        lines = "\n".join([*(f"allow {net};" for net in PRIVATE_NETWORKS), "deny all;"])
        choices.append(Access("private", "Private networks", lines))
    choices.append(Access("public", "Public", ""))
    return choices


def template_custom_support(settings: Settings) -> tuple[bool, bool]:
    """Whether the active proxy host template references custom_location and custom_server."""
    if not settings.proxy_template:
        return True, True
    try:
        with open(settings.proxy_template, encoding="utf-8") as fh:
            source = fh.read()
        env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
        vars_ = jinja_meta.find_undeclared_variables(env.parse(source))
    except Exception:  # noqa: BLE001 - let render() report unreadable/broken templates
        return True, True
    return "custom_location" in vars_, "custom_server" in vars_


def validate(h: ProxyHost, settings: Settings) -> list[str]:
    errors = []
    if not HOST_RE.fullmatch(h.host):
        errors.append("Host name: a full name like app.example.com, letters, digits, dots and dashes.")
    m = UPSTREAM_RE.fullmatch(h.upstream)
    if not m or (m.group("port") and not 1 <= int(m.group("port")) <= 65535):
        errors.append("Upstream: http:// or https://, a host or address, an optional port and path, "
                      "for example http://127.0.0.1:3000.")
    if h.cert not in {c.name for c in certificates(settings)}:
        errors.append("Certificate: pick one of the listed certificates.")
    if h.access not in {a.key for a in access_choices(settings)}:
        errors.append("Access: pick one of the listed choices.")
    if h.max_body and not BODY_RE.fullmatch(h.max_body):
        errors.append("Maximum body size: a number with an optional k, m or g, for example 20m.")
    if h.custom_location or h.custom_server:
        supports_loc, supports_srv = template_custom_support(settings)
        for var_name, value, label, supported in (
            ("custom_location", h.custom_location, "Custom location configuration", supports_loc),
            ("custom_server", h.custom_server, "Custom server configuration", supports_srv),
        ):
            if not value:
                continue
            if len(value.encode("utf-8")) > MAX_CUSTOM_LEN:
                errors.append(f"{label}: at most {MAX_CUSTOM_LEN} bytes.")
            else:
                errors.extend(_validate_nginx_structure(value, label=label))
            if not supported:
                errors.append(f"{label}: your PROXY_TEMPLATE does not include {{{{ {var_name} }}}}; "
                              "add it to the template or leave this field empty.")
    return errors


_MARKER_OMIT_EMPTY = {"rev", "custom_location", "custom_server"}


def _encode_marker(payload: str) -> str:
    """Encode marker JSON across one or more bounded comment lines (< nginx's 4096-byte limit)."""
    chunks = [payload[i:i + _MARKER_CHUNK] for i in range(0, len(payload), _MARKER_CHUNK)] or [""]
    lines = [MARKER + chunks[0], *(MARKER_CONT + chunk for chunk in chunks[1:])]
    return "\n".join(lines)


def render(h: ProxyHost, settings: Settings) -> str:
    """The file for a host: the marker line(s) with its settings, a note, the server blocks."""
    access = next((a for a in access_choices(settings) if a.key == h.access), None)
    context = {
        "host": h.host,
        "upstream": h.upstream,
        "cert_path": f"{settings.proxy_cert_path or settings.proxy_cert_dir}/{h.cert}",
        "log_dir": settings.proxy_log_dir,
        "access": access.lines if access else "",
        "access_key": h.access,
        "redirect_http": h.redirect_http,
        "websockets": h.websockets,
        "max_body": h.max_body,
        "custom_location": h.custom_location,
        "custom_server": h.custom_server,
    }
    env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    try:
        if settings.proxy_template:
            with open(settings.proxy_template, encoding="utf-8") as fh:
                source = fh.read()
        else:
            source = BUILTIN_TEMPLATE
        body = env.from_string(source).render(**context)
    except Exception as exc:  # noqa: BLE001 - any error in a user template is reported, not a 500
        raise ValueError(f"the proxy host template could not be rendered: {exc}") from exc
    payload = json.dumps({k: v for k, v in asdict(h).items() if k not in _MARKER_OMIT_EMPTY or v}, sort_keys=True)
    return f"{_encode_marker(payload)}\n{NOTE}\n{body.rstrip()}\n"


def parse_host_file(text: str, name: str | None = None) -> ProxyHost | None:
    """The settings on a file's marker line(s); None for a file the UI did not write, a marker of the
    wrong shape, or (with `name`) one that names another host than its file."""
    lines = text.split("\n")
    if not lines or not lines[0].startswith(MARKER):
        return None
    parts = [lines[0][len(MARKER):]]
    for line in lines[1:]:
        if line.startswith(MARKER_CONT):
            parts.append(line[len(MARKER_CONT):])
        else:
            break
    try:
        data = json.loads("".join(parts))
        h = ProxyHost(**{f.name: data[f.name] for f in fields(ProxyHost) if f.name in data})
    except (ValueError, TypeError, AttributeError):
        return None
    types_ok = all(isinstance(getattr(h, f), str) for f in (
        "host", "upstream", "cert", "access", "max_body", "custom_location", "custom_server", "rev"
    )) and isinstance(h.redirect_http, bool) and isinstance(h.websockets, bool)
    if not types_ok or (name is not None and h.host != name):
        return None
    return h


# nginx configuration as nginx splits it: comments, quoted words, the marks ; { } and other words
_TOKEN = re.compile(r"""#[^\n]*|"(?P<dq>(?:\\.|[^"\\])*)"|'(?P<sq>(?:\\.|[^'\\])*)'|(?P<mark>[;{}])"""
                    r"""|(?P<word>(?:\\.|\$\{[^}]*\}|[^\s;{\\])+)""", re.DOTALL)
_PLAIN_NAME = re.compile(r"[a-z0-9.*_-]+")


def server_names(text: str) -> list[str]:
    """The names the server blocks of a file answer to (a template may use more than the host);
    regular expressions are left out, nginx does not report clashes between them and names."""
    names, directive = [], []
    for m in _TOKEN.finditer(text):
        if m["mark"]:
            if directive[:1] == ["server_name"]:
                names += (n.lower() for n in directive[1:])
            directive = []
        elif m.lastgroup:  # not a comment
            directive.append(m[m.lastgroup])
    return list(dict.fromkeys(n for n in names if _PLAIN_NAME.fullmatch(n)))


def _directives(text: str) -> list[list[str]]:
    """Simple directives (keyword + arguments) in an nginx config, comments stripped."""
    result, current = [], []
    for m in _TOKEN.finditer(text):
        if m["mark"]:
            if m["mark"] == ";" and current:
                result.append(current)
            current = []
        elif m.lastgroup:
            current.append(m[m.lastgroup])
    return result


def _cert_label(path: str) -> str:
    parts = [p for p in path.strip().split("/") if p]
    if not parts:
        return ""
    if len(parts) >= 2 and parts[-1] in ("fullchain.pem", "cert.pem", "certificate.pem"):
        return parts[-2]
    return parts[-1]


def _is_valid_utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _display_text(value: str) -> str:
    """Replace any non-UTF-8 surrogateescape bytes so template rendering never raises UnicodeEncodeError."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def nginx_name_matches(pattern: str, host: str) -> bool:
    """Match a plain or wildcard nginx server_name against `host` using nginx wildcard rules:
    exact match, leading dot (.example.com), leading wildcard (*.example.com, any subdomain depth),
    and trailing wildcard (example.*)."""
    pattern = pattern.strip().lower().rstrip(".")
    host = host.strip().lower().rstrip(".")
    if not pattern or not host or pattern == "_":
        return False
    if pattern == host:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return bool(suffix) and host.endswith("." + suffix)
    if pattern.startswith("."):
        suffix = pattern[1:]
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    if pattern.endswith(".*"):
        prefix = pattern[:-2]
        return bool(prefix) and host.startswith(prefix + ".")
    return False


def regex_server_names(text: str) -> list[str]:
    """Regex server_name patterns (~... / ~*...) declared in an nginx config."""
    patterns: list[str] = []
    for d in _directives(text):
        if d[:1] == ["server_name"]:
            for arg in d[1:]:
                if arg.startswith("~") and arg not in patterns:
                    patterns.append(arg)
    return patterns


def has_default_server(text: str) -> bool:
    """Whether any listen directive in the config marks a default_server."""
    return any(d[:1] == ["listen"] and "default_server" in d[1:] for d in _directives(text))


def covers_host_config(text: str, host: str) -> bool:
    """Whether an nginx config's plain, wildcard, or regex server_name entries match `host`."""
    if not host:
        return False
    host = host.strip().lower().rstrip(".")
    if any(nginx_name_matches(name, host) for name in server_names(text)):
        return True
    for raw in regex_server_names(text):
        flags = regex.IGNORECASE if raw.startswith("~*") else 0
        pattern = raw[2:] if raw.startswith("~*") else raw[1:]
        try:
            if regex.search(pattern, host, flags=flags, timeout=0.05) is not None:
                return True
        except (regex.error, TimeoutError):
            continue
    return False


def parse_manual_config(text: str, filename: str, writable: bool,
                        settings: Settings, *,
                        snippet_labels: dict[str, str] | None = None) -> ManualConfig:
    """Extract a summary of a hand-written nginx .conf file for display in the Proxy hosts list."""
    directives = _directives(text)
    raw_names = server_names(text)
    named = [n for n in raw_names if n != "_"]
    names = [_display_text(n) for n in (named or raw_names)]
    rx_names = [_display_text(p) for p in regex_server_names(text)]

    upstreams: list[str] = []
    cert = ""
    max_body = ""
    includes: list[str] = []
    has_deny_all = False
    is_default = False

    for d in directives:
        kw = d[0]
        if kw == "proxy_pass" and len(d) >= 2 and d[1] not in upstreams:
            upstreams.append(d[1])
        elif kw == "ssl_certificate" and len(d) >= 2 and not cert:
            cert = _cert_label(d[1])
        elif kw == "client_max_body_size" and len(d) >= 2 and not max_body:
            max_body = d[1]
        elif kw == "include" and len(d) >= 2:
            includes.append(d[1])
        elif kw == "deny" and len(d) >= 2 and d[1] == "all":
            has_deny_all = True
        elif kw == "listen" and "default_server" in d[1:]:
            is_default = True

    access = ""
    if snippet_labels is None:
        snippet_labels = {a.lines: a.label for a in access_choices(settings) if a.lines.startswith("include ")}
    for inc in includes:
        label = snippet_labels.get(f"include {inc};")
        if label:
            access = label
            break
    if not access:
        if has_deny_all:
            access = "Restricted"
        elif upstreams:
            access = "Public"

    return ManualConfig(
        filename=filename,
        server_names=names,
        upstreams=[_display_text(u) for u in upstreams],
        cert=_display_text(cert),
        access=_display_text(access),
        max_body=_display_text(max_body),
        version=file_version(text),
        writable=writable,
        editable_encoding=_is_valid_utf8(text),
        is_default_server=is_default,
        regex_names=rx_names,
    )


def normalize_manual_config(text: str) -> str:
    """Normalize browser CRLF line endings to Unix LF and end non-empty configs with a newline."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


def _validate_nginx_structure(text: str, *, label: str = "") -> list[str]:
    """Quick structural check (NUL bytes, balanced braces and quotes) before asking nginx -t."""
    prefix = f"{label}: " if label else ""
    if "\x00" in text:
        return [f"{label or 'Configuration'} contains a NUL byte."]
    errors: list[str] = []
    line = 1
    in_comment = False
    quote: str | None = None
    quote_line = 0
    at_token_start = True
    brace_lines: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if in_comment:
            if c == "\n":
                line += 1
                in_comment = False
                at_token_start = True
            i += 1
            continue
        if quote is not None:
            if c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    line += 1
                i += 2
                continue
            if c == quote:
                quote = None
            elif c == "\n":
                line += 1
            i += 1
            continue
        if c in (" ", "\t", "\r", "\n"):
            if c == "\n":
                line += 1
            at_token_start = True
            i += 1
            continue
        if c == "#" and at_token_start:
            in_comment = True
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                line += 1
            at_token_start = False
            i += 2
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "{":
            end = text.find("}", i + 2)
            nl = text.find("\n", i + 2)
            if end != -1 and (nl == -1 or end < nl):
                at_token_start = False
                i = end + 1
                continue
        if c in ('"', "'") and at_token_start:
            quote = c
            quote_line = line
            at_token_start = False
        elif c == "{":
            brace_lines.append(line)
            at_token_start = True
        elif c == "}":
            if not brace_lines:
                errors.append(f"{prefix}Unmatched '}}' on line {line}.")
                break
            brace_lines.pop()
            at_token_start = True
        elif c == ";":
            at_token_start = True
        else:
            at_token_start = False
        i += 1
    if quote is not None:
        errors.append(f"{prefix}Unclosed {quote} quote starting on line {quote_line}.")
    if brace_lines:
        errors.append(f"{prefix}Unclosed '{{' starting on line {brace_lines[-1]}.")
    return errors


def validate_manual_config(text: str) -> list[str]:
    """Quick structural check before writing and asking nginx -t to verify the full config."""
    if not text.strip():
        return ["Configuration cannot be empty."]
    if "\x00" in text:
        return ["Configuration contains a NUL byte."]
    if text.split("\n", 1)[0].startswith((MARKER, MARKER_CONT)):
        return ["A hand-written configuration must not start with the openappsec-ui marker line."]
    return _validate_nginx_structure(text)


def file_version(text: str) -> str:
    """Identifies the content of a host file, so a change applies only to what its author saw."""
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


async def _in_thread(fn, *args, **kwargs):
    """Like asyncio.to_thread, but a cancelled caller goes on only after the thread has finished:
    a write still under way must not land after the change was undone or the lock released."""
    future = asyncio.get_running_loop().run_in_executor(None, partial(fn, *args, **kwargs))
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        while not future.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait([future])
        if not future.cancelled():
            future.exception()  # seen; the cancellation counts
        raise


class ProxyHostChanged(ValueError):
    """The host to edit or delete is gone, or no longer what the request was based on."""


# host files are read and written byte for byte: no newline translation, and files written by hand
# may hold other encodings
_EXACT = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}


class ProxyHostFiles:
    """The UI's own files in PROXY_CONF_DIR and optional existing configs in PROXY_EXTRA_CONF_DIR."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir = settings.proxy_conf_dir
        self.extra_dir = settings.proxy_extra_conf_dir
        self.pending = os.path.join(settings.data_dir, PENDING_FILE)
        self.lock = asyncio.Lock()
        self.applying = False  # a change is in place and waits for its first answer

    def _allowed_dirs(self) -> tuple[str, ...]:
        dirs = [self.dir]
        if self.extra_dir and self.extra_dir != self.dir:
            dirs.append(self.extra_dir)
        return tuple(dirs)

    def path(self, host: str) -> str:
        if not HOST_RE.fullmatch(host):
            raise ValueError(f"not a host name: {host!r}")
        return os.path.join(self.dir, f"{host}.conf")

    def manual_path(self, filename: str) -> str:
        if not self.extra_dir:
            raise ValueError("PROXY_EXTRA_CONF_DIR is not configured")
        if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
            raise ValueError(f"not a valid configuration file name: {filename!r}")
        return os.path.join(self.extra_dir, filename)

    def entries(self) -> list[tuple[ProxyHost, str]]:
        """The UI's hosts, each with the version of its file."""
        names = (name[: -len(".conf")] for name in sorted(os.listdir(self.dir))
                 if name.endswith(".conf") and name != MAP_FILE)
        return [entry for entry in map(self.entry, names) if entry is not None]

    def entry(self, host: str) -> tuple[ProxyHost, str] | None:
        text = self.read_raw(host) if HOST_RE.fullmatch(host) else None
        h = parse_host_file(text, host) if text is not None else None
        return (h, file_version(text)) if h is not None else None

    def list(self) -> list[ProxyHost]:
        return [h for h, _version in self.entries()]

    def get(self, host: str) -> ProxyHost | None:
        entry = self.entry(host)
        return entry[0] if entry is not None else None

    def _read_regular(self, path: str) -> str | None:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except (FileNotFoundError, IsADirectoryError, PermissionError):
            return None

    def _read_for_restore(self, path: str) -> str | None:
        """Read a rollback target, returning None only when absent or replaced by a non-regular entry.
        PermissionError and other inspection errors propagate so recovery retries instead of dropping."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        try:
            with open(path, **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    @staticmethod
    def _is_writable(directory: str, path: str) -> bool:
        return os.access(directory, os.W_OK | os.X_OK) and os.access(path, os.W_OK)

    def _is_managed_in_extra(self, filename: str, text: str) -> bool:
        if not self.extra_dir or os.path.realpath(self.extra_dir) != os.path.realpath(self.dir):
            return False
        stem = filename[: -len(".conf")]
        return bool(HOST_RE.fullmatch(stem) and parse_host_file(text, stem) is not None)

    def manual_entries(self) -> list[ManualConfig]:
        """Hand-written .conf files in PROXY_EXTRA_CONF_DIR (explicit opt-in)."""
        if not self.extra_dir or not os.path.isdir(self.extra_dir):
            return []
        try:
            filenames = sorted(os.listdir(self.extra_dir))
        except OSError:
            return []
        snippet_labels = {a.lines: a.label for a in access_choices(self.settings) if a.lines.startswith("include ")}
        items: list[ManualConfig] = []
        for filename in filenames:
            if not MANUAL_NAME_RE.fullmatch(filename) or filename == MAP_FILE:
                continue
            path = os.path.join(self.extra_dir, filename)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                items.append(ManualConfig(
                    filename=filename, server_names=[], upstreams=[], cert="", access="",
                    max_body="", version="", writable=False, editable_encoding=False, is_symlink=True,
                ))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            text = self._read_regular(path)
            if text is None or self._is_managed_in_extra(filename, text):
                continue
            items.append(parse_manual_config(
                text, filename, self._is_writable(self.extra_dir, path),
                self.settings, snippet_labels=snippet_labels,
            ))
        return items

    def manual_entry(self, filename: str) -> tuple[ManualConfig, str] | None:
        try:
            path = self.manual_path(filename)
        except ValueError:
            return None
        text = self._read_regular(path)
        if text is None or self._is_managed_in_extra(filename, text):
            return None
        return parse_manual_config(text, filename, self._is_writable(self.extra_dir, path), self.settings), text

    def check_free(self, host: str) -> None:
        """For a new host: no file of that name, or one the UI wrote."""
        text = self.read_raw(host)
        if text is not None and parse_host_file(text) is None:
            raise ValueError(f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")

    def read_raw(self, host: str) -> str | None:
        try:
            with open(self.path(host), **_EXACT) as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def _write(self, path: str, text: str, mode: int = 0o644) -> None:
        if os.path.islink(path):
            raise OSError(f"refusing to overwrite symlink: {path}")
        tmp = f"{path}.tmp-{secrets.token_hex(4)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(tmp, flags, mode)
        try:
            with os.fdopen(fd, "w", **_EXACT) as fh:
                fh.write(text)
            os.chmod(tmp, mode)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def write_raw(self, host: str, text: str) -> None:
        self._write(self.path(host), text)

    def remove(self, host: str) -> None:
        try:
            os.remove(self.path(host))
        except FileNotFoundError:
            pass

    def ensure_map(self) -> bool:
        """Write the shared websocket map if missing; True when it was written now."""
        path = os.path.join(self.dir, MAP_FILE)
        if os.path.exists(path):
            return False
        self._write(path, MAP_TEXT)
        return True

    def remove_map(self) -> None:
        try:
            os.remove(os.path.join(self.dir, MAP_FILE))
        except FileNotFoundError:
            pass

    # A change is recorded before it is made, and the record stays until nginx has confirmed the
    # change, or the files from before it. While there is a record, nginx may be running something
    # else than the files say (see settle).
    def begin(self, host: str, old: str | None, new: str | None, map_written: bool, *,
              target_dir: str = "", filename: str = "", mode: int = 0o644) -> None:
        record: dict[str, object] = {
            "host": host, "old": old, "written": file_version(new) if new is not None else None,
            "map_written": map_written,
        }
        if target_dir:
            record["dir"] = target_dir
        if filename:
            record["filename"] = filename
        if mode != 0o644:
            record["mode"] = mode
        # Always keep the rollback record owner-only so credentials in manual configs are never widened.
        self._write(self.pending, json.dumps(record), mode=0o600)

    def finish(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.pending)

    def _record(self) -> dict | None:
        try:
            with open(self.pending, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return None

    def unsettled(self) -> str | None:
        """The host of a change that is recorded and not confirmed."""
        record = self._record()
        return record["host"] if record is not None else None

    def has_invalid_pending(self) -> bool:
        """Whether any older pending record was quarantined because its target dir became unavailable."""
        parent = os.path.dirname(self.pending) or "."
        try:
            return any(name.startswith(INVALID_PENDING_PREFIX) and name.endswith(".json")
                       for name in os.listdir(parent))
        except OSError:
            return False

    def _pending_path(self, record: dict) -> str:
        target_dir = record.get("dir") or self.dir
        filename = record.get("filename") or f"{record['host']}.conf"
        if target_dir not in self._allowed_dirs() or not MANUAL_NAME_RE.fullmatch(filename):
            raise ValueError(f"invalid pending target: {target_dir}/{filename}")
        return os.path.join(target_dir, filename)

    def restore(self) -> str | None:
        """Put back the files from before the recorded change, if they are still as the change wrote
        them (anything else was put there by someone else). Its host, or None without a record."""
        record = self._record()
        if record is None:
            return None
        host, old = record["host"], record["old"]
        try:
            path = self._pending_path(record)
        except (ValueError, KeyError) as exc:
            quarantine = os.path.join(
                os.path.dirname(self.pending) or ".",
                f"{INVALID_PENDING_PREFIX}-{secrets.token_hex(6)}.json",
            )
            log.error("pending proxy rollback record targets an unavailable path (%s); moving it to %s",
                      exc, quarantine)
            # Propagate rename errors: never report settlement success while proxy-pending.json remains.
            os.replace(self.pending, quarantine)
            return None
        current = self._read_for_restore(path)
        mode = record.get("mode", 0o644) if isinstance(record.get("mode"), int) else 0o644
        if current != old:
            if (file_version(current) if current is not None else None) != record["written"]:
                log.warning("%s was changed by someone else during an unfinished change; left as it is", path)
            elif old is None:
                with contextlib.suppress(FileNotFoundError):
                    os.remove(path)
            else:
                self._write(path, old, mode=mode)
        if record["map_written"] and _read_text(os.path.join(self.dir, MAP_FILE)) == MAP_TEXT \
                and not self._map_used():
            self.remove_map()
        return host

    def _map_used(self) -> bool:
        return any(MAP_VARIABLE in _read_text(os.path.join(self.dir, name)) for name in os.listdir(self.dir)
                   if name.endswith(".conf") and name != MAP_FILE)


class Reloader:
    """Asks the watcher in the nginx container to test and reload, and waits for its answer."""

    def __init__(self, directory: str, timeout: float = 45.0, interval: float = 0.25) -> None:
        self.dir, self.timeout, self.interval = directory, timeout, interval

    async def request(self, names: Sequence[str] = ()) -> str:
        """Ask for a test and a reload without waiting; the token of the answer. The watcher
        refuses, before loading, if another server block uses one of `names` too."""
        token = secrets.token_hex(16)
        request = os.path.join(self.dir, REQUEST_FILE)
        tmp = f"{request}.tmp"
        await _in_thread(_write_text, tmp, f"{token}\n{' '.join(names)}\n")
        await _in_thread(os.replace, tmp, request)
        return token

    async def reload(self, names: Sequence[str] = ()) -> tuple[bool | None, str]:
        """(True, output) tested and loaded, (False, output) refused or not loaded, (None, message) no answer."""
        token = await self.request(names)
        request, result = os.path.join(self.dir, REQUEST_FILE), os.path.join(self.dir, RESULT_FILE)
        waited = 0.0
        while waited < self.timeout:
            await asyncio.sleep(self.interval)
            waited += self.interval
            answer = await asyncio.to_thread(_read_text, result)
            if answer:
                head, _sep, output = answer.partition("\n")
                got, _sep, status = head.partition(" ")
                if got == token:
                    return status.strip() == "ok", output.strip()
        try:
            os.remove(request)
        except FileNotFoundError:
            pass
        return None, (f"No answer from the reload watcher in the nginx container within {self.timeout:g} seconds. "
                       "Check that contrib/nginx-reload-watcher.sh runs there and watches this directory.")


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (FileNotFoundError, IsADirectoryError):
        return ""


async def settle(files: ProxyHostFiles, reloader) -> tuple[bool | None, str]:
    """Undo a change that was not confirmed, and have nginx load the files from before it. The
    record is removed only when the watcher confirms. It answers requests one after the other, so
    then no earlier request is still at work. To be called with files.lock held.
    (True, ...) settled or nothing to do, otherwise the answer of Reloader.reload."""
    if await _in_thread(files.restore) is None:
        return True, ""
    ok, output = await reloader.reload()
    if ok:
        await _in_thread(files.finish)
    return ok, output


async def apply_change(files: ProxyHostFiles, reloader, host: str, text: str | None,
                       new: bool = False, expected: str | None = None) -> tuple[bool, str]:
    """Write (or with text None remove) a host's file and have nginx test and reload it. Without a
    confirmation, and on any error, the change is undone (see settle). Returns (ok, nginx output).

    Checked under the lock: an earlier change must be settled; with `new` the host must not exist
    yet; otherwise it must be a file the UI wrote, and with `expected` (see file_version) still the
    one the request was based on."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + ("\nopenappsec-ui: an earlier change was undone, and nginx has not confirmed that "
                                    "it loaded the files from before it. No other change is made until it does.")
        old = await _in_thread(files.read_raw, host)
        managed = old is not None and parse_host_file(old, host) is not None
        if new and old is not None:
            raise ValueError(f"{host} already exists" if managed else
                             f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")
        if not new and not managed:
            raise ProxyHostChanged(f"{host} was removed or replaced in the meantime")
        if not new and expected is not None and file_version(old) != expected:
            raise ProxyHostChanged(f"{host} was changed since this page was opened")
        map_needed = text is not None and not os.path.exists(os.path.join(files.dir, MAP_FILE))
        names = server_names(text) if text is not None else []  # a removal cannot cause a name clash
        files.applying = True
        try:
            await _in_thread(files.begin, host, old, text, map_needed)
            if text is None:
                await _in_thread(files.remove, host)
            else:
                await _in_thread(files.ensure_map)
                await _in_thread(files.write_raw, host, text)
            ok, output = await reloader.reload(names)
            if ok:
                await _in_thread(files.finish)
                return True, output
        except BaseException:
            try:  # at once, as far as possible; the record stays until settle() has a confirmation
                await _in_thread(files.restore)
                await reloader.request()
            except OSError:
                log.exception("undoing the change of %s failed; it is tried again", host)
            raise
        finally:
            files.applying = False
        clashes = [n for n in names if f'conflicting server name "{n}"' in output]
        if clashes:
            output += (f"\nopenappsec-ui: another server block uses the same host name ({', '.join(clashes)}), so "
                       "nginx would ignore one of them. The change was undone.")
        # also after a refusal: something else may have reloaded nginx while the change was in place
        settled, settle_output = await settle(files, reloader)
        if settled is None:
            output += ("\nopenappsec-ui: the previous files are back, but the watcher did not answer, so nginx "
                       "may still run the changed configuration. openappsec-ui keeps trying to reload it.")
        elif not settled:
            output += "\nopenappsec-ui: reloading the previous files failed too:\n" + settle_output
        return False, output


async def apply_manual_change(files: ProxyHostFiles, reloader, filename: str,
                              text: str | None, *, expected: str | None = None,
                              ui_host: str = "", check_writable: bool = False) -> tuple[bool, str]:
    """Update or remove an existing hand-written nginx .conf file in PROXY_EXTRA_CONF_DIR with
    nginx -t, reload and rollback."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + ("\nopenappsec-ui: an earlier change was undone, and nginx has not confirmed that "
                                    "it loaded the files from before it. No other change is made until it does.")
        path = files.manual_path(filename)
        old = await _in_thread(files._read_regular, path)
        if old is None:
            raise ProxyHostChanged(f"{filename} was removed or is no longer a regular file")
        if files._is_managed_in_extra(filename, old):
            raise ProxyHostChanged(f"{filename} is managed by openappsec-ui; edit it from the Proxy hosts list")
        if expected is not None and file_version(old) != expected:
            raise ProxyHostChanged(f"{filename} was changed since this page was opened")
        if check_writable and not await _in_thread(files._is_writable, files.extra_dir, path):
            raise PermissionError(f"{filename} is read-only")
        if text is None:
            if ui_host and covers_host_config(old, ui_host):
                raise ValueError(f"{filename} serves this UI ({ui_host}) and cannot be removed from here")
            if has_default_server(old):
                raise ValueError(f"{filename} defines a default_server block and cannot be removed from here")
        elif ui_host and covers_host_config(old, ui_host) and not covers_host_config(text, ui_host):
            raise ValueError(
                f"{filename} serves this UI ({ui_host}), and the edited configuration no longer matches {ui_host}")
        mode = await _in_thread(lambda: stat.S_IMODE(os.stat(path).st_mode) or 0o644)
        # Only check server names newly added by this edit so existing catch-all (_) or pre-existing
        # configs can still be edited safely.
        old_names = set(server_names(old))
        names = [n for n in server_names(text) if n != "_" and n not in old_names] if text is not None else []
        files.applying = True
        try:
            await _in_thread(files.begin, filename, old, text, False,
                             target_dir=files.extra_dir, filename=filename, mode=mode)
            if text is None:
                await _in_thread(os.remove, path)
            else:
                await _in_thread(files._write, path, text, mode)
            ok, output = await reloader.reload(names)
            if ok:
                await _in_thread(files.finish)
                return True, output
        except BaseException:
            try:
                await _in_thread(files.restore)
                await reloader.request()
            except (OSError, ValueError):
                log.exception("undoing the change of %s failed; it is tried again", filename)
            raise
        finally:
            files.applying = False
        clashes = [n for n in names if f'conflicting server name "{n}"' in output]
        if clashes:
            output += (f"\nopenappsec-ui: another server block uses the same host name ({', '.join(clashes)}), so "
                       "nginx would ignore one of them. The change was undone.")
        settled, settle_output = await settle(files, reloader)
        if settled is None:
            output += ("\nopenappsec-ui: the previous files are back, but the watcher did not answer, so nginx "
                       "may still run the changed configuration. openappsec-ui keeps trying to reload it.")
        elif not settled:
            output += "\nopenappsec-ui: reloading the previous files failed too:\n" + settle_output
        return False, output


async def reload_nginx(files: ProxyHostFiles, reloader) -> tuple[bool, str]:
    """Ask the watcher in the nginx container to run nginx -t and reload nginx."""
    async with files.lock:
        settled, output = await settle(files, reloader)
        if not settled:
            return False, output + ("\nopenappsec-ui: an earlier change was undone, and nginx has not confirmed that "
                                    "it loaded the files from before it.")
        ok, output = await reloader.reload()
        return bool(ok), output
