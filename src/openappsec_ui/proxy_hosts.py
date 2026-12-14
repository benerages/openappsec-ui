"""Proxy hosts: nginx server blocks the UI writes into its own directory (PROXY_CONF_DIR).

nginx includes that directory. The UI never reloads nginx itself: it writes a request file, and
contrib/nginx-reload-watcher.sh in the nginx container runs `nginx -t`, reloads on success and
writes the result. On a failed test, or without an answer, the UI puts the old file back.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import ssl
from dataclasses import asdict, dataclass, fields

from jinja2 import TemplateError
from jinja2.sandbox import SandboxedEnvironment

from .config import Settings

MARKER = "# openappsec-ui proxy host "
NOTE = "# Written by openappsec-ui. Changes made here are overwritten: edit the host on the Proxy hosts page."
MAP_FILE = "00-openappsec-ui.conf"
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
        proxy_pass {{ upstream }};
    }
}
"""


@dataclass
class ProxyHost:
    host: str
    upstream: str
    cert: str
    access: str
    redirect_http: bool = True
    websockets: bool = True
    max_body: str = ""

    @classmethod
    def from_form(cls, host: str, upstream: str, cert: str, access: str, redirect_http: bool = True,
                  websockets: bool = True, max_body: str = "") -> ProxyHost:
        return cls(host.strip().lower().rstrip("."), upstream.strip(), cert.strip(), access.strip(),
                   redirect_http, websockets, max_body.strip())


@dataclass
class Certificate:
    name: str
    names: list[str]


@dataclass
class Access:
    key: str
    label: str
    lines: str  # nginx directives for the location, "" for none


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
        label, _sep, path = item.partition("=")
        label, path = label.strip(), path.strip()
        if label and SNIPPET_RE.fullmatch(path):
            choices.append(Access(_slug(label), label, f"include {path};"))
    if not choices:
        lines = "\n".join([*(f"allow {net};" for net in PRIVATE_NETWORKS), "deny all;"])
        choices.append(Access("private", "Private networks", lines))
    choices.append(Access("public", "Public", ""))
    return choices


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
    return errors


def render(h: ProxyHost, settings: Settings) -> str:
    """The file for a host: the marker line with its settings, a note, the server blocks."""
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
    }
    env = SandboxedEnvironment(autoescape=False, trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    try:
        if settings.proxy_template:
            with open(settings.proxy_template, encoding="utf-8") as fh:
                source = fh.read()
        else:
            source = BUILTIN_TEMPLATE
        body = env.from_string(source).render(**context)
    except (OSError, TemplateError) as exc:
        raise ValueError(f"the proxy host template could not be rendered: {exc}") from exc
    marker = MARKER + json.dumps(asdict(h), sort_keys=True)
    return f"{marker}\n{NOTE}\n{body.rstrip()}\n"


def parse_host_file(text: str) -> ProxyHost | None:
    first = text.split("\n", 1)[0]
    if not first.startswith(MARKER):
        return None
    try:
        data = json.loads(first[len(MARKER):])
        known = {f.name for f in fields(ProxyHost)}
        return ProxyHost(**{k: v for k, v in data.items() if k in known})
    except (ValueError, TypeError):
        return None


class ProxyHostFiles:
    """The UI's own files in PROXY_CONF_DIR."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir = settings.proxy_conf_dir
        self.lock = asyncio.Lock()

    def path(self, host: str) -> str:
        if not HOST_RE.fullmatch(host):
            raise ValueError(f"not a host name: {host!r}")
        return os.path.join(self.dir, f"{host}.conf")

    def list(self) -> list[ProxyHost]:
        hosts = []
        for name in sorted(os.listdir(self.dir)):
            if name.endswith(".conf") and name != MAP_FILE:
                h = self.get(name[: -len(".conf")])
                if h is not None:
                    hosts.append(h)
        return hosts

    def get(self, host: str) -> ProxyHost | None:
        text = self.read_raw(host) if HOST_RE.fullmatch(host) else None
        return parse_host_file(text) if text is not None else None

    def check_free(self, host: str) -> None:
        """For a new host: no file of that name, or one the UI wrote."""
        text = self.read_raw(host)
        if text is not None and parse_host_file(text) is None:
            raise ValueError(f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")

    def read_raw(self, host: str) -> str | None:
        try:
            with open(self.path(host), encoding="utf-8") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def _write(self, path: str, text: str) -> None:
        tmp = f"{path}.tmp-{secrets.token_hex(4)}"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)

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


class Reloader:
    """Asks the watcher in the nginx container to test and reload, and waits for its answer."""

    def __init__(self, directory: str, timeout: float = 20.0, interval: float = 0.25) -> None:
        self.dir, self.timeout, self.interval = directory, timeout, interval

    async def reload(self) -> tuple[bool, str]:
        token = secrets.token_hex(16)
        request, result = os.path.join(self.dir, REQUEST_FILE), os.path.join(self.dir, RESULT_FILE)
        tmp = f"{request}.tmp"
        await asyncio.to_thread(_write_text, tmp, token + "\n")
        await asyncio.to_thread(os.replace, tmp, request)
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
        return False, (f"No answer from the reload watcher in the nginx container within {self.timeout:g} seconds. "
                       "Check that contrib/nginx-reload-watcher.sh runs there and watches this directory.")


def _write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


async def apply_change(files: ProxyHostFiles, reloader, host: str, text: str | None) -> tuple[bool, str]:
    """Write (or with text None remove) a host's file and have nginx test and reload it. On a failed
    test or without an answer the previous file is put back. Returns (ok, nginx output)."""
    async with files.lock:
        old = await asyncio.to_thread(files.read_raw, host)
        map_written = await asyncio.to_thread(files.ensure_map) if text is not None else False
        if text is None:
            await asyncio.to_thread(files.remove, host)
        else:
            await asyncio.to_thread(files.write_raw, host, text)
        ok, output = await reloader.reload()
        if not ok:
            if old is None:
                await asyncio.to_thread(files.remove, host)
            else:
                await asyncio.to_thread(files.write_raw, host, old)
            if map_written:
                await asyncio.to_thread(files.remove_map)
        return ok, output
