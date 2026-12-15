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
from dataclasses import asdict, dataclass, fields

from jinja2.sandbox import SandboxedEnvironment

from .config import Settings

log = logging.getLogger(__name__)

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
PENDING_FILE = "proxy-pending.json"  # in DATA_DIR: how to undo the change being applied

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
    except Exception as exc:  # noqa: BLE001 - any error in a user template is reported, not a 500
        raise ValueError(f"the proxy host template could not be rendered: {exc}") from exc
    marker = MARKER + json.dumps(asdict(h), sort_keys=True)
    return f"{marker}\n{NOTE}\n{body.rstrip()}\n"


def parse_host_file(text: str, name: str | None = None) -> ProxyHost | None:
    """The settings on a file's marker line; None for a file the UI did not write, a marker of the
    wrong shape, or (with `name`) one that names another host than its file."""
    first = text.split("\n", 1)[0]
    if not first.startswith(MARKER):
        return None
    try:
        data = json.loads(first[len(MARKER):])
        h = ProxyHost(**{f.name: data[f.name] for f in fields(ProxyHost) if f.name in data})
    except (ValueError, TypeError, AttributeError):
        return None
    types_ok = all(isinstance(getattr(h, f), str) for f in ("host", "upstream", "cert", "access", "max_body")) \
        and isinstance(h.redirect_http, bool) and isinstance(h.websockets, bool)
    if not types_ok or (name is not None and h.host != name):
        return None
    return h


def file_version(text: str) -> str:
    """Identifies the content of a host file, so a change applies only to what its author saw."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ProxyHostChanged(ValueError):
    """The host to edit or delete is gone, or no longer what the request was based on."""


class ProxyHostFiles:
    """The UI's own files in PROXY_CONF_DIR."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.dir = settings.proxy_conf_dir
        self.pending = os.path.join(settings.data_dir, PENDING_FILE)
        self.lock = asyncio.Lock()

    def path(self, host: str) -> str:
        if not HOST_RE.fullmatch(host):
            raise ValueError(f"not a host name: {host!r}")
        return os.path.join(self.dir, f"{host}.conf")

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

    # The record of how to undo a change is written before the change and removed when it is done,
    # so a change cut off by a crash is undone at the next start (or before the next change).
    def begin(self, host: str, old: str | None, map_written: bool) -> None:
        self._write(self.pending, json.dumps({"host": host, "old": old, "map_written": map_written}))

    def finish(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.remove(self.pending)

    def recover(self) -> str | None:
        """Undo a recorded change; its host, or None when there is nothing to undo."""
        try:
            with open(self.pending, encoding="utf-8") as fh:
                record = json.load(fh)
        except FileNotFoundError:
            return None
        host, old = record["host"], record["old"]
        if old is None:
            self.remove(host)
        else:
            self.write_raw(host, old)
        if record["map_written"]:
            self.remove_map()
        self.finish()
        return host


class Reloader:
    """Asks the watcher in the nginx container to test and reload, and waits for its answer."""

    def __init__(self, directory: str, timeout: float = 20.0, interval: float = 0.25) -> None:
        self.dir, self.timeout, self.interval = directory, timeout, interval

    async def request(self, host: str = "") -> str:
        """Ask for a test and a reload without waiting; the token of the answer. With `host`, the
        watcher refuses, before loading, if another server block uses that name too."""
        token = secrets.token_hex(16)
        request = os.path.join(self.dir, REQUEST_FILE)
        tmp = f"{request}.tmp"
        await asyncio.to_thread(_write_text, tmp, f"{token}\n{host}\n")
        await asyncio.to_thread(os.replace, tmp, request)
        return token

    async def reload(self, host: str = "") -> tuple[bool | None, str]:
        """(True, output) tested and told to reload, (False, output) refused, (None, message) no answer."""
        token = await self.request(host)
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
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


async def apply_change(files: ProxyHostFiles, reloader, host: str, text: str | None,
                       new: bool = False, expected: str | None = None) -> tuple[bool, str]:
    """Write (or with text None remove) a host's file and have nginx test and reload it. If nginx or
    the watcher refuses, on no answer and on any error, the previous file is put back; if nginx may
    have loaded the change, it is asked to reload the restored files. Returns (ok, nginx output).

    Checked under the lock: with `new` the host must not exist yet; otherwise it must be a file the
    UI wrote, and with `expected` (see file_version) still the one the request was based on."""
    async with files.lock:
        if await asyncio.to_thread(files.recover) is not None:  # undoing an earlier change had failed
            await reloader.request()
        old = await asyncio.to_thread(files.read_raw, host)
        managed = old is not None and parse_host_file(old, host) is not None
        if new and old is not None:
            raise ValueError(f"{host} already exists" if managed else
                             f"{host}.conf exists in the proxy host directory and was not written by openappsec-ui")
        if not new and not managed:
            raise ProxyHostChanged(f"{host} was removed or replaced in the meantime")
        if not new and expected is not None and file_version(old) != expected:
            raise ProxyHostChanged(f"{host} was changed since this page was opened")
        map_needed = text is not None and not os.path.exists(os.path.join(files.dir, MAP_FILE))
        await asyncio.to_thread(files.begin, host, old, map_needed)
        try:
            if text is None:
                await asyncio.to_thread(files.remove, host)
            else:
                await asyncio.to_thread(files.ensure_map)
                await asyncio.to_thread(files.write_raw, host, text)
            # a removal cannot cause a name clash
            ok, output = await reloader.reload(host if text is not None else "")
            if ok:
                await asyncio.to_thread(files.finish)
                return True, output
        except BaseException:
            await asyncio.to_thread(files.recover)
            with contextlib.suppress(OSError):  # the watcher may have loaded the change already
                await reloader.request()
            raise
        await asyncio.to_thread(files.recover)
        if ok is None:  # nginx may run the change: load the restored files
            again, again_output = await reloader.reload()
            if again is None:
                output += ("\nopenappsec-ui: the previous files are back, but the watcher did not answer, so nginx "
                           "may still run the changed configuration until its next reload.")
            elif not again:
                output += "\nopenappsec-ui: reloading the previous files failed too:\n" + again_output
        elif text is not None and f'conflicting server name "{host}"' in output:
            output += ("\nopenappsec-ui: another server block uses the same host name, so nginx would ignore one "
                       "of them. The change was undone.")
        return False, output
