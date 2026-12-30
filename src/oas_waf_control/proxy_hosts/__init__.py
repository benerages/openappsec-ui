"""nginx configuration the UI writes: proxy hosts in its own directory (OAS_CONTROL_PROXY_CONF_DIR), and files
in the directories of existing hand-written files and access lists.

nginx includes these directories. The UI never reloads nginx itself: it writes a request file, and
contrib/nginx-reload-watcher.sh in the nginx container answers. Every change goes through it twice.
First the watcher tests it in a copy of the whole configuration, before any file is changed. Then
the UI writes the files and the watcher runs `nginx -t`, reloads and confirms that nginx took over.
If that fails, or without an answer, the UI puts the old files back.

The package's parts, each importing only the ones above it:

- model: constants, the choices the form offers (certificates, access, sign-in, client CAs)
- older: what files of versions before 1.0.0 have, and the same for today
- text: reading nginx text the UI did not write (server names, directives, hand-written files)
- site: one site of the form (ProxyHost), its switches, rendering and reading it back
- validation: what the form refuses
- files: the files in nginx's directories and the record that undoes an unfinished change
- reload: the protocol with the watcher (test, reload, answer) and the time a page waits
- changes: a change from start to end, built from the parts above
"""

from .changes import (
    NOT_SETTLED,
    NOT_TESTED,
    apply_change,
    apply_changes,
    apply_manual_change,
    blocked,
    manual_file,
    manual_refusal,
    reload_nginx,
    settle,
)
from .files import FileChange, ProxyHostChanged, ProxyHostFiles
from .model import (
    AGENT_DOWN,
    BODY_RE,
    HOST_RE,
    MAP_FILE,
    MAP_FILES,
    MAP_TEXT,
    MARKER,
    MAX_CUSTOM_LEN,
    UPSTREAM_RE,
    WAF,
    Access,
    Certificate,
    ClientCA,
    ManualConfig,
    access_choices,
    access_rules,
    certificate_lives,
    certificates,
    client_cas,
    covers,
    file_version,
    resolved_access,
    sign_ins,
    template_custom_support,
)
from .reload import CHANGE_SECONDS, CHECK_FILE, MIN_SECONDS_TO_APPLY, REQUEST_FILE, Reloader, Watcher, time_limit
from .site import ProxyHost, current_access, lifted, lifted_waf, parse_host_file, render, written
from .text import (
    covers_host_config,
    directives,
    has_default_server,
    nginx_name_matches,
    normalize_manual_config,
    parse_manual_config,
    server_names,
    validate_manual_config,
)
from .validation import open_to_all, validate

__all__ = [
    "BODY_RE",
    "CHANGE_SECONDS",
    "CHECK_FILE",
    "HOST_RE",
    "MAP_FILE",
    "MAP_FILES",
    "MAP_TEXT",
    "MARKER",
    "MAX_CUSTOM_LEN",
    "MIN_SECONDS_TO_APPLY",
    "NOT_SETTLED",
    "NOT_TESTED",
    "REQUEST_FILE",
    "UPSTREAM_RE",
    "Watcher",
    "AGENT_DOWN",
    "WAF",
    "Access",
    "Certificate",
    "ClientCA",
    "FileChange",
    "ManualConfig",
    "ProxyHost",
    "ProxyHostChanged",
    "ProxyHostFiles",
    "Reloader",
    "access_choices",
    "access_rules",
    "apply_change",
    "apply_changes",
    "apply_manual_change",
    "manual_file",
    "manual_refusal",
    "blocked",
    "certificate_lives",
    "certificates",
    "client_cas",
    "covers",
    "covers_host_config",
    "current_access",
    "directives",
    "file_version",
    "has_default_server",
    "lifted",
    "lifted_waf",
    "nginx_name_matches",
    "normalize_manual_config",
    "open_to_all",
    "parse_host_file",
    "parse_manual_config",
    "reload_nginx",
    "render",
    "resolved_access",
    "server_names",
    "settle",
    "sign_ins",
    "template_custom_support",
    "time_limit",
    "validate",
    "validate_manual_config",
    "written",
]
