"""What the site form refuses, before anything is rendered or tested."""

from __future__ import annotations

import logging
from collections.abc import Mapping

from ..access_lists import AccessList
from ..config import Settings
from ..errors import ChangeRefused
from ..nginx_syntax import ParseError
from ..sign_in import SERVICES
from ..site_text import SiteText
from .model import (
    AGENT_DOWN,
    BODY_RE,
    FRAME,
    HOST_RE,
    HSTS,
    MAX_CUSTOM_LEN,
    OFF,
    UPSTREAM_RE,
    WAF,
    Access,
    access_choices,
    certificates,
    client_cas,
    combine_access,
    resolved_access,
    sign_ins,
    template_custom_support,
    template_lacks_access,
    template_variables,
)
from .site import ProxyHost, switch_directives
from .text import validate_nginx_structure

log = logging.getLogger(__name__)


def _clashes(h: ProxyHost, settings: Settings) -> list[str]:
    """Why a sign-in or client certificate would not hold next to the custom directives."""
    if not (h.sign_in or h.client_ca):
        return []
    try:
        server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
    except ParseError:
        return []  # reported as such
    both, errors = [*server.found, *location.found], []
    service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
    if service and any(f.values[0] == "auth_request" for f in both):
        errors.append(
            "Sign-in: the site has an auth_request of its own for all pages, in its custom directives or a file they "
            "include. Take it out, or leave the sign-in off here."
        )
    if (
        service
        and not SERVICES[service.kind].location
        and any(f.values[0] == "auth_basic" and f.values[1:] != ["off"] for f in both)
    ):
        errors.append(
            f"Sign-in: the site also asks for a password (auth_basic). With {service.label}, the browser would "
            "never show that question. Take auth_basic out, or leave the sign-in off."
        )
    if h.client_ca and server.named("ssl_client_certificate", "ssl_verify_client"):
        errors.append(
            "Client certificate: the site has ssl_client_certificate or ssl_verify_client of its own. Take them out, "
            "or leave the client certificate off here."
        )
    listens = server.named("listen")
    if (
        h.client_ca
        and not h.client_cert_optional
        and ((h.adopted and not listens) or any(not {"ssl", "quic"} & set(f.values) for f in listens))
    ):
        errors.append(
            "Client certificate: the site also listens without TLS, where nginx asks nobody for a certificate. Give "
            "that listener a server block of its own."
        )
    return errors


def _own_waf(h: ProxyHost, settings: Settings) -> list[str]:
    """nginx refuses the directives of the module twice in one block. For a site that was taken over from a
    file, those of the form take their place."""
    try:
        found = [] if h.adopted else SiteText(h.custom_server, settings).named("waf", "waf_agent_down")
    except ParseError:
        return []  # reported as such
    if not found:
        return []
    return [f"Custom server configuration: {found[0].values[0]} is set under “Checks by OAS WAF”. Take it out here."]


def open_to_all(
    h: ProxyHost,
    settings: Settings,
    choices: Mapping[str, Access] | None = None,
    overrides: Mapping[str, AccessList] | None = None,
) -> str:
    """Why a sign-in would ask nobody, or "": with "satisfy any" the access rules are enough, and a list that
    ends with "allow all" lets everyone in. Versions before 0.19.1 wrote that line into every blocklist.
    `overrides`: lists as their files will say, by name."""
    keys = h.accesses
    if keys == ["public"]:  # has no rules, so it is up to the sign-in
        return ""
    if choices is None:
        choices = {a.key: a for a in access_choices(settings)}
    try:
        server, location = SiteText(h.custom_server, settings), SiteText(h.custom_location, settings)
        rules = resolved_access(keys, settings, overrides, choices)
    except (ParseError, ChangeRefused):
        return ""  # reported as such
    satisfy = location.named("satisfy") or server.named("satisfy")
    asks = h.sign_in or any(
        f.values[0] in ("auth_request", "auth_basic") and f.values[1:] != ["off"]
        for f in (*server.found, *location.found)
    )
    if (
        not asks
        or rules is None
        or rules.everyone_else != "allow"
        or (len(keys) > 1 and rules.entries)  # combined rules are written without that line
        or not any(f.values[-1].lower() == "any" for f in satisfy)
    ):
        return ""
    way_out = "Open that access list and save it, which takes the line out, or pick another one"
    if not rules.entries:
        way_out = "It has no entries: add one, or pick another access list or Public"
    return (
        f"with satisfy any, nobody would have to sign in, because {choices[keys[0]].label} ends with "
        f"“allow all;”. {way_out}"
    )


def validate(h: ProxyHost, settings: Settings) -> list[str]:
    errors = []
    if not HOST_RE.fullmatch(h.host):
        errors.append("Host name: a full name like app.example.com, letters, digits, dots and dashes.")
    m = UPSTREAM_RE.fullmatch(h.upstream)
    if not m or (m.group("port") and not 1 <= int(m.group("port")) <= 65535):
        errors.append(
            "Address of the app: http:// or https://, a host or address, an optional port and path, "
            "for example http://127.0.0.1:3000."
        )
    if h.cert not in {c.name for c in certificates(settings)}:
        errors.append("Certificate: pick one of the listed certificates.")
    choices = {a.key: a for a in access_choices(settings)}
    keys = h.accesses
    if not keys:
        errors.append("Who may open the site: pick at least one of the listed choices.")
    elif any(k not in choices for k in keys):
        errors.append("Who may open the site: pick only from the listed choices.")
    elif len(keys) > 1:
        try:
            combine_access(keys, settings, choices=choices)
        except ChangeRefused as exc:
            errors.append(f"Who may open the site: {exc}.")
    if h.max_body and not BODY_RE.fullmatch(h.max_body):
        errors.append("Maximum body size: a number with an optional k, m or g, for example 20m.")
    off = (OFF,) if h.adopted else ()
    if h.hsts not in (*HSTS, *off) or h.frame not in (*FRAME, *off):
        return [*errors, "HSTS and framing: pick one of the listed choices."]
    if h.waf not in (*WAF, *([""] if h.adopted else [])) or h.agent_down not in (
        *AGENT_DOWN,
        *([""] if h.adopted else []),
    ):
        return [*errors, "OAS WAF: pick one of the listed choices."]
    if h.http3 not in ("", "on", *off):
        return [*errors, "HTTP/3: pick one of the listed choices."]
    if h.http3 == "on" and not settings.proxy_http3:
        errors.append(
            "HTTP/3: it is not set up (OAS_CONTROL_PROXY_HTTP3). Turn it off for this site, or set it up as the README says."
        )
    service = next((s for s in sign_ins(settings) if s.key == h.sign_in), None)
    if (h.sign_in and service is None) or (h.client_ca and h.client_ca not in {c.key for c in client_cas(settings)}):
        return [*errors, "Sign-in and client certificate: pick one of the listed choices."]
    if service is not None and h.upstream.rstrip("/").lower() == service.address.lower():
        errors.append(f"This site is {service.label} itself. Behind its own sign-in, nobody could sign in any more.")
    errors += _clashes(h, settings) + _own_waf(h, settings)
    if reason := open_to_all(h, settings, choices):
        errors.append(f"Who may open the site: {reason}.")
    if h.hsts == "preload" and not h.redirect_http and not h.adopted:
        errors.append(
            "HSTS with preload needs the redirect from HTTP to HTTPS: browsers' lists accept a site only with it."
        )
    known = None if h.adopted else template_variables(settings)
    if known is not None:
        if keys != ["public"] and (reason := template_lacks_access(settings, len(keys) > 1)):
            errors.append(f"Who may open the site: {reason}.")
        plain = switch_directives(
            ProxyHost(h.host, h.upstream, h.cert, h.access, extra_access=h.extra_access), settings
        )
        try:
            missing = [k for k, v in switch_directives(h, settings).items() if v != plain[k] and k not in known]
        except (ParseError, ChangeRefused):  # reported above or below
            missing = []
        if h.waf and not known & {"server_options", "waf"}:
            missing.append("server_options")
        if missing:
            errors.append(
                f"Your OAS_CONTROL_PROXY_TEMPLATE does not include {', '.join(f'{{{{ {k} }}}}' for k in dict.fromkeys(missing))}, which "
                "the chosen options need; add it to the template or leave them off."
            )
    if h.custom_location or h.custom_server:
        supports_loc, supports_srv = (True, True) if h.adopted else template_custom_support(settings)
        for var_name, value, label, supported in (
            ("custom_location", h.custom_location, "Custom location configuration", supports_loc),
            ("custom_server", h.custom_server, "Custom server configuration", supports_srv),
        ):
            if not value:
                continue
            if len(value.encode("utf-8")) > MAX_CUSTOM_LEN:
                errors.append(f"{label}: at most {MAX_CUSTOM_LEN} bytes.")
            else:
                errors.extend(validate_nginx_structure(value, label=label))
            if not supported:
                errors.append(
                    f"{label}: your OAS_CONTROL_PROXY_TEMPLATE does not include {{{{ {var_name} }}}}; "
                    "add it to the template or leave this field empty."
                )
    return errors
