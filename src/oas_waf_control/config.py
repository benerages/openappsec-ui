"""Runtime configuration from environment variables."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _dir(value: str) -> str:
    """A directory without trailing slashes; the root stays "/"."""
    return value.rstrip("/") or ("/" if value else "")


def _split(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _container(value: str) -> str:
    if len(names := _split(value)) > 1:
        raise ValueError(f"OAS_CONTROL_AGENT_CONTAINER takes the name of one container: {value}")
    return next(iter(names), "")


def _networks(name: str, value: str) -> tuple[str, ...]:
    """Addresses or CIDR networks; a typo must stop the start, not lock someone out silently."""
    entries = _split(value)
    bad = []
    for entry in entries:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            bad.append(entry)
    if bad:
        raise ValueError(f"{name} has entries that are not an IP address or network: {', '.join(bad)}")
    return entries


_ORIGIN = re.compile(r"(https?)://([a-z0-9._-]+|\[[0-9a-f:.]+\])(?::([0-9]{1,5}))?")
_DEFAULT_PORT = {"https": 443, "http": 80}


def _nginx_address(value: str) -> str:
    """Scheme, host and port of nginx; https without a scheme."""
    text = value.lower().rstrip("/")
    if text and "://" not in text:
        text = f"https://{text}"
    found = _ORIGIN.fullmatch(text)
    if text and (not found or int(found[3] or 1) > 65535):
        raise ValueError(
            f"OAS_CONTROL_NGINX_ADDRESS must be a host, such as oas-nginx or http://10.0.0.1:8080: {value}"
        )
    return text


def _base_url(value: str) -> str:
    """The address of the UI as browsers write an origin. Forms are accepted only from there, so with an
    address no browser sends, every sign-in would fail with a message about a foreign origin."""
    if not value:
        raise ValueError("OAS_CONTROL_BASE_URL is required")
    found = _ORIGIN.fullmatch(value.lower().rstrip("/"))
    if not found:
        raise ValueError(
            f"OAS_CONTROL_BASE_URL must be the scheme and host of the UI, for example https://appsec.example.com, without "
            f"a path (a name with other letters in its xn-- form): {value}"
        )
    scheme, host, port = found[1], found[2], int(found[3] or _DEFAULT_PORT[found[1]])
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        host = f"[{address}]" if address.version == 6 else str(address)
        loopback = address.is_loopback
    except ValueError as exc:
        if host.startswith("["):
            raise ValueError(f"OAS_CONTROL_BASE_URL has an invalid IPv6 address: {value}") from exc
        loopback = host == "localhost" or host.endswith(".localhost")
    if not 0 < port < 65536:
        raise ValueError(f"OAS_CONTROL_BASE_URL has an invalid port: {value}")
    if scheme == "http" and not loopback:
        raise ValueError(
            f"OAS_CONTROL_BASE_URL must start with https://, browsers keep the UI's cookies only then: {value}"
        )
    return f"{scheme}://{host}" + ("" if port == _DEFAULT_PORT[scheme] else f":{port}")


def secure_url(value: object, *, loopback: bool = True) -> bool:
    """An https:// address or, with `loopback`, also http:// on this very host, for tests."""
    if not isinstance(value, str) or not value.isascii() or any(c.isspace() for c in value):
        return False
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        _port = parts.port
    except ValueError:
        return False
    if not host or parts.username is not None:
        return False
    local = loopback and host in ("localhost", "127.0.0.1", "::1")
    return parts.scheme == "https" or (parts.scheme == "http" and local)


# The variables of versions before 1.0.0, which had no prefix. In a release candidate the prefix was another one.
_OLD_PREFIX = "OAS_UI_"
OLD_NAMES = """
    BASE_URL RETENTION_DAYS AGENT_LOG_RETENTION_DAYS POLICY_PATH AGENT_CONTAINER DOCKER_HOST TUNING_URL
    TUNING_TENANT DATA_DIR BACKUP_KEEP_DAYS AUTH_FILE PASSWORD_LOGIN OIDC_ISSUER OIDC_CLIENT_ID
    OIDC_CLIENT_SECRET OIDC_LABEL OIDC_USERS OIDC_GROUPS OIDC_USERNAME_CLAIM OIDC_GROUPS_CLAIM OIDC_SCOPES
    ADMIN_ALLOW ADMIN_ALLOW_OVERRIDE TRUSTED_PROXIES CROWDSEC_LAPI_URL CROWDSEC_BOUNCER_KEY GEOIP_DB
    NGINX_LOG_DIR PROXY_CONF_DIR PROXY_EXTRA_CONF_DIR PROXY_EXTRA_CONF_PATH PROXY_ACCESS_DIR PROXY_ACCESS_PATH
    PROXY_CERT_DIR PROXY_CERT_PATH PROXY_LOG_DIR PROXY_ACCESS PROXY_SIGN_IN PROXY_CLIENT_CA PROXY_HTTP3
    PROXY_TEMPLATE NGINX_UPDATE_CHECK UPDATE_CHECK
""".split()


def _refuse_old_names(env: Mapping[str, str]) -> None:
    """A setting under a name that is not read any more would silently be missing."""
    old = [name + end for name in OLD_NAMES for end in ("", "_FILE") if env.get(name + end, "").strip()]
    old += sorted(name for name, value in env.items() if name.startswith(_OLD_PREFIX) and value.strip())
    if old:
        raise ValueError("; ".join(f"{name} is now OAS_CONTROL_{name.removeprefix(_OLD_PREFIX)}" for name in old))


def _secret(env: Mapping[str, str], name: str) -> str:
    """The value of a variable, or of the file that <name>_FILE names (a Docker secret)."""
    value, path = env.get(name, "").strip(), env.get(f"{name}_FILE", "").strip()
    if value or not path:
        return value
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"{name}_FILE cannot be read: {exc}") from exc


def _check_oidc(settings: Settings) -> None:
    """Half a setup must stop the start: it would leave a sign-in that never works, or one that lets
    every account of the provider in."""
    if not settings.oidc_issuer:
        if not settings.password_login:
            raise ValueError("OAS_CONTROL_PASSWORD_LOGIN=0 needs another way to sign in: set OAS_CONTROL_OIDC_ISSUER")
        return
    if not secure_url(settings.oidc_issuer) or "?" in settings.oidc_issuer or "#" in settings.oidc_issuer:
        raise ValueError(f"OAS_CONTROL_OIDC_ISSUER must be an https:// address: {settings.oidc_issuer}")
    if not settings.oidc_client_id or not settings.oidc_client_secret:
        raise ValueError(
            "OAS_CONTROL_OIDC_ISSUER needs OAS_CONTROL_OIDC_CLIENT_ID and OAS_CONTROL_OIDC_CLIENT_SECRET (or OAS_CONTROL_OIDC_CLIENT_SECRET_FILE)"
        )
    if not settings.oidc_users and not settings.oidc_groups:
        raise ValueError(
            "OAS_CONTROL_OIDC_ISSUER needs OAS_CONTROL_OIDC_USERS or OAS_CONTROL_OIDC_GROUPS: everybody let in can change the protection. "
            "OAS_CONTROL_OIDC_USERS=* lets in every account that the provider allows for this application"
        )
    if settings.oidc_scopes and "openid" not in settings.oidc_scopes.split():
        raise ValueError("OAS_CONTROL_OIDC_SCOPES must contain openid")


def _zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"TZ is not a known time zone: {value}") from exc
    return value


# The tenant of oas-agent and oas-learnd without another one. They read decisions from the folder of this tenant.
LOCAL_TENANT = "d62213d2-7dda-4b14-9003-b0a407809f91"


@dataclass(frozen=True)
class Settings:
    base_url: str
    policy_path: str = "/etc/oas/local_policy.yaml"
    agent_container: str = "oas-agent"
    docker_host: str = "tcp://socket-proxy:2375"
    tuning_url: str = ""  # of oas-learnd; without it the agent learns alone
    tuning_tenant: str = LOCAL_TENANT
    data_dir: str = "/data"
    retention_days: int = 90
    agent_log_retention_days: int = 30
    audit_retention_days: int = 365
    backup_keep_days: int = 3
    auth_file: str = ""
    password_login: bool = True
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = field(default="", repr=False)
    oidc_label: str = "single sign-on"
    oidc_users: tuple[str, ...] = ()
    oidc_groups: tuple[str, ...] = ()
    oidc_username_claim: str = "preferred_username"
    oidc_groups_claim: str = "groups"
    oidc_scopes: str = ""
    admin_allow: tuple[str, ...] = ()
    admin_allow_override: tuple[str, ...] = ()
    trusted_proxies: tuple[str, ...] = ()
    crowdsec_lapi_url: str = ""
    crowdsec_bouncer_key: str = ""
    geoip_db: str = ""
    nginx_log_dir: str = ""
    nginx_address: str = ""  # where Control asks the sites, see site_asker.py
    proxy_conf_dir: str = ""
    proxy_extra_conf_dir: str = ""
    proxy_extra_conf_path: str = "/etc/nginx/conf.d"
    proxy_access_dir: str = ""
    proxy_access_path: str = "/etc/nginx/snippets"
    proxy_cert_dir: str = ""
    proxy_cert_path: str = ""
    proxy_log_dir: str = "/var/log/nginx"
    proxy_access: str = ""
    proxy_sign_in: str = ""
    proxy_client_ca: str = ""
    proxy_http3: bool = False
    proxy_template: str = ""
    nginx_update_check: bool = True
    update_check: bool = True
    notify_allow: tuple[str, ...] = ()
    tz: str = "Europe/Zurich"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        _refuse_old_names(env)
        base_url = _base_url(env.get("OAS_CONTROL_BASE_URL", "").strip())
        defaults = cls(base_url=base_url)

        def get(name: str, default: str) -> str:
            return env.get(name, "").strip() or default

        def days(name: str, default: int, least: int = 1) -> int:
            try:
                value = int(get(name, str(default)))
            except ValueError as exc:
                raise ValueError(f"{name} must be an integer") from exc
            if value < least:
                raise ValueError(f"{name} must be at least {least}")
            return value

        retention = days("OAS_CONTROL_RETENTION_DAYS", defaults.retention_days)
        agent_retention = days("OAS_CONTROL_AGENT_LOG_RETENTION_DAYS", defaults.agent_log_retention_days)

        settings = cls(
            base_url=base_url,
            policy_path=get("OAS_CONTROL_POLICY_PATH", defaults.policy_path),
            agent_container=_container(env.get("OAS_CONTROL_AGENT_CONTAINER", "")) or defaults.agent_container,
            docker_host=get("OAS_CONTROL_DOCKER_HOST", defaults.docker_host),
            tuning_url=get("OAS_CONTROL_TUNING_URL", defaults.tuning_url).rstrip("/"),
            tuning_tenant=get("OAS_CONTROL_TUNING_TENANT", defaults.tuning_tenant),
            data_dir=get("OAS_CONTROL_DATA_DIR", defaults.data_dir),
            retention_days=retention,
            agent_log_retention_days=agent_retention,
            audit_retention_days=days("OAS_CONTROL_AUDIT_RETENTION_DAYS", defaults.audit_retention_days),
            backup_keep_days=days("OAS_CONTROL_BACKUP_KEEP_DAYS", defaults.backup_keep_days, least=0),
            auth_file=get("OAS_CONTROL_AUTH_FILE", ""),
            password_login=get("OAS_CONTROL_PASSWORD_LOGIN", "1").lower() not in ("0", "false", "no", "off"),
            oidc_issuer=get("OAS_CONTROL_OIDC_ISSUER", ""),
            oidc_client_id=get("OAS_CONTROL_OIDC_CLIENT_ID", ""),
            oidc_client_secret=_secret(env, "OAS_CONTROL_OIDC_CLIENT_SECRET"),
            oidc_label=get("OAS_CONTROL_OIDC_LABEL", defaults.oidc_label),
            oidc_users=_split(env.get("OAS_CONTROL_OIDC_USERS", "")),
            oidc_groups=_split(env.get("OAS_CONTROL_OIDC_GROUPS", "")),
            oidc_username_claim=get("OAS_CONTROL_OIDC_USERNAME_CLAIM", defaults.oidc_username_claim),
            oidc_groups_claim=get("OAS_CONTROL_OIDC_GROUPS_CLAIM", defaults.oidc_groups_claim),
            oidc_scopes=" ".join(get("OAS_CONTROL_OIDC_SCOPES", "").split()),
            admin_allow=_networks("OAS_CONTROL_ADMIN_ALLOW", env.get("OAS_CONTROL_ADMIN_ALLOW", "")),
            admin_allow_override=_networks(
                "OAS_CONTROL_ADMIN_ALLOW_OVERRIDE", env.get("OAS_CONTROL_ADMIN_ALLOW_OVERRIDE", "")
            ),
            trusted_proxies=_networks("OAS_CONTROL_TRUSTED_PROXIES", env.get("OAS_CONTROL_TRUSTED_PROXIES", "")),
            crowdsec_lapi_url=get("OAS_CONTROL_CROWDSEC_LAPI_URL", "").rstrip("/"),
            crowdsec_bouncer_key=get("OAS_CONTROL_CROWDSEC_BOUNCER_KEY", ""),
            geoip_db=get("OAS_CONTROL_GEOIP_DB", ""),
            nginx_log_dir=_dir(get("OAS_CONTROL_NGINX_LOG_DIR", "")),
            nginx_address=_nginx_address(get("OAS_CONTROL_NGINX_ADDRESS", "")),
            proxy_conf_dir=_dir(get("OAS_CONTROL_PROXY_CONF_DIR", "")),
            proxy_extra_conf_dir=_dir(get("OAS_CONTROL_PROXY_EXTRA_CONF_DIR", "")),
            proxy_extra_conf_path=_dir(get("OAS_CONTROL_PROXY_EXTRA_CONF_PATH", "") or defaults.proxy_extra_conf_path),
            proxy_access_dir=_dir(get("OAS_CONTROL_PROXY_ACCESS_DIR", "")),
            proxy_access_path=_dir(get("OAS_CONTROL_PROXY_ACCESS_PATH", "") or defaults.proxy_access_path),
            proxy_cert_dir=_dir(get("OAS_CONTROL_PROXY_CERT_DIR", "")),
            proxy_cert_path=_dir(get("OAS_CONTROL_PROXY_CERT_PATH", "")),
            proxy_log_dir=_dir(get("OAS_CONTROL_PROXY_LOG_DIR", defaults.proxy_log_dir)),
            proxy_access=get("OAS_CONTROL_PROXY_ACCESS", ""),
            proxy_sign_in=get("OAS_CONTROL_PROXY_SIGN_IN", ""),
            proxy_client_ca=get("OAS_CONTROL_PROXY_CLIENT_CA", ""),
            proxy_http3=get("OAS_CONTROL_PROXY_HTTP3", "").lower() in ("1", "true", "yes", "on"),
            proxy_template=get("OAS_CONTROL_PROXY_TEMPLATE", ""),
            nginx_update_check=get("OAS_CONTROL_NGINX_UPDATE_CHECK", "1").lower() not in ("0", "false", "no", "off"),
            update_check=get("OAS_CONTROL_UPDATE_CHECK", "1").lower() not in ("0", "false", "no", "off"),
            notify_allow=_networks("OAS_CONTROL_NOTIFY_ALLOW", env.get("OAS_CONTROL_NOTIFY_ALLOW", "")),
            tz=_zone(get("TZ", defaults.tz)),
        )
        _check_oidc(settings)
        return settings
