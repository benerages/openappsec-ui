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


def _agents(value: str) -> tuple[str, ...]:
    names = _split(value)
    if twice := sorted({name for name in names if names.count(name) > 1}):
        raise ValueError(f"AGENT_CONTAINER has a name twice: {', '.join(twice)}")
    return names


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


def _base_url(value: str) -> str:
    """The address of the UI as browsers write an origin. Forms are accepted only from there, so with an
    address no browser sends, every sign-in would fail with a message about a foreign origin."""
    if not value:
        raise ValueError("BASE_URL is required")
    found = _ORIGIN.fullmatch(value.lower().rstrip("/"))
    if not found:
        raise ValueError(
            f"BASE_URL must be the scheme and host of the UI, for example https://appsec.example.com, without "
            f"a path (a name with other letters in its xn-- form): {value}"
        )
    scheme, host, port = found[1], found[2], int(found[3] or _DEFAULT_PORT[found[1]])
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        host = f"[{address}]" if address.version == 6 else str(address)
        loopback = address.is_loopback
    except ValueError as exc:
        if host.startswith("["):
            raise ValueError(f"BASE_URL has an invalid IPv6 address: {value}") from exc
        loopback = host == "localhost" or host.endswith(".localhost")
    if not 0 < port < 65536:
        raise ValueError(f"BASE_URL has an invalid port: {value}")
    if scheme == "http" and not loopback:
        raise ValueError(f"BASE_URL must start with https://, browsers keep the UI's cookies only then: {value}")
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
            raise ValueError("PASSWORD_LOGIN=0 needs another way to sign in: set OIDC_ISSUER")
        return
    if not secure_url(settings.oidc_issuer) or "?" in settings.oidc_issuer or "#" in settings.oidc_issuer:
        raise ValueError(f"OIDC_ISSUER must be an https:// address: {settings.oidc_issuer}")
    if not settings.oidc_client_id or not settings.oidc_client_secret:
        raise ValueError("OIDC_ISSUER needs OIDC_CLIENT_ID and OIDC_CLIENT_SECRET (or OIDC_CLIENT_SECRET_FILE)")
    if not settings.oidc_users and not settings.oidc_groups:
        raise ValueError(
            "OIDC_ISSUER needs OIDC_USERS or OIDC_GROUPS: everybody let in can change the protection. "
            "OIDC_USERS=* lets in every account that the provider allows for this application"
        )
    if settings.oidc_scopes and "openid" not in settings.oidc_scopes.split():
        raise ValueError("OIDC_SCOPES must contain openid")


def _zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"TZ is not a known time zone: {value}") from exc
    return value


# The tenant of every agent with local management, in "Tenant ID" of /etc/cp/conf/agent_details.json. The agent
# and SmartSync read decisions from the folder of this tenant; without it the tuning service saves them elsewhere.
LOCAL_TENANT = "d62213d2-7dda-4b14-9003-b0a407809f91"


@dataclass(frozen=True)
class Settings:
    base_url: str
    policy_path: str = "/ext/appsec/local_policy.yaml"
    agent_container: str = "openappsec-agent"  # the first of agent_containers
    docker_host: str = "tcp://socket-proxy:2375"
    tuning_url: str = "http://appsec-tuning-svc"
    tuning_tenant: str = LOCAL_TENANT
    data_dir: str = "/data"
    retention_days: int = 90
    agent_log_retention_days: int = 30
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
    tz: str = "Europe/Zurich"
    agent_containers: tuple[str, ...] = ()  # every agent; if it is given, it decides about agent_container too

    def __post_init__(self) -> None:
        names = self.agent_containers or (self.agent_container,)
        object.__setattr__(self, "agent_containers", names)
        object.__setattr__(self, "agent_container", names[0])

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        base_url = _base_url(env.get("BASE_URL", "").strip())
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

        retention = days("RETENTION_DAYS", defaults.retention_days)
        agent_retention = days("AGENT_LOG_RETENTION_DAYS", defaults.agent_log_retention_days)

        settings = cls(
            base_url=base_url,
            policy_path=get("POLICY_PATH", defaults.policy_path),
            agent_containers=_agents(env.get("AGENT_CONTAINER", "")) or defaults.agent_containers,
            docker_host=get("DOCKER_HOST", defaults.docker_host),
            tuning_url=get("TUNING_URL", defaults.tuning_url).rstrip("/"),
            tuning_tenant=get("TUNING_TENANT", defaults.tuning_tenant),
            data_dir=get("DATA_DIR", defaults.data_dir),
            retention_days=retention,
            agent_log_retention_days=agent_retention,
            backup_keep_days=days("BACKUP_KEEP_DAYS", defaults.backup_keep_days, least=0),
            auth_file=get("AUTH_FILE", ""),
            password_login=get("PASSWORD_LOGIN", "1").lower() not in ("0", "false", "no", "off"),
            oidc_issuer=get("OIDC_ISSUER", ""),
            oidc_client_id=get("OIDC_CLIENT_ID", ""),
            oidc_client_secret=_secret(env, "OIDC_CLIENT_SECRET"),
            oidc_label=get("OIDC_LABEL", defaults.oidc_label),
            oidc_users=_split(env.get("OIDC_USERS", "")),
            oidc_groups=_split(env.get("OIDC_GROUPS", "")),
            oidc_username_claim=get("OIDC_USERNAME_CLAIM", defaults.oidc_username_claim),
            oidc_groups_claim=get("OIDC_GROUPS_CLAIM", defaults.oidc_groups_claim),
            oidc_scopes=" ".join(get("OIDC_SCOPES", "").split()),
            admin_allow=_networks("ADMIN_ALLOW", env.get("ADMIN_ALLOW", "")),
            admin_allow_override=_networks("ADMIN_ALLOW_OVERRIDE", env.get("ADMIN_ALLOW_OVERRIDE", "")),
            trusted_proxies=_networks("TRUSTED_PROXIES", env.get("TRUSTED_PROXIES", "")),
            crowdsec_lapi_url=get("CROWDSEC_LAPI_URL", "").rstrip("/"),
            crowdsec_bouncer_key=get("CROWDSEC_BOUNCER_KEY", ""),
            geoip_db=get("GEOIP_DB", ""),
            nginx_log_dir=_dir(get("NGINX_LOG_DIR", "")),
            proxy_conf_dir=_dir(get("PROXY_CONF_DIR", "")),
            proxy_extra_conf_dir=_dir(get("PROXY_EXTRA_CONF_DIR", "")),
            proxy_extra_conf_path=_dir(get("PROXY_EXTRA_CONF_PATH", "") or defaults.proxy_extra_conf_path),
            proxy_access_dir=_dir(get("PROXY_ACCESS_DIR", "")),
            proxy_access_path=_dir(get("PROXY_ACCESS_PATH", "") or defaults.proxy_access_path),
            proxy_cert_dir=_dir(get("PROXY_CERT_DIR", "")),
            proxy_cert_path=_dir(get("PROXY_CERT_PATH", "")),
            proxy_log_dir=_dir(get("PROXY_LOG_DIR", defaults.proxy_log_dir)),
            proxy_access=get("PROXY_ACCESS", ""),
            proxy_sign_in=get("PROXY_SIGN_IN", ""),
            proxy_client_ca=get("PROXY_CLIENT_CA", ""),
            proxy_http3=get("PROXY_HTTP3", "").lower() in ("1", "true", "yes", "on"),
            proxy_template=get("PROXY_TEMPLATE", ""),
            nginx_update_check=get("NGINX_UPDATE_CHECK", "1").lower() not in ("0", "false", "no", "off"),
            update_check=get("UPDATE_CHECK", "1").lower() not in ("0", "false", "no", "off"),
            tz=_zone(get("TZ", defaults.tz)),
        )
        _check_oidc(settings)
        return settings
