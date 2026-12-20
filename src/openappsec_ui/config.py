"""Runtime configuration from environment variables."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


def _dir(value: str) -> str:
    """A directory without trailing slashes; the root stays "/"."""
    return value.rstrip("/") or ("/" if value else "")


def _split(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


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


def _zone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"TZ is not a known time zone: {value}") from exc
    return value


@dataclass(frozen=True)
class Settings:
    base_url: str
    policy_path: str = "/ext/appsec/local_policy.yaml"
    agent_container: str = "openappsec-agent"
    docker_host: str = "tcp://socket-proxy:2375"
    tuning_url: str = "http://appsec-tuning-svc"
    tuning_tenant: str = ""
    data_dir: str = "/data"
    retention_days: int = 90
    agent_log_retention_days: int = 30
    backup_keep_days: int = 3
    auth_file: str = ""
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
    tz: str = "Europe/Zurich"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        base_url = env.get("BASE_URL", "").strip().rstrip("/")
        if not base_url:
            raise ValueError("BASE_URL is required")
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

        return cls(
            base_url=base_url,
            policy_path=get("POLICY_PATH", defaults.policy_path),
            agent_container=get("AGENT_CONTAINER", defaults.agent_container),
            docker_host=get("DOCKER_HOST", defaults.docker_host),
            tuning_url=get("TUNING_URL", defaults.tuning_url).rstrip("/"),
            tuning_tenant=get("TUNING_TENANT", ""),
            data_dir=get("DATA_DIR", defaults.data_dir),
            retention_days=retention,
            agent_log_retention_days=agent_retention,
            backup_keep_days=days("BACKUP_KEEP_DAYS", defaults.backup_keep_days, least=0),
            auth_file=get("AUTH_FILE", ""),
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
            tz=_zone(get("TZ", defaults.tz)),
        )
