import pytest

from openappsec_ui.config import Settings


def test_defaults():
    s = Settings.from_env({"BASE_URL": "https://appsec.example.com"})
    assert s.policy_path == "/ext/appsec/local_policy.yaml" and s.retention_days == 90
    assert s.tuning_url == "http://appsec-tuning-svc" and s.admin_allow == ()
    assert s.agent_container == "openappsec-agent" and s.docker_host == "tcp://socket-proxy:2375"
    assert s.data_dir == "/data" and s.tz == "Europe/Zurich" and s.crowdsec_lapi_url == ""


def test_lists_split():
    s = Settings.from_env({"BASE_URL": "https://a.example.com", "ADMIN_ALLOW": " 192.0.2.1, 2001:db8::/64 "})
    assert s.admin_allow == ("192.0.2.1", "2001:db8::/64")


def test_empty_list_items_dropped():
    s = Settings.from_env({"BASE_URL": "https://a.example.com", "TRUSTED_PROXIES": "203.0.113.1/32,, "})
    assert s.trusted_proxies == ("203.0.113.1/32",)


def test_base_url_required():
    with pytest.raises(ValueError):
        Settings.from_env({})


def test_base_url_trailing_slash_removed():
    assert Settings.from_env({"BASE_URL": "https://a.example.com/"}).base_url == "https://a.example.com"


def test_retention_must_be_int():
    with pytest.raises(ValueError):
        Settings.from_env({"BASE_URL": "https://a.example.com", "RETENTION_DAYS": "x"})


@pytest.mark.parametrize("value", ["-1", "0"])
def test_retention_must_be_positive(value):
    with pytest.raises(ValueError, match="RETENTION_DAYS"):
        Settings.from_env({"BASE_URL": "https://a.example.com", "RETENTION_DAYS": value})


def test_retention_one_day_allowed():
    assert Settings.from_env({"BASE_URL": "https://a.example.com", "RETENTION_DAYS": "1"}).retention_days == 1


def test_auth_file_and_agent_retention_from_env():
    s = Settings.from_env(
        {"BASE_URL": "https://a.example.com", "AUTH_FILE": "/auth/htpasswd", "AGENT_LOG_RETENTION_DAYS": "14"}
    )
    assert s.auth_file == "/auth/htpasswd"
    assert s.agent_log_retention_days == 14


def test_agent_retention_defaults_to_30():
    s = Settings.from_env({"BASE_URL": "https://a.example.com"})
    assert s.agent_log_retention_days == 30
    assert s.auth_file == ""


@pytest.mark.parametrize("value", ["0", "x"])
def test_agent_retention_must_be_positive(value):
    with pytest.raises(ValueError, match="AGENT_LOG_RETENTION_DAYS"):
        Settings.from_env({"BASE_URL": "https://a.example.com", "AGENT_LOG_RETENTION_DAYS": value})


def test_nginx_logs_off_by_default():
    s = Settings.from_env({"BASE_URL": "https://a.example.com"})
    assert s.nginx_log_dir == ""


def test_nginx_log_dir():
    s = Settings.from_env({"BASE_URL": "https://a.example.com", "NGINX_LOG_DIR": " /nginx-logs/ "})
    assert s.nginx_log_dir == "/nginx-logs"


def test_nginx_log_dir_root_is_kept():
    s = Settings.from_env({"BASE_URL": "https://a.example.com", "NGINX_LOG_DIR": "/"})
    assert s.nginx_log_dir == "/"


def test_backup_keep_days():
    from openappsec_ui.config import Settings

    env = {"BASE_URL": "https://appsec.example.com"}
    assert Settings.from_env(env).backup_keep_days == 3
    assert Settings.from_env({**env, "BACKUP_KEEP_DAYS": "0"}).backup_keep_days == 0
    with pytest.raises(ValueError, match="BACKUP_KEEP_DAYS"):
        Settings.from_env({**env, "BACKUP_KEEP_DAYS": "-1"})


@pytest.mark.parametrize("name", ["ADMIN_ALLOW", "ADMIN_ALLOW_OVERRIDE", "TRUSTED_PROXIES"])
def test_invalid_network_entries_stop_the_start(name):
    with pytest.raises(ValueError, match=f"{name} .*192.0.2.300.*nope"):
        Settings.from_env({"BASE_URL": "https://a.example.com", name: "192.0.2.1, 192.0.2.300, nope"})


def test_unknown_time_zone_stops_the_start():
    with pytest.raises(ValueError, match="TZ"):
        Settings.from_env({"BASE_URL": "https://a.example.com", "TZ": "Europe/Nowhere"})
    assert Settings.from_env({"BASE_URL": "https://a.example.com", "TZ": "UTC"}).tz == "UTC"


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        ("https://Appsec.Example.com", "https://appsec.example.com"),
        ("HTTPS://appsec.example.com:443/", "https://appsec.example.com"),
        ("https://appsec.example.com:8443", "https://appsec.example.com:8443"),
        ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443"),
        ("http://127.0.0.1:8090", "http://127.0.0.1:8090"),
        ("http://localhost:80", "http://localhost"),
        ("http://[::1]:8090", "http://[::1]:8090"),
    ],
)
def test_base_url_is_stored_as_browsers_write_an_origin(value, stored):
    assert Settings.from_env({"BASE_URL": value}).base_url == stored


@pytest.mark.parametrize(
    "value",
    [
        "appsec.example.com",
        "appsec.example.com:8443",
        "//appsec.example.com",
        "ftp://appsec.example.com",
        "https://",
        "https://appsec.example.com/ui",
        "https://appsec.example.com/?a=1",
        "https://appsec.example.com?",
        "https://appsec.example.com#top",
        "https://admin@appsec.example.com",
        "https://appsec.example.com:port",
        "https://appsec.example.com:0",
        "https://appsec.example.com:99999",
        "https://[2001:db8::1",
        "https://app sec.example.com",
        "https://bücher.example",
        "http://appsec.example.com",
        "http://192.0.2.1:8090",
    ],
)
def test_a_base_url_nobody_could_sign_in_with_stops_the_start(value):
    with pytest.raises(ValueError, match="BASE_URL"):
        Settings.from_env({"BASE_URL": value})


def test_several_agents():
    def names(value):
        s = Settings.from_env({"BASE_URL": "https://a.example.com", "AGENT_CONTAINER": value})
        assert s.agent_container == s.agent_containers[0]
        return s.agent_containers

    assert names("") == names(" , ") == ("openappsec-agent",)
    assert names("mine") == ("mine",)
    assert names(" openappsec-agent, ,oas-agent,") == ("openappsec-agent", "oas-agent")
    with pytest.raises(ValueError, match="AGENT_CONTAINER.*oas-agent"):
        names("oas-agent,openappsec-agent, oas-agent")
