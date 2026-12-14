# openappsec-ui

Unofficial web UI for **locally managed** [open-appsec](https://www.openappsec.io/) (Docker, without the SaaS portal):

- see security events: what was blocked, or what would have been blocked in detect mode, grouped by host, path, attack type and parameter
- create exceptions in `local_policy.yaml` straight from an event or a group, with a preview of the change, and edit them later
- switch the mode per host (prevent or detect, with or without learning, inactive)
- review the local tuning service's suggestions and decide on them
- see whether the agent has loaded the policy after a change, and restore earlier versions
- check that the agent is running: every line it logs is kept for 30 days on the Agent tab

This project is not affiliated with Check Point Software Technologies or the open-appsec project. "open-appsec" is a trademark of its respective owners.

## How it works

The UI is a single container (Python, FastAPI, SQLite).

- **Events:** it follows the agent container's log output (security events are JSON lines on stdout) through a read-only Docker socket proxy and keeps them in SQLite for `RETENTION_DAYS`. Every other line the agent logs (policy loads, service starts, plain text) is kept for `AGENT_LOG_RETENTION_DAYS`; on the first start after an upgrade the UI reads that far back once.
- **Policy:** it edits `local_policy.yaml` (schema v1beta1) in place. Comments, order and formatting are kept; only the changed lines differ. Before each write it checks that the file has not changed since the page was loaded, saves a backup (the last 30 are kept), validates the result and replaces the file atomically. The agent picks up the change by itself (`autoPolicyLoad`).
- **Tuning:** it talks to the `smartsync-tuning` service over HTTP.
- **CrowdSec (optional):** with a bouncer key it shows whether an event's source address is banned.

How the agent applies exceptions was tested and is described in [docs/agent-behavior.md](docs/agent-behavior.md).

## Requirements

- open-appsec agent with local policy management (`local_policy.yaml` in a directory mounted at `/ext/appsec`), tested with 1.1.38
- the local tuning service (`smartsync-tuning`) for the tuning page; everything else works without it
- a Docker socket proxy that allows reading containers and their logs, for example `lscr.io/linuxserver/socket-proxy` with `CONTAINERS=1`, `ALLOW_LOGS=1`, `INFO=1`, `POST=0`
- a reverse proxy with TLS in front of the UI

## Installation

Add the service to the compose project that runs the agent:

```yaml
services:
  openappsec-ui:
    image: ghcr.io/benerages/openappsec-ui:latest
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    env_file: .env
    volumes:
      - /srv/openappsec/localconfig:/ext/appsec   # the agent's policy directory, writable
      - openappsec-ui-data:/data
    networks: [ui, appsec-backend, docker-api]
    ports:
      - "127.0.0.1:8090:8090"                      # only the local reverse proxy connects

  socket-proxy:
    image: lscr.io/linuxserver/socket-proxy:latest
    read_only: true
    tmpfs: [/run]
    environment: {CONTAINERS: 1, ALLOW_LOGS: 1, INFO: 1, VERSION: 1, PING: 1, EVENTS: 1, POST: 0}
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [docker-api]

volumes:
  openappsec-ui-data:

networks:
  ui: {}                       # needed to publish the port; internal networks cannot
  appsec-backend: {internal: true}
  docker-api: {internal: true}
```

The container runs as UID 10001. It must be able to create files in the policy directory (the new policy is written to a temporary file there and then renamed), for example:

```sh
chown 10001 /srv/openappsec/localconfig
```

Copy [.env.example](.env.example) to `.env` and adjust it.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `BASE_URL` | (required) | Public URL of the UI, e.g. `https://appsec.example.com`. Forms are only accepted from this origin. |
| `ADMIN_ALLOW` | empty | Comma-separated addresses and CIDR networks allowed to use the UI. Seeded into the settings on first start, then managed on the settings page. |
| `ADMIN_ALLOW_OVERRIDE` | empty | If set, replaces the stored list. Use it to regain access. |
| `TRUSTED_PROXIES` | empty | Addresses or networks of reverse proxies whose `X-Real-IP` header is trusted. |
| `POLICY_PATH` | `/ext/appsec/local_policy.yaml` | Policy file. |
| `AGENT_CONTAINER` | `openappsec-agent` | Name of the agent container whose logs are read. |
| `DOCKER_HOST` | `tcp://socket-proxy:2375` | Docker socket proxy. |
| `TUNING_URL` | `http://appsec-tuning-svc` | Tuning service. |
| `TUNING_TENANT` | empty | Sent as `X-Tenant-Id` when set. |
| `DATA_DIR` | `/data` | Database and policy backups. |
| `RETENTION_DAYS` | `90` | How long events are kept, in days (at least 1). |
| `AGENT_LOG_RETENTION_DAYS` | `30` | How long every line the agent logs is kept for the Agent tab, in days (at least 1). |
| `AUTH_FILE` | empty | htpasswd file with bcrypt entries. When set, the UI asks for a user name and password on its own login page. |
| `CROWDSEC_LAPI_URL` | empty | CrowdSec local API, e.g. `http://crowdsec:8080`. |
| `CROWDSEC_BOUNCER_KEY` | empty | Bouncer key for the local API (`cscli bouncers add openappsec-ui`). With an `http://` URL the key is sent unencrypted, so use plain HTTP only on a private Docker network; use `https://` for a LAPI on another host. The key only reads decisions. |
| `TZ` | `Europe/Zurich` | Time zone for displayed times. |

### Login

Create an htpasswd file with bcrypt entries, readable by UID 10001, and mount its directory read-only:

```sh
mkdir -p ./auth
htpasswd -cB ./auth/htpasswd admin
chgrp 10001 ./auth/htpasswd && chmod 640 ./auth/htpasswd
```

```yaml
    volumes:
      - ./auth:/auth:ro
    environment:
      AUTH_FILE: /auth/htpasswd
```

Mount the directory, not the file: many tools save a file by replacing it, and a container with only the file mounted keeps seeing the old version. Passwords longer than 72 bytes are cut to 72 bytes, as `htpasswd` does.

The UI keeps its session key in `DATA_DIR/session.key`. Basic authentication on the reverse proxy is no longer needed with the login page; keep the address restriction there.

### Reverse proxy

The UI takes the client address from `X-Real-IP`, but only when the connection comes from an address in `TRUSTED_PROXIES`. With a published port, that is the gateway of the container's Docker network (`docker network inspect <project>_ui`), not `127.0.0.1`.

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name appsec.example.com;
    # ssl_certificate ...

    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

## Security

- Access is limited to the admin list, checked by the app on every request; requests from other addresses get 403. A change that would remove the address you are using is refused. Restricting the reverse proxy to your admin network as well is recommended.
- With `AUTH_FILE` set, the UI asks for a user name and password on its own login page, which password managers can fill. Users come from an htpasswd file with bcrypt entries; the file is re-read when it changes, and changing a password ends that user's sessions. Sessions last 12 hours. After 5 failed sign-ins within 5 minutes, the client address is locked for 5 minutes. If the file cannot be read or has no bcrypt entry, the UI does not start; if it breaks later, nobody can sign in until it is fixed.
- Every form uses a CSRF token and is accepted only from `BASE_URL`.
- The UI only reads from Docker, through the socket proxy. It never gets the Docker socket itself.
- The tuning service has no authentication of its own. Keep it on an internal network.
- Event data is escaped everywhere it is shown.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

[dev/README.md](dev/README.md) describes a local stack with an agent, NGINX and a test backend to run the UI against.

## License

MIT, see [LICENSE](LICENSE).
