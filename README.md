<p align="center">
  <img src="src/openappsec_ui/web/static/logo.svg" width="72" height="72" alt="">
</p>

<h1 align="center">openappsec-ui</h1>

<p align="center">
  Unofficial web UI for <strong>locally managed</strong> <a href="https://www.openappsec.io/">open-appsec</a> behind nginx: Docker, without the SaaS portal.<br>
  With a complete stack, built from <a href="#our-builds-of-open-appsec">our own forks</a> of all open-appsec components it uses.
</p>

<p align="center">
  <a href="https://github.com/benerages/openappsec-ui/releases/latest"><img src="https://img.shields.io/github/v/release/benerages/openappsec-ui?style=for-the-badge&label=Release&color=8ea4ff&labelColor=221f1d" alt="Latest release"></a>
  <a href="https://github.com/benerages/openappsec-ui/pkgs/container/openappsec-ui"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fghcr-badge.elias.eu.org%2Fapi%2Fbenerages%2Fopenappsec-ui&query=%24.downloadCount&label=Docker%20Pulls&style=for-the-badge&color=5ec8a4&labelColor=221f1d&logo=docker&logoColor=ffffff" alt="Docker pulls"></a>
  <a href="https://chaschnutze.ch/en/openappsec-ui"><img src="https://img.shields.io/badge/Project%20page-chaschnutze.ch-d9c7b4?style=for-the-badge&labelColor=221f1d" alt="Project page"></a>
  <a href="https://buymeacoffee.com/benerages"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdc00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=141212" alt="Buy Me a Coffee"></a>
</p>

<p align="center">
  <img src="docs/images/hero.png" width="860" alt="The overview on a desktop in light colors and on a phone in dark colors">
</p>

## What it does

- **Overview:** what waits for your decision, what was blocked, detected or let through by an exception, requests per hour (from the nginx access logs), the addresses with the most flagged requests and a table per site, for the last 24 hours, 7 days or 30 days.
- **Events:** what was blocked, or what would have been blocked in detect mode, grouped per host by path, attack type and parameter. The open groups are the ones no exception covers yet. The list starts with the last 7 days; one click adds the older ones. Requests that an exception matched although nothing was found in them are left out; a link shows them. Each group shows the source address of its newest event, and with a GeoIP file every address shows its country.
- **Hiding:** an event group or a source address can be hidden from Open as "Bad actor" or "Noise" without touching the policy. The Hidden tab lists them with "Show again". A Bad actor hide ends when a later attack from it was not blocked and not changed by an exception; the group then returns to Open, marked "came back". Noise hides stay until you remove them. Hiding never deletes events.
- **Exceptions:** create one in `local_policy.yaml` next to the event with a short form, or with every field: edit the condition patterns, take a suggested broader rule when similar events appear, preview the change, and edit it later. Events an exception already matches are marked.
- **Trusted addresses:** a list of addresses and networks, such as your own as an admin, whose requests are still inspected and logged but not blocked, for one site or for all (see [Trusted addresses](#trusted-addresses)).
- **Sites:** one list of every site with its mode (prevent or detect, with or without learning, inactive), learning level, access and open events. Add and edit nginx sites (host name, upstream, certificate, access) in a form, edit existing hand-written `.conf` files as text or move them to the form, and edit the access lists the sites use. nginx tests every change in a copy of its configuration before any file is written.
- **Learning:** review the local tuning service's suggestions and decide on them, with an overview of the hosts that have open ones. A decision can be changed later, or undone so that the suggestion is open again.
- **Services:** compare a site with a description of the service behind it, which an AI of your choice writes from the source code (see [Service profiles](#service-profiles)). It shows how much of your traffic the description covers, who uses admin routes and which free-text fields cause events. One such field on one route can be allowed after a review; nothing else changes the policy.
- **Agent:** live status and metrics for the agent container (health check, uptime, restarts, CPU, memory, processes), sibling stack services, policy and tuning service checks, recent log errors/warnings, and every line it logged in the last 30 days. Earlier versions of the policy can be restored.
- **Users:** sign in with your own users. The first one is created on the first start; the Account page changes passwords and user names and adds or removes users. People can also [sign in through OpenID Connect](#sign-in-with-openid-connect), with Authelia, authentik or Keycloak.

It works on phones as well, in light and dark colors, and loads nothing from other servers.

## Our builds of open-appsec

This project began as a UI only. Working with it showed errors in open-appsec itself that a UI cannot fix: exceptions that cover more than they say, settings without effect, decisions that never reach the agent. So the stack in [deploy/](deploy/) now uses our own forks of every open-appsec component it needs:

| Component | Fork | What is different |
|---|---|---|
| Agent | [openappsec-agent](https://github.com/benerages/openappsec-agent) | reads all conditions and values of an exception, sends the block page or response code of your policy, applies `csrf-protection`, `error-disclosure` and `open-redirect`, no longer takes words with letters such as ä or é for commands, and has a memory leak fixed ([more](#the-agent-image)) |
| NGINX with the attachment | [openappsec-attachment](https://github.com/benerages/openappsec-attachment) | the newest stable NGINX, built again by itself when the official image changes, with Brotli and the host name of HTTP/3 requests ([more](#the-nginx-image)) |
| SmartSync (learning) | [openappsec-smartsync](https://github.com/benerages/openappsec-smartsync) | recognizes scanners and leaves them out of the learning, and keeps what sites with few visitors have learned ([more](#the-learning-services)) |
| Storage of SmartSync | [openappsec-smartsync-shared-files](https://github.com/benerages/openappsec-smartsync-shared-files) | keeps the data between two learning windows long enough, and checks paths |
| Tuning service | [openappsec-smartsync-tuning](https://github.com/benerages/openappsec-smartsync-tuning) | writes decisions about parameters so that the agent and SmartSync understand them |

- The READMEs of the forks list every change. The source is public, and GitHub Actions builds and tests each image before it is published; the agent and NGINX are tested with a real attack.
- The images replace open-appsec's own and use the same policy and data, so you can switch an existing installation, and go back. The agent has [one limit](#the-agent-image): `CROWDSEC_ENABLED=true` does not work with it.
- The images are for x64 only, as open-appsec has none for ARM.
- The UI also works with open-appsec's own images.

The forks are as unofficial as the UI. Please report problems with them in the fork, not to open-appsec.

## Screenshots

| Events, with a short form for an exception | The same in dark colors |
| --- | --- |
| <img src="docs/images/events-light.png" alt="Open events and an exception form, light"> | <img src="docs/images/events-dark.png" alt="Open events and an exception form, dark"> |
| **Sites** | **Exceptions** |
| <img src="docs/images/sites.png" alt="All sites with mode, learning level, access and open events"> | <img src="docs/images/exceptions.png" alt="The exceptions of the policy"> |

<p align="center">
  <img src="docs/images/phone-events.png" width="240" alt="Open events on a phone">
  <img src="docs/images/phone-event.png" width="240" alt="One event with the exception form on a phone">
  <img src="docs/images/phone-sites.png" width="240" alt="Sites on a phone">
</p>

All names and addresses in the pictures are examples.

This project is not affiliated with Check Point Software Technologies or the open-appsec project. "open-appsec" is a trademark of its respective owners.

## How it works

The UI is a single container (Python, FastAPI, SQLite).

- **Events:** it follows the agent container's log output (security events are JSON lines on stdout) through a read-only Docker socket proxy and keeps them in SQLite for `RETENTION_DAYS`. Every other line the agent logs (policy loads, service starts, plain text) is kept for `AGENT_LOG_RETENTION_DAYS`; on the first start after an upgrade the UI reads that far back once.
- **Credentials in events:** up to [our image](#the-agent-image) 1.1.38-6, and in open-appsec's own, the agent writes the headers of a request into its event when an exception matches it, also with `http-headers: false`. Before the UI stores a line, it replaces the values of headers and URL parameters that by their name hold a credential (`Cookie`, `Authorization`, `X-CSRF-Token`, `?auth=`), and the user in a URL such as `https://user:password@host`, by `***`. On its first start, version 0.27.1 does the same with everything stored before. Copies in `DATA_DIR/backups` from before the update still hold the old text until they are replaced (`BACKUP_KEEP_DAYS`), and so does Docker's log of the agent. If an attack was found in such a value, the event still shows the sample.
- **Policy:** it edits `local_policy.yaml` (schema v1beta1) in place. Comments, order and formatting are kept; only the changed lines differ. Before each write it checks that the file has not changed since the page was loaded, saves a backup (the last 30 are kept), validates the result and replaces the file atomically. The agent picks up the change by itself (`autoPolicyLoad`). In a policy of another schema (`apiVersion`), the UI changes modes but writes no exceptions.
- **Tuning:** it talks to the `smartsync-tuning` service over HTTP.
- **Traffic (optional):** with `NGINX_LOG_DIR` it reads the nginx access logs and keeps hourly request counts per site and source address for `RETENTION_DAYS`.
- **nginx (optional):** with `PROXY_CONF_DIR` it writes nginx server blocks into a directory of its own, and with two more settings it edits existing sites and access lists; a small script in the nginx container tests and loads every change.
- **CrowdSec (optional):** with a bouncer key it shows whether an event's source address is banned.

How the agent applies exceptions was tested and is described in [docs/agent-behavior.md](docs/agent-behavior.md). In short, an exception has one of four effects:

| Effect | What the agent does with a matching request |
|---|---|
| Skip inspection (`skip`) | does not inspect the parameter named in the exception; the rest of the request is still inspected. Without a parameter condition, nothing in the request is inspected. |
| Allow (`accept`) | lets the whole request through. With a parameter condition this also lets an attack in another parameter through, so the UI suggests Skip when you keep the event's parameter, and marks such Allow exceptions in the list. |
| Stop logging only (`suppressLog`) | no longer logs it; whether it is blocked does not change. |
| Drop (`drop`) | always blocks it, harmless requests too. |

With Allow, Stop logging only and Drop open-appsec's agent checks only two fields of an exception, and two values of a field, and ignores the rest: an Allow for a host, an address and a path lets every path through. [The agent image](#the-agent-image) used here checks them all from 1.1.38-2 on, but the same policy can be read by another agent later. So the UI refuses such exceptions with every agent and marks the ones already in the policy; Skip inspection checks everything. Details are in [docs/agent-behavior.md](docs/agent-behavior.md#only-two-fields-and-two-values).

A Host condition is compared with the `Host` header, which the client writes. For a Drop exception the UI covers every spelling of the name. To be sure that the header names the site NGINX serves, your server blocks should refuse requests with two different names. New sites from the form do; a site written by an earlier version does after you save it again. For sites you moved to the form, your own `PROXY_TEMPLATE` and hand-written files, add the lines in [docs/agent-behavior.md](docs/agent-behavior.md#the-host-name-as-the-client-writes-it).

Several values in one field match if any of them matches; all filled-in fields must match.

### Trusted addresses

Work as an admin can look like an attack. On the Exceptions page, "Trust addresses" takes one or more addresses or networks and a site, or all sites. Each becomes an entry of its own. The agent still inspects and logs what comes from there, but no longer blocks it. The events then count as let through by an exception.

- An entry is an ordinary Allow exception with only a source address in `local_policy.yaml`; for a site without a rule of its own also with the host. There is no second list, and an exception of that form you wrote by hand appears here too.
- The agent uses the default rule's exceptions for a site only while the site's rule has none of its own. So an entry for all sites is attached to the default rule and to every rule that has exceptions. If earlier entries are missing somewhere, the Exceptions page says where and offers "Apply them there too".
- Everyone behind the address gets through. Keep networks small; the UI refuses more than a /16 (IPv4) or /32 (IPv6) unless they are private. Remove an address that no longer belongs to you.
- The agent has to see the real client address. If your sites stand behind a proxy or CDN and NGINX does not restore it, you would trust everyone who comes through that proxy.
- CrowdSec's open-appsec scenarios count detected attacks as well as blocked ones, so CrowdSec can still ban a trusted address. Put it on an allowlist there too (CrowdSec 1.6.8 or later):

  ```sh
  cscli allowlists create trusted -d "Trusted addresses"
  cscli allowlists add trusted 192.0.2.7
  ```

## Requirements

- Docker with Compose v2 on Linux
- a host name for the UI and a TLS certificate for it (the UI sets secure cookies, so it works only over HTTPS)
- for an existing installation: open-appsec with local policy management (`local_policy.yaml` in the directory mounted at `/ext/appsec`), tested with agent 1.1.38 and [the one built here](#the-agent-image); the local tuning service (`smartsync-tuning`) is needed for the learning levels and the Learning tab only

## Installation

[deploy/](deploy/) holds a complete stack: the open-appsec agent with [some fixes](#the-agent-image), the newest stable [NGINX](#the-nginx-image) with open-appsec's attachment and Brotli, the local learning and tuning services, a read-only Docker socket proxy and the UI. Use it for a new installation, or take the two UI services from it for an existing one (see [below](#add-the-ui-to-an-existing-open-appsec-stack)).

| File | Purpose |
|---|---|
| [deploy/compose.yaml](deploy/compose.yaml) | all services |
| [deploy/.env.example](deploy/.env.example) | settings to copy to `.env` |
| [deploy/nginx/nginx.conf](deploy/nginx/nginx.conf) | loads the modules, turns compression on and redirects HTTP to HTTPS |
| [deploy/nginx/conf.d/openappsec-ui.conf](deploy/nginx/conf.d/openappsec-ui.conf) | the UI's server block, and a commented one for an application |
| [deploy/local_policy.yaml.example](deploy/local_policy.yaml.example) | starting policy in detect-learn mode |

### New installation

1. Copy the files to the server and create the directories:

   ```sh
   git clone https://github.com/benerages/openappsec-ui.git
   cp -r openappsec-ui/deploy /opt/openappsec && cd /opt/openappsec
   mkdir -p appsec/localconfig nginx/certs
   cp local_policy.yaml.example appsec/localconfig/local_policy.yaml
   cp .env.example .env
   ```

2. Edit `.env`: `BASE_URL` (the address as typed in the browser), `ADMIN_ALLOW` (your admin addresses or network) and `POSTGRES_PASSWORD`. Use only letters and digits for the password (`openssl rand -hex 32`): Compose replaces `$`, and a tuning service before 1.1.38-2 cannot connect with characters such as `/`, `#`, `?` or `%`. The database takes the password over on its first start only; to change it later, set it in the database too (`docker compose exec appsec-db psql -U postgres`, then `\password`) and run `docker compose up -d` after both, so that the tuning service is recreated with the new one; a restart is not enough.

3. Let the UI (UID 10001) write the policy. It writes a temporary file next to the policy and renames it, so it needs the directory:

   ```sh
   chown -R 10001 appsec/localconfig
   ```

4. Put the certificate into `nginx/certs/<host>/fullchain.pem` and `privkey.pem`, and replace `appsec.example.com` in `nginx/conf.d/openappsec-ui.conf` with your host name.

5. Start:

   ```sh
   docker compose up -d --wait   # returns once every service is running and healthy
   ```

6. Read the first user name and password. The UI creates a user with a random name and password on its first start and prints them once, to its log only:

   ```sh
   docker compose logs openappsec-ui | grep -A4 "first start"
   ```

7. Open `BASE_URL` and sign in. Click your user name at the bottom of the side bar (on a phone under "More") to open the Account page, and change the password, and the user name if you like. The status there shows "Agent connected" once the UI reads the agent's log, and "Policy loaded" after the agent's first policy load.

Then add your applications: a server block per host in `nginx/conf.d/` (an example is in `openappsec-ui.conf`), `docker compose exec appsec-nginx nginx -s reload`, and a rule per host in the policy to give it its own mode and learning statistics. Hosts without a rule use the default rule.

The UI is protected by the WAF as well. While a host is in a prevent mode, the WAF may block a form of the UI that contains code-like text, such as a regular expression in an exception. If that happens, give the UI's host its own rule in `detect-learn` mode. The UI refuses a Drop exception that could also hit its own host (attached to the default rule or the UI's rule without a Host condition that leaves the UI out). If a policy change locks you out anyway, copy the previous version back from the host: the backups are in `DATA_DIR/policy-backups`, the newest last, for example `docker compose cp openappsec-ui:/data/policy-backups/<file> ./local_policy.yaml`, then put that file in place of `local_policy.yaml` in the agent's config directory.

NGINX starts once the agent's attachment is ready, which does not mean the policy is enforced yet: the first requests after an agent start may pass while it warms up (see [docs/agent-behavior.md](docs/agent-behavior.md)). The example policy only detects and learns anyway. If an application must be protected from its first request, keep it unreachable from outside after a start until a test attack is blocked: send one, for example `curl -s -o /dev/null -w '%{http_code}\n' "https://<host>/?q=%3Cscript%3Ealert(1)%3C/script%3E"`, and check both that it gets 403 (the default response) and that the Events page lists it as prevented. A 403 alone may come from the application itself.

### Updating

```sh
# keep the NGINX image that runs now, to be able to go back
docker image tag "$(docker inspect -f '{{.Image}}' "$(docker compose ps -q appsec-nginx)")" ghcr.io/benerages/openappsec-nginx:previous
docker compose pull
docker compose run --rm --no-deps appsec-nginx nginx -t   # does the new NGINX accept your configuration?
docker compose up -d --wait
```

This updates NGINX as well; [The nginx image](#the-nginx-image) says how to go back. Go on with the last command only if the test says "successful"; otherwise set `NGINX_BRANCH=previous` in `.env` first, and NGINX stays as it is.

`OPENAPPSEC_UI_VERSION`, `AGENT_VERSION`, `NGINX_BRANCH`, `SMARTSYNC_VERSION`, `STORAGE_VERSION` and `TUNING_VERSION` in `.env` set the versions; releases of the UI are listed on the [releases page](https://github.com/benerages/openappsec-ui/releases). The UI keeps its database, policy backups and users in the `openappsec-ui-data` volume. NGINX in the example finds the recreated UI container by itself; open `BASE_URL` afterwards to check that you can sign in.

**New versions of the UI:** the menu shows the running version and says when GitHub has a newer release; the Settings page also says when the UI last looked. For this it asks GitHub twice a day for the newest release and sends nothing about your installation. It needs a network with internet access for that, which the networks in `deploy/` do not give it; without one the Settings page says that it could not check. To allow it, add a network that is not `internal` to the service `openappsec-ui` in `compose.yaml` (`networks: [ui, appsec-backend, docker-api, egress]`, and `egress: {}` under `networks:` at the end). `UPDATE_CHECK=0` turns it off. The UI never updates itself.

The database has a schema version. On start the UI brings an older database up to date, step by step, and refuses to start with a database a newer version has written: to go back to an older version, restore a copy of the database from before the update (see [Backups](#backups)). Versions before 0.15 do not check the schema version and work with a database of 0.15.

If the UI edits your nginx sites, update the script in the nginx container too: take `contrib/nginx-reload-watcher.sh` from the same release, replace the old one and restart the nginx container, before you work with the new UI. From 0.11 on the UI needs a script that can test a change; with an older one it refuses every nginx change and says so, and nothing else is affected.

From 0.4 on the UI always asks for a login and keeps its own users. An installation that sets `AUTH_FILE` keeps working as before, with its users managed in that file; to manage them on the Account page instead, see [Users and passwords](#users-and-passwords). An installation without `AUTH_FILE` had no login so far: after the update, read the first user from the log with `docker compose logs openappsec-ui | grep -A4 "first start"`.

### The agent image

`ghcr.io/benerages/openappsec-agent` is built from [a fork](https://github.com/benerages/openappsec-agent) of open-appsec's source, with fixes for errors that affect a local policy; its README lists them. The version is open-appsec's with a number of our own, such as `1.1.38-2`; the [releases](https://github.com/benerages/openappsec-agent/releases) say what changed.

It has no installers for CrowdSec and agent intelligence, which open-appsec ships without source, so `CROWDSEC_ENABLED=true` does not work with it. The UI's own [CrowdSec](#crowdsec) lookup does not need them.

To use open-appsec's own agent instead, set `image: ghcr.io/openappsec/agent:1.1.38` for `appsec-agent`; both read the same policy and data. It works with either version of [the learning services](#the-learning-services), but decisions about parameters then have no effect in the agent.

### The learning services

[SmartSync](https://github.com/benerages/openappsec-smartsync), its [storage](https://github.com/benerages/openappsec-smartsync-shared-files) and the [tuning service](https://github.com/benerages/openappsec-smartsync-tuning) are built from forks of open-appsec's source too. With them, decisions about parameters on the Learning page take effect, sites with few visitors no longer lose part of what was learned, a full disk does not destroy it, logs are not lost when many arrive at once, and scanners do not count as visitors, unless you mark the address or the parameter "Benign". Paths that only scanners ask for, such as `/.env`, are never learned as normal. Their READMEs list all changes. The images replace open-appsec's own without other changes and use the same data; use all three and the agent image together: SmartSync from 1.1.38-4 on, the storage from 1.1.38-3, the tuning service from 1.1.38-2 and the agent from 1.1.38-4.

To switch an existing installation:

1. Look through "Decisions made" on the Learning page and undo what you no longer want with "Reopen".
2. In `compose.yaml`, take the `image` lines of `appsec-agent` and of the three services from [deploy/compose.yaml](deploy/compose.yaml). In `.env`, set `AGENT_VERSION`, `SMARTSYNC_VERSION`, `STORAGE_VERSION` and `TUNING_VERSION` as in [deploy/.env.example](deploy/.env.example), if they are there; `APPSEC_VERSION` is no longer used.
3. Update as described under [Updating](#updating), so that the UI is 0.22.1 or newer as well.
4. Before 0.22.1 the UI saved decisions where the agent does not read them, unless `TUNING_TENANT` was set. They are still listed under "Decisions made", but have no effect: for each one that you want to keep, choose "Reopen" and decide again. With `TUNING_TENANT` set to the tenant of your agent, they are in the right place, and those about parameters start to take effect with the new images.

### The nginx image

`ghcr.io/benerages/openappsec-nginx` is the official NGINX image (Alpine) with open-appsec's module, the attachment, and [Brotli](https://github.com/google/ngx_brotli). The attachment works only with the exact NGINX version it was built for, and open-appsec's own image, `ghcr.io/openappsec/nginx-attachment`, lags behind the official releases and their fixes. So [a fork of the attachment](https://github.com/benerages/openappsec-attachment) looks for a new official image every six hours, builds with it, tests the result with a real attack and publishes it. It also passes the host name of [HTTP/3](#http3) requests to the agent.

`NGINX_BRANCH` in `.env` sets what you get:

| Value | NGINX |
|---|---|
| `latest` (default) | the newest stable version, also when the stable branch changes, for example from 1.30 to 1.32 |
| `1.30` | the newest release of this branch; when it is no longer the stable one, it gets no more updates |
| `1.30.9` | this version, with fixes for Alpine as long as it is the newest |

Your server gets a new image only when you pull it. The UI says when there is a new release, if the UI may reach nginx.org. Pull once a month without one, too: the official image is rebuilt now and then with fixes for Alpine, for example for OpenSSL.

**Update NGINX alone:**

1. Keep the image that runs now under the name `previous`:

   ```sh
   docker image tag "$(docker inspect -f '{{.Image}}' "$(docker compose ps -q appsec-nginx)")" ghcr.io/benerages/openappsec-nginx:previous
   ```

2. Get the new image and test your configuration with it. The running NGINX is not touched:

   ```sh
   docker compose pull appsec-nginx
   docker compose run --rm --no-deps appsec-nginx sh -c 'nginx -v && nginx -t'
   ```

   If the test fails, set `NGINX_BRANCH=previous` in `.env` until you have found the reason. Otherwise any later `docker compose up` would start the new image.

3. Start it. This interrupts the sites for a moment:

   ```sh
   docker compose up -d --wait appsec-nginx
   ```

To go back, set `NGINX_BRANCH=previous` in `.env` and repeat step 3. This name exists on your server only, so `docker compose pull` reports an error for it; set the old value again before you update.

When the first or second number of the version changes, read NGINX's [changes](https://nginx.org/en/CHANGES) for directives that were removed or behave differently, and send a test attack afterwards (the end of [New installation](#new-installation) has one).

<a id="own-dockerfile"></a>
**From the Dockerfile in `deploy/nginx-image`,** which this repository had up to 0.21: take `image` of the `appsec-nginx` service from the new `compose.yaml`, remove its `build` section, set `NGINX_BRANCH=latest` in `.env` and follow the steps above. The paths of the modules stay the same, so your `nginx.conf` works as it is. For the agent, take its `image` line, add `AGENT_VERSION` to `.env` and run `docker compose up -d --wait`. To build the image yourself, for example with mainline or other modules, use the Dockerfile in [the fork](https://github.com/benerages/openappsec-attachment). A Dockerfile that gets `http3-host.patch` from the tag `v0.14.0` of this repository keeps working.

**From `ghcr.io/openappsec/nginx-attachment`:** do the same. For Brotli, add the two `load_module` lines and the `brotli` directives from [deploy/nginx/nginx.conf](deploy/nginx/nginx.conf), and take them out again if you ever return to an image without Brotli: NGINX does not start with them there.

### Add the UI to an existing open-appsec stack

Copy the services `socket-proxy` and `openappsec-ui`, the volume `openappsec-ui-data` and the networks `ui` and `docker-api` from [deploy/compose.yaml](deploy/compose.yaml) into the compose project that runs the agent, and adjust:

- `AGENT_CONTAINER`: the agent's container name, as `docker ps` shows it.
- `TUNING_URL`: `http://<tuning service name>`, on a network the UI shares with it (`appsec-backend` in the example).
- The policy directory: the host directory that the agent mounts at `/ext/appsec`, writable for UID 10001.
- Settings you used before: the service lists its variables in `environment:`, so a value only in `.env` has no effect unless the service passes it. Carry over every variable that differs from the default, in particular `RETENTION_DAYS`, `AGENT_LOG_RETENTION_DAYS` and `TUNING_TENANT`. The UI deletes records older than the retention period on start, so a shorter value loses data for good.
- The data: keep `DATA_DIR` at `/data` and mount the volume or directory that holds your existing data there (`- <your volume>:/data`); the container's root file system is read-only, so no other path is writable. With the wrong volume the UI starts with an empty database and session key and seeds the admin list again; the old data is still there, but out of view. If that happened and you already made changes, stop the UI before you switch the volume back; changes made in between stay in the other volume.
- Before the first start, check the values the service will get with `docker compose config openappsec-ui`: a variable exported in your shell takes precedence over `.env`, and a shorter retention deletes records on start. Take a copy of the data volume first if its history matters to you.
- `ADMIN_ALLOW`: the compose file needs a value. It only seeds an empty admin list on the first start, so with your existing data it changes nothing; put your admin address or network there.
- The login: on its first start the UI creates a user and prints the credentials once to its log (`docker compose logs openappsec-ui | grep -A4 "first start"`). If your old setup used `AUTH_FILE`, either keep it, with the variable and the mount of its directory, or move the file into the data volume as described in [Users and passwords](#users-and-passwords).
- The reverse proxy in a container: attach that service to the `ui` network as well (`networks: [..., ui]`), as `appsec-nginx` is in the example. Without a shared network it cannot reach `openappsec-ui`. `TRUSTED_PROXIES` stays the `ui` subnet.
- The reverse proxy on the host: publish the port instead (`ports: ["127.0.0.1:8090:8090"]`, which needs a non-internal network) and set `TRUSTED_PROXIES` to that network's gateway (`docker network inspect <project>_<network>`), not `127.0.0.1`.
- Basic authentication on the reverse proxy is not needed with the login page and would ask twice; keep an address restriction there if you like.

The reverse proxy must pass the client address in `X-Real-IP`; the UI trusts this header only from `TRUSTED_PROXIES`. In a container, let NGINX ask Docker's DNS at request time, so that it follows the UI to a new address after an update:

Reverse proxy in a container on the `ui` network:

```nginx
resolver 127.0.0.11 valid=10s ipv6=off;
set $openappsec_ui http://openappsec-ui:8090;

location / {
    proxy_pass $openappsec_ui;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

Reverse proxy on the host, with the published port:

```nginx
location / {
    proxy_pass http://127.0.0.1:8090;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
```

In a container, a plain `proxy_pass http://openappsec-ui:8090;` resolves the name only once, when NGINX starts; reload NGINX after every update of the UI then.

### CrowdSec

With `CROWDSEC_LAPI_URL` and `CROWDSEC_BOUNCER_KEY` the event list shows whether a source address is banned. The UI's networks in the example are internal, so it reaches only services in the same project. For a LAPI in another compose project, attach the UI to that project's network (declared as `external: true`); for a LAPI on another host, add a non-internal network to the UI. Keep `docker-api` and `appsec-backend` internal. If the LAPI cannot be reached, the column stays empty.

### Countries

The agent's events carry no country. With `GEOIP_DB` the UI looks up the country of each source address in a local MaxMind DB file and shows it next to the address; no address leaves the host. Any such file with country records works:

- **CrowdSec's GeoLite2 City:** CrowdSec's `geoip-enrich` parser keeps `GeoLite2-City.mmdb` in its data directory (`/var/lib/crowdsec/data` in its container). CrowdSec writes it readable for root only, and the directory also holds CrowdSec's own database, so do not mount that directory into the UI. Copy the file into a directory of its own instead, mount that one read-only at `/geoip`, set `GEOIP_DB=/geoip/GeoLite2-City.mmdb`, and refresh the copy once a day, for example with `/etc/cron.daily/openappsec-ui-geoip`. Make it executable and keep the name without a dot (Debian's `run-parts` skips names with dots, such as `.sh`), and run it once by hand so that the file is there before the UI starts:

  ```sh
  #!/bin/sh
  # copy CrowdSec's GeoLite2 City for the UI when it changed; the copy is renamed into place,
  # so the UI never reads a half-written file
  src=/path/to/crowdsec/data/GeoLite2-City.mmdb
  dir=/path/to/openappsec-ui/geoip
  dst=$dir/GeoLite2-City.mmdb
  cmp -s "$src" "$dst" || { install -d -m 0755 "$dir" && install -m 0644 "$src" "$dst.new" && mv -f "$dst.new" "$dst"; }
  ```
- **DB-IP's [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite):** free and without an account, a new file every month, licensed under CC BY 4.0. Unpack the MMDB file (`gunzip`) into a directory and replace it each month.
- **MaxMind's GeoLite2 Country:** free with a MaxMind account; `geoipupdate` keeps it current.

Mount a directory, not the file itself: a file mounted on its own stays the version from the container's start when it is replaced. The UI (UID 10001) must be able to read the file and enter its directory, for example with mode 0644 for the file and 0755 for the directory. It reads the file into memory and checks once a minute whether it changed; a file that cannot be read leaves the last good one in use. The UI holds the file in memory, twice for a moment while it reads a new version: GeoLite2 City is about 50 MB, so give a container with a memory limit about 128 MB more; a country-only file is much smaller. The settings page shows the file in use, the day it was built and the credit its licence asks for.

### Traffic on the overview

The agent does not count requests, so the overview takes them from the nginx access logs. Write one log per site, named `<site>.access.log`, in the default `combined` format:

```nginx
server {
    server_name app.example.com;
    access_log /var/log/nginx/app.example.com.access.log;   # combined is the default format
    ...
}
```

Mount the log directory read-only into the UI and point `NGINX_LOG_DIR` at it:

```yaml
    environment:
      NGINX_LOG_DIR: /nginx-logs
    volumes:
      - /path/to/nginx/logs:/nginx-logs:ro
```

The UI must be able to read the files (UID 10001). Give it a group that may read the logs with `group_add` (for example the group nginx writes them with, often `adm`), rather than making the logs readable for every user on the host: they contain source addresses and request lines. It reads new lines every 15 seconds and remembers its position and the first bytes of each file, so a restart neither loses nor repeats lines as long as the files stay in place. A file that is replaced or truncated (log rotation, also `copytruncate`) is read again from its start; lines written to the old file after the last read are not counted, and rotated files (`.1`, `.gz`) are not read. If a file cannot be read (for example after a rotation that creates it without read access for the UI), the overview says so. Other files in the directory, such as `access.log` or error logs, are ignored. On the first start the UI reads each file once from the beginning and counts the lines of the last `RETENTION_DAYS`.

The overview does not mark periods it could not read: requests in a log that was unreadable and then rotated away are missing from the counts without a note once the new file can be read.

The counts are per site, hour and source address. Going back to a version before 0.6 keeps them in the database without purging them after `RETENTION_DAYS`. To remove them in that case, together with the read positions (so a later update counts the logs again from their start, as on a first start), run this against the running UI:

```sh
docker compose exec -T openappsec-ui python - <<'EOF'
import os, pathlib, sqlite3
db = pathlib.Path(os.environ.get("DATA_DIR", "/data"), "openappsec-ui.db").resolve()
print(db)
# mode=rw: fail instead of creating an empty database; both changes in one transaction
c = sqlite3.connect(db.as_uri() + "?mode=rw", uri=True, isolation_level=None)
c.execute("BEGIN IMMEDIATE")
c.execute("DROP TABLE IF EXISTS traffic")
c.execute("DELETE FROM state WHERE key LIKE 'accesslog:%' OR key = 'traffic_status'")
c.execute("COMMIT")
EOF
```

It uses the database in the UI's `DATA_DIR` and prints its path. Either both the counts and the read positions are removed, or neither.

The site of a request is the name of its log file; for events it is the requested host name, or the rule when the event has none. Events count as "let through by exception" when the agent overrode its verdict because of an exception (`waapOverride` Accept or Ignore), as "blocked" when it prevented the request, and as "detected only" otherwise.

### Service profiles

Sites, tab Services. The UI compares a site with a description of its service. That shows what is unusual, and lets you allow single free-text fields that cause false alarms. It never writes to nginx, and to the policy only when you press "Allow" for a field.

1. Enter the site, the repositories on GitHub and the version you run. The site is the name of its access log (`<site>.access.log`, see [Traffic on the overview](#traffic-on-the-overview)); without `NGINX_LOG_DIR` there is no comparison.
2. Give the prompt to an AI that can read the repository, best a coding assistant with a local copy. The prompt holds what you entered and nothing else about your installation. The UI itself contacts neither GitHub nor an AI.
3. Upload the answer, a JSON file. For a large service it is around 400 KB, so the nginx site of this UI may need `client_max_body_size` above its default of 1 MB for larger ones.

The answer describes routes, methods, fields and uploads. It cannot hold rules, patterns or configuration: with any unknown key or unexpected character the whole answer is refused. Entries without evidence are left out, and fields whose name looks like a password, a search, a file, an address or a command are never treated as free text.

Each service gets a verdict, because the share of known paths alone misleads: a route such as `/{path*}` knows them all. Routes without any fixed part therefore do not count.

| Verdict | Meaning |
|---|---|
| Recommended | At least 10 of its routes are in use (all of them if it has fewer), and something was sent to a route with a free-text field. |
| Not enough traffic yet | Nothing speaks against it, but one of the two is missing. Use the service and compare again. |
| No benefit | The service has no free-text fields in forms or its API. Harmless input rarely looks like an attack there. |
| Not recommended | It was made from another repository or version, has no route with a fixed part, knows less than 80 % of the paths in use, or the service accepts methods on several routes that the profile excludes (`HEAD` and `OPTIONS` aside). |

**Allowing a free-text field.** Code, Markdown or a long description can look like an attack. The table "Free-text fields with events" shows where that happened. "Review" shows the events, their sources, the paths and the change to the policy. "Allow" writes one exception with the action `skip` for this field, on this route, of this site. Things to know:

- The agent does not inspect the field there any more, so an attack in it is not detected. This holds for every method and for a field of the same name in the address. Allow it only if all events shown are harmless and you trust the people who can write to that route.
- It needs [the agent image](#the-agent-image) from version 1.1.38-6 on. Earlier agents, and open-appsec's own, learn from a field although an exception skips it, and they learn by the name of the field: the same field would slowly lose its protection on the whole site.
- There is no offer for admin routes, for routes without a fixed part, for patterns that could also reach an admin route, with a verdict of "Not recommended", or if it is not clear which rule of the policy decides for the site. The page says why. An exception made from an event is still possible then.
- Paths that can be read in more than one way, such as those with an encoded slash or `..`, stay protected.
- Undo "Benign" on the Learning page if the field is marked so: that teaches the agent the field for the whole site. The review page warns about it.
- The page lists the exceptions made this way, and says so when a newer profile no longer has the field.

The report reads at most the newest 32 MB or 300,000 lines of the access logs, also rotated ones, and the stored events of the site. An AI can miss or invent routes, so read the report as a hint: a profile that knows few of the paths in use does not describe your service well. Reports hold addresses and paths, and are removed after `RETENTION_DAYS`.

### nginx

The Sites page edits two things in nginx: the sites themselves, and, on its tab "Access lists", the lists of addresses they use. A host added in the form is one file, `<host>.conf`, in a directory that belongs to the UI, beside `00-openappsec-ui.conf` with the websocket `map`. Existing files and access lists are only touched if you mount their directories and change them in the UI.

The UI does not reload nginx itself: `contrib/nginx-reload-watcher.sh` runs in the nginx container and does two things for every change:

1. **Test first.** It copies the whole configuration, as nginx reads it from `nginx.conf` on, into a temporary directory, puts the change in and runs `nginx -t` on the copy. It refuses a change that does not pass, one that gives two server blocks the same host name, and one to a file nginx does not load. No file nginx reads has been touched until then, so a restart of nginx at that moment finds only the old, working files.
2. **Then load.** Only after that the UI writes the files. The watcher runs `nginx -t` again, reloads, and checks that nginx replaced its worker processes the way it does when it loads a configuration. If nginx does not load the change, or no answer comes within 45 seconds, the UI puts the previous files back, has nginx reload them and shows nginx's message. The same happens with a change cut off by a crash of the UI, at its next start; give both containers a restart policy. Until the watcher confirms that reload, the UI keeps trying, says so on the page and makes no other change. Files that someone else changed in the meantime are left as they are.

The files are compared once more before they are written: a file that someone else edited during the test is left as it is, and the change is refused.

"Test only" in the forms runs the first step and stops. The test finds what `nginx -t` finds: wrong directives and addresses, missing files and certificates, upstream names that do not resolve. It cannot know whether an upstream answers or whether a rule does what you meant. Warnings from nginx are shown after saving. An edit or removal based on an outdated page is refused. Connections that are already open, such as websockets, stay with the old worker processes until they are closed, as after every nginx reload; `worker_shutdown_timeout` limits how long.

An include with `..` in its path, or with a pattern for hidden files such as `.*`, cannot be tested safely, so every change is refused while your configuration has one; write the full path instead. `nginx.conf` itself and files included outside of its `http` and `stream` blocks cannot be changed through the UI at all: a configuration could load modules there. The copy is made in `/tmp` of the nginx container and removed after the test. If that is not writable there, set `WATCH_TMP` in its environment to a directory that is. The copy holds your configuration files for that moment, readable for root only; certificates and keys are linked, not copied. Log files keep their real paths, and `nginx -t` opens them: a test of a site with a new log file may leave that file behind, empty.

A configuration can pass the test and still fail to load, for example because another process holds a port; nginx then keeps running the old one and writes the reason to its error log. The watcher waits 15 seconds for the new worker processes (`WATCH_RELOAD_TIMEOUT` in its environment; keep it well below the 45 seconds of the UI) and otherwise reports the change as not loaded, so it is undone. It looks for them in `/proc`, so it has to run in the nginx container.

**Going back to an older version:** an older UI may not know about a change that nginx has not confirmed yet, and would leave it in the directory. Stop the UI, so that nothing new is saved, and look for the record of such a change:

```sh
docker compose stop openappsec-ui
docker compose run --rm --no-deps openappsec-ui sh -c 'd="${DATA_DIR:-/data}"; ls "$d" || exit 1; for p in "$d/proxy-pending.json" "$d"/proxy-pending.invalid*.json; do [ -e "$p" ] && exit 1; done; echo "nothing pending"'
```

If it does not print `nothing pending`, check whether a `proxy-pending.invalid*.json` record exists (a rollback whose directory was no longer configured) and inspect/resolve your nginx files first; for `proxy-pending.json`, start the same version again, wait until the Sites page shows no unfinished change, and repeat. If the older version is already running, start the newer one once more and do the same. Finished hosts are plain nginx files and keep working without the UI. Versions before 0.11 write changes without the test in a copy, and they do not know hosts that were moved to the form: do not edit those there. Access lists that follow the admin list stop following it and keep the addresses they have. So check before you stop the UI that the Settings page does not call a list "not up to date", and change the lists by hand afterwards.

**Existing sites:** a server block for an exact host name takes precedence over one with a wildcard or a regular expression. If such a block of yours serves `app.example.com` today, a proxy host of that name takes over its traffic, with the upstream and the access rule chosen in the form. nginx does not warn about this; it only reports two blocks with the same name. The other way round, removing a proxy host removes only its block: if such a block (or nginx's default server) matches the name, it answers again, with its own upstream and access rule. To take a name offline, also check those blocks and the DNS entry.

**Names without a site:** if no server block on a port is marked `default_server`, nginx sends requests for unknown names to the first block it reads, which can be a proxy host. Its upstream and access rule then apply to them. Define the default yourself if you have none on ports 80 and 443, for IPv4 and IPv6, for example:

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    ssl_reject_handshake on;  # nginx 1.19.4 or later
    return 444;
}
```

**HTTPS upstreams:** nginx does not verify the certificate of an `https://` upstream unless told to, so the connection is encrypted, but the other side is not authenticated. If the way to the upstream is not trusted, set `proxy_ssl_verify on;` and `proxy_ssl_trusted_certificate` (and `proxy_ssl_name` if needed) in the `http` block or in your own template.

**New nginx versions:** the menu, this page and the Settings page show which nginx runs and whether it is the newest stable version. This page also says when nginx.org has a newer release of the same branch (1.30.x), or that the stable branch has moved on (1.30 to 1.32; for mainline, 1.31 to 1.33), after which the old branch normally gets no more fixes. For this the UI reads nginx.org's public download page twice a day; it sends nothing about your installation. It needs a network with internet access for that, which the networks in `deploy/` do not give it; without one the page says that it could not check. `NGINX_UPDATE_CHECK=0` turns it off. Builds of a distribution, such as `nginx/1.24.0 (Ubuntu)`, are not compared, because they get fixes without a new number. The UI never updates nginx itself: open-appsec's module must be built for exactly the version you run, otherwise nginx does not start. [The nginx image](#the-nginx-image) describes the update.

**Who you trust with this:** nginx includes every `*.conf` file in the directory, so whoever can write there can configure nginx, for all sites and not only for the hosts listed in the UI, and can also answer in the watcher's place. Give only the UI write access, and turn the feature on only if you accept that a compromised UI could change nginx's configuration. The checks in the form protect against mistakes and against values that add directives, not against someone who can write files there.

1. Create the directory on the host, writable for the UI (UID 10001):

   ```sh
   mkdir -p /path/to/nginx/openappsec-ui && chown 10001 /path/to/nginx/openappsec-ui
   ```

   The watcher writes its answers there too. If your nginx container runs with `cap_drop: ALL`, its root user may not write to a directory of another user, so share the directory through the group instead: `chown 10001:0 /path/to/nginx/openappsec-ui && chmod 2775 /path/to/nginx/openappsec-ui`.

2. nginx: mount the directory and the watcher, include the directory in the `http` block, and start the watcher next to nginx:

   ```yaml
     nginx:
       volumes:
         - /path/to/nginx/openappsec-ui:/etc/nginx/openappsec-ui
         - /path/to/openappsec-ui/contrib/nginx-reload-watcher.sh:/usr/local/bin/nginx-reload-watcher.sh:ro
       command: ["/bin/sh", "-c", "sh /usr/local/bin/nginx-reload-watcher.sh /etc/nginx/openappsec-ui & exec nginx -g 'daemon off;'"]
   ```

   If your image starts nginx through its own entrypoint script, start the watcher there instead, in the background before nginx. The watcher neither reads nor writes through links in the directory, so it cannot be used to overwrite files elsewhere in the container; apart from the directory it writes only the temporary copy for the test.

   ```nginx
   http {
       ...
       include /etc/nginx/openappsec-ui/*.conf;
   }
   ```

3. The UI: mount the same directory read-write and the certificates read-only (the whole Let's Encrypt directory, because `live/` links into `archive/`):

   ```yaml
     openappsec-ui:
       environment:
         PROXY_CONF_DIR: /proxy-hosts
         PROXY_CERT_DIR: /certs/live
         PROXY_CERT_PATH: /etc/letsencrypt/live   # the same directory as nginx sees it
       volumes:
         - /path/to/nginx/openappsec-ui:/proxy-hosts
         - /path/to/letsencrypt:/certs:ro
   ```

The UI reads only `fullchain.pem` (to list the names a certificate covers) and never opens a private key. The read-only mount alone does not prevent it, though; file permissions do. certbot normally keeps the key files readable for root only (0600) and, on many systems, `live/` and `archive/` closed to other users as well. If the form lists no certificates, let the UI's user enter these two directories (`chmod 0755`), and leave the key files as they are. Then check that the keys are out of its reach, including the older ones in `archive/`. This must print no `READABLE` line:

```sh
docker compose exec openappsec-ui sh -c 'n=0; for f in /certs/live/*/privkey*.pem /certs/archive/*/privkey*.pem; do [ -e "$f" ] || [ -L "$f" ] || continue; n=$((n+1)); cat "$f" >/dev/null 2>&1 && echo "READABLE: $f"; done; echo "$n key files checked"'
```

`0 key files checked` means it found none: the path is different, or the two directories are still closed to the UI's user.

The built-in template writes a plain server block: `listen 443 ssl` with HTTP/2, the certificate, `access_log <PROXY_LOG_DIR>/<host>.access.log combined` (so the overview counts the site), the access rule, the usual proxy headers (`X-Forwarded-For` holds the client address alone, as nginx sees it: a value the client sends is replaced, so an application that reads the first entry cannot be told another address; sites written by earlier versions get this with their next save) and optionally a redirect from HTTP and a request body limit. Access defaults to private networks only (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, loopback and fc00::/7). This relies on nginx seeing the real client address: if clients reach nginx through Docker's userland proxy or another proxy, they all appear as a private address (172.16.0.0/12 includes Docker's networks), so run nginx with host networking or set up `real_ip`. The built-in template uses `http2 on;`, which needs nginx 1.25.1 or later. With `PROXY_ACCESS` you offer your own snippets instead, for example `LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin-only.conf`; the first is the default, and "Public" is always offered.

If your server blocks look different (own `listen` snippets, security headers), give the UI your own template with `PROXY_TEMPLATE`: a Jinja2 file (run in a sandbox) with the variables `host`, `upstream`, `cert_path`, `log_dir`, `access` (the access directives), `access_key` (the primary access key), `access_keys` (list of all chosen access keys), `redirect_http`, `websockets`, `max_body`, `custom_location`, `custom_server`, `http3` (true or false), and for the options below `server_options` (directives for the HTTPS `server` block), `location_options` (for `location /`) and `host_header` (the value for `proxy_set_header Host`). If a host uses an option and your template lacks the variable it needs, the form says so and does not save. Keep `proxy_set_header` lines in `location /`, and `add_header`, `proxy_hide_header`, `error_page` and `auth_request_set` in the `server` block: nginx drops those of the `server` block for a `location` that has one of its own, which could turn off an option. The standard fields are checked against strict patterns (`PROXY_CERT_PATH` and `PROXY_LOG_DIR` are taken as you set them); the optional Advanced fields (`custom_location` inside `location /` and `custom_server` inside the HTTPS `server` block) accept raw nginx directives, are checked for balanced braces and quotes, and are validated by `nginx -t` with automatic rollback on failure. Note that the selected Access rule is placed inside `location /` only, so any extra `location` block added via `custom_server` does not inherit it and must declare its own access directives. If you use a custom `PROXY_TEMPLATE`, include `{{ custom_location | indent(8) }}` and `{{ custom_server | indent(4) }}` (guarded with `{% if ... %}`) to enable those fields. New hosts are inspected by open-appsec's default rule; add a rule for them to the policy if they need their own mode.

**Options for a site:** in the form, for new sites and for those [moved there from a file](#moved-sites).

- *HTTP/3*: see [below](#http3).
- *HTTPS only (HSTS)*: for this site for two years (the default for a new site), or with all subdomains and for the browsers' preload list; "Off" leaves it out. Browsers remember it, so turning it off here does not take it back.
- *Show inside other pages* (`X-Frame-Options`) and *Ask search engines not to list this site* (`X-Robots-Tag`). The UI's header replaces one the application sends.
- *Send the host name of the upstream*: for an application that answers only to its own name; it gets the site's name in `X-Forwarded-Host`.
- *No request buffering*, *no response buffering*: for large uploads and live output. open-appsec still inspects request bodies.
- *Sign-in* and *Client certificate*: see below. Until you have set them up, the form shows how.

**Sign-in:** nginx can ask a service about every request (`auth_request`) and send people who are not signed in to its page. Tell the UI which services you run:

```yaml
  openappsec-ui:
    environment:
      PROXY_SIGN_IN: "Authelia=authelia http://authelia:9091; Google=oauth2-proxy http://oauth2-proxy:4180"
```

| Kind | Headers for the application | Needed on the service's side |
|---|---|---|
| `authelia` | `Remote-User`, `-Groups`, `-Name`, `-Email` | `authelia_url` in the session's cookie settings; the portal is a site of its own, without sign-in |
| `tinyauth` | the same, and `Remote-Sub` | its app URL as a site of its own, without sign-in |
| `authentik` | `X-authentik-username`, `-groups`, `-entitlements`, `-email`, `-name`, `-uid` | a proxy provider in forward auth mode for a single application, with the site's URL |
| `oauth2-proxy` | `X-Forwarded-User`, `-Email`, `-Groups`, `-Preferred-Username` (`X-Auth-Request-*` from the client is removed) | `--reverse-proxy=true` and `--set-xauthrequest=true`; for large tokens a Redis session store |

- The address is the one nginx reaches. Like an upstream, its name must resolve when nginx starts.
- The sign-in holds for the whole site, also for `location` blocks added under Advanced, unless one says `auth_request off;`. If the service does not answer, nobody gets in.
- The form does not accept a sign-in for a site that has an `auth_request` of its own for all pages, nor, with authentik or oauth2-proxy, one that asks for a password with `auth_basic`.
- Access counts as well: a client must be on the access list *and* signed in. With `satisfy any;` in the custom directives for `location /`, one of the two is enough there, for example no sign-in from your own network. That needs a list that denies everyone else: a list that ends with `allow all;` would let everybody in, so the form refuses it. For the same reason, the UI does not let you empty a blocklist that such a site uses. The service's pages are then open to everybody, so that others can sign in; `satisfy any;` in a `location` block of your own does not open them.
- The headers with the user's name replace what the client sends, in `location /` and in your own `location` blocks without `proxy_set_header`. A block that has such a line gets none of them from the server block (nginx works that way), and a client could then send `Remote-User` itself. Copy the lines from the preview into such a block. Nobody should be able to reach the application directly.
- The same goes for `add_header`, `proxy_hide_header`, `error_page` and `auth_request_set`: one line of its own in a `location` block, and nginx takes none of that kind from the server block. For the custom directives in `location /` the UI repeats them, for your own blocks it does not.
- After the sign-in with authentik or oauth2-proxy, the part of the address after the first `&` is lost: nginx cannot encode it for them.
- open-appsec inspects requests before and after the sign-in, and those to the service's pages.
- Authelia, tinyauth and oauth2-proxy were tested with the real services, authentik only with a stand-in.

**Client certificates:** `PROXY_CLIENT_CA: "Staff=/etc/nginx/ca/staff.pem"` names one or more certificate authorities (the path as nginx sees it). A site can then ask for a certificate from one of them; without one, nginx answers 400. The application gets the result in `X-SSL-Client-Verify` (`SUCCESS` or `NONE`) and `X-SSL-Client-S-DN`. The form refuses to ask for one if the same server block also listens without TLS, because nothing is checked there. With *Also let requests without a client certificate through*, it has to check the first of them itself. What is said above about the user's headers in your own `location` blocks, and about direct access to the application, goes for these two as well. Use nginx 1.26.3, 1.27.4 or later for this: older ones could accept a certificate on a second site that was checked for the first ([CVE-2025-23419](https://nginx.org/en/security_advisories.html)).

<a id="http3"></a>
**HTTP/3** uses UDP instead of TCP, which helps on poor connections. Browsers open a site over HTTP/2 first, read in the `Alt-Svc` header that it offers HTTP/3, and change over by themselves. To set it up:

1. Use [the NGINX image](#the-nginx-image) from `deploy/compose.yaml`. open-appsec's own attachment does not see the host name over HTTP/3. Attacks are still blocked, but exceptions with a host name do not apply, also those with the action Drop. The image has a fix for that, see [docs/agent-behavior.md](docs/agent-behavior.md#http3).
2. Let UDP port 443 through, in the firewall and from Docker to nginx (`"443:443/udp"` under `ports`; not needed with host networking).
3. Add a server block for unknown names that also opens the UDP port, or the two `quic` lines to the one you have. `reuseport` must be there exactly once per address; without it, connections fail if nginx has more than one worker process.

   ```nginx
   server {
       listen 443 ssl default_server;
       listen [::]:443 ssl default_server;
       listen 443 quic reuseport default_server;
       listen [::]:443 quic reuseport default_server;
       ssl_reject_handshake on;
       return 400;
   }
   ```

4. Set `PROXY_HTTP3: "1"` for the UI and recreate its container. The form then offers HTTP/3 for every site.

Notes:
- The UI cannot check steps 1 to 3. nginx's test shows only some mistakes, such as a second `reuseport`.
- A reload of nginx can stop uploads that run over HTTP/3, and the UI reloads nginx with every change of a site or access list. Over HTTP/2 they go on. Leave HTTP/3 off for sites with large uploads from a browser.
- For a moved site, the UI adds a `quic` listener next to each of its `listen` directives with `ssl`. Over HTTP/3, `$http_host` can be empty. If the site answers by it (`if`), or reads it and also passes it on (`proxy_set_header Host`), the form refuses and says what to use instead. It does not see comparisons outside of the site, such as a `map`, or in files it cannot read.
- With your own `PROXY_TEMPLATE`, `server_options` then also has `listen 443 quic;`, `listen [::]:443 quic;` and the `Alt-Svc` header for port 443. If your template listens elsewhere or has `quic` lines of its own, leave the choice off in the form.
- Turned off again, browsers that remember the offer (one day) try HTTP/3 once more and then go on over HTTP/2.

The UI serializes its changes within its process; run it with one worker (as the image does).

To also see and edit existing hand-written `.conf` files (for example in nginx's `conf.d/`), mount that directory into **both** nginx (included in `http { ... }`, so `nginx -t` actually tests every edit) and the UI, and set `PROXY_EXTRA_CONF_DIR` (explicit opt-in; without it, the UI continues to touch only files it created):

```yaml
  nginx:
    volumes:
      - /path/to/nginx/conf.d:/etc/nginx/conf.d:ro   # included in nginx.conf (`include /etc/nginx/conf.d/*.conf;`)
  openappsec-ui:
    environment:
      PROXY_EXTRA_CONF_DIR: /nginx-conf-d
    volumes:
      - /path/to/nginx/conf.d:/nginx-conf-d    # :ro for view-only, or writable for UID 10001 to edit
```

Existing files are edited as text, with their comments. Notes:
- If nginx sees the directory somewhere else than `/etc/nginx/conf.d`, set `PROXY_EXTRA_CONF_PATH` to that path. If it is wrong, the test says that nginx does not load the file, and nothing is written.
- Editing requires UID 10001 to have write access to both the directory and the file; saved files are replaced atomically (becoming owned by UID 10001, keeping the file mode, with Unix LF line endings).
- Symlinks in `PROXY_EXTRA_CONF_DIR` (such as a `sites-enabled` layout) are listed as read-only (`symlink`) and never read or overwritten.
- Files serving the UI's own host or defining `default_server` cannot be removed from the UI, and edits that remove the UI's host are refused.
- The Access column names an access list only when the file includes exactly that one, in `location /` or for the whole server block, and has no other access rules. It says *Public* only when the file has no access rules and includes no file the UI cannot read (only files in `PROXY_ACCESS_DIR` are read). Anything else is *Own rules*: check the file.

<a id="moved-sites"></a>
**Moving a site to the form:** "Move to form" shows the existing file and the new one side by side. The new file has exactly the same directives in the same blocks. The form then holds the host name, upstream, certificate, access list, body limit and buffering; everything else (listeners, headers, log files, further locations, includes the UI does not know) stays as it was written, in the fields for custom directives, and `PROXY_TEMPLATE` is not used for such a host. The UI moves one site at a time, and only when you confirm it. It refuses, and says why, if the form cannot hold a file: more than one server block or host name, a default server, a certificate outside `PROXY_CERT_PATH`, or access rules that are not one of the access lists. nginx answers a name it does not know with the first server block it loads, unless one is marked `default_server`; moving a file can change which one is first, so the page warns if it does not see such a mark for every address and port of the site.

A moved site then has the options of the form as well. Where its file or an included one already sets something, such as HSTS, the form shows it as "As written".

- What you choose takes the place of the same directive in the site's own text. nginx would otherwise refuse some of them, and send others twice.
- If the directive stands in an included file (say `security-headers.conf`), the UI copies the other lines of that file into the site and takes out the `include`. Later changes to the file no longer reach this site. The file itself and other sites stay as they are.
- For that, the UI must be able to read the included files: it reads single files in `PROXY_ACCESS_DIR`. If a site includes others, it keeps working, but the form does not save an option for it and names the file.
- If you turn "Send the host name of the upstream" off again, the UI writes `proxy_set_header Host $host;`, whatever the file said before.
- The redirect from HTTP and websockets stay where the file has them.

**Access lists:** these are files that hold nothing but `allow` and `deny` lines, for a site to `include` in `location /`. To see and edit them, mount their directory into the UI as well:

```yaml
  nginx:
    volumes:
      - /path/to/nginx/snippets:/etc/nginx/snippets:ro
  openappsec-ui:
    environment:
      PROXY_ACCESS_DIR: /nginx-snippets
      PROXY_ACCESS_PATH: /etc/nginx/snippets   # the same directory as nginx sees it (this is the default)
    volumes:
      - /path/to/nginx/snippets:/nginx-snippets   # writable for UID 10001 to edit
```

- The page shows each list with its addresses, notes and the sites that use it. A change counts for all of these sites. A list that is used cannot be removed until it is removed from those sites first. Other files in the directory are not listed and not changed.
- Saving writes the file anew: the comments above the first rule become its description, a comment beside or above a rule becomes its note.
- Every list can be picked under Access in the form, besides those from `PROXY_ACCESS`. A site can also combine more than one access list: allowlists combine as a union, while blocklists and explicit `deny` entries take precedence and subtract from the allowed addresses (blocklists with `allow` exceptions cannot be combined). Combined rules are written directly into the site's file and refreshed atomically whenever any of those lists is edited in the UI; editing a list file directly on the host outside the UI does not update combined sites until saved in the UI.
- A list that allows everyone else is written without `allow all;`: nginx allows whoever no rule names, and that line would switch off all rules after it. Lists saved before 0.19.1 have it until you save them again.
- A change that would deny your own address is refused if the site of the UI uses the list. If the UI does not see that, because its site is configured somewhere else, it asks before it saves a list that stops allowing you. It also asks if you give the host of the UI another access list whose rules it cannot read.
- A list can follow the admin list on the Settings page: it then allows the same addresses, denies everyone else, and changes with it. While a list does not have the newest addresses yet, this page and the Settings page say so; if nginx does not take the change over, the UI tries again every minute. An empty admin list is not taken over, it would deny everyone.

Whoever can sign in to the UI can change these files, and with them who reaches your sites.

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `BASE_URL` | (required) | Public address of the UI, e.g. `https://appsec.example.com`: scheme and host, a port if it is not the usual one, and no path. Forms are only accepted from this origin. Another value stops the start, also `http://` for anything but the computer itself, because browsers keep the UI's cookies only over HTTPS. |
| `ADMIN_ALLOW` | empty | Comma-separated addresses and CIDR networks allowed to use the UI. Taken over into the settings as long as the list there is empty, so on the first start; then managed on the settings page. An entry that is not an address or network stops the start, as in `ADMIN_ALLOW_OVERRIDE` and `TRUSTED_PROXIES`. |
| `ADMIN_ALLOW_OVERRIDE` | empty | If set, replaces the stored list for the UI. Use it to regain access. nginx access lists that follow the admin list keep following the stored list. |
| `TRUSTED_PROXIES` | empty | Addresses or networks of reverse proxies whose `X-Real-IP` header is trusted. |
| `POLICY_PATH` | `/ext/appsec/local_policy.yaml` | Policy file. |
| `AGENT_CONTAINER` | `openappsec-agent` | Name of the agent container whose logs are read. |
| `DOCKER_HOST` | `tcp://socket-proxy:2375` | Docker socket proxy. |
| `TUNING_URL` | `http://appsec-tuning-svc` | Tuning service. |
| `TUNING_TENANT` | `d62213d2-7dda-4b14-9003-b0a407809f91` | Sent as `X-Tenant-Id`. The default is the tenant of agents with local management. Only if `Tenant ID` in `/etc/cp/conf/agent_details.json` of your agent is another one, set that; otherwise decisions do not reach the agent. |
| `DATA_DIR` | `/data` | Database, its daily copies (`backups`), policy backups, session key and the built-in users (`htpasswd`). |
| `RETENTION_DAYS` | `90` | How long events are kept, in days (at least 1). |
| `AGENT_LOG_RETENTION_DAYS` | `30` | How long every line the agent logs is kept for the Agent page, in days (at least 1). |
| `BACKUP_KEEP_DAYS` | `3` | How many daily copies of the database and the built-in users are kept in `DATA_DIR/backups`, see [Backups](#backups). `0` turns them off. |
| `AUTH_FILE` | empty | htpasswd file with bcrypt entries, managed outside the UI. When set, the UI takes its users from there and the Account page cannot change them. When empty, the UI keeps its users in `DATA_DIR/htpasswd`. |
| `PASSWORD_LOGIN` | `1` | `0` turns the sign-in with a password of this UI off. Needs `OIDC_ISSUER`. |
| `OIDC_ISSUER` | empty | Address of the OpenID Connect provider, see [Sign-in with OpenID Connect](#sign-in-with-openid-connect). Empty: no such sign-in. |
| `OIDC_CLIENT_ID` | empty | Client ID of this UI at the provider. |
| `OIDC_CLIENT_SECRET` | empty | Client secret. `OIDC_CLIENT_SECRET_FILE` names a file with it instead, for example a Docker secret. |
| `OIDC_GROUPS` | empty | Comma-separated groups whose members may use the UI. This or `OIDC_USERS` is required. |
| `OIDC_USERS` | empty | Comma-separated user names that may use the UI. `*` lets in everybody the provider lets through. |
| `OIDC_LABEL` | `single sign-on` | Name of the provider on the sign-in button. |
| `OIDC_USERNAME_CLAIM` | `preferred_username` | Claim with the user name. `email` counts only if the provider says that the address is verified. |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim with the groups. |
| `OIDC_SCOPES` | empty | Scopes to ask for, separated by spaces. Empty: `openid profile`, `groups` if the provider offers it, and `email` if that is the user name claim. |
| `CROWDSEC_LAPI_URL` | empty | CrowdSec local API, e.g. `http://crowdsec:8080`. |
| `CROWDSEC_BOUNCER_KEY` | empty | Bouncer key for the local API (`cscli bouncers add openappsec-ui`). With an `http://` URL the key is sent unencrypted, so use plain HTTP only on a private Docker network; use `https://` for a LAPI on another host. The key only reads decisions. |
| `GEOIP_DB` | empty | MaxMind DB file for the country of source addresses, such as GeoLite2 Country or City or DB-IP's IP to Country Lite, see [Countries](#countries). Empty: no countries. |
| `NGINX_LOG_DIR` | empty | Directory with the nginx access logs (`<site>.access.log`, combined format) for the request counts on the overview. Empty: the overview shows attacks only. |
| `PROXY_CONF_DIR` | empty | Directory the UI writes its hosts into (read-write mount, included by nginx). Empty: the Sites page shows the rules of the policy only and explains the setup. |
| `PROXY_EXTRA_CONF_DIR` | empty | Optional second directory of existing hand-written nginx `.conf` files (for example `conf.d`) to view and, when writable for UID 10001, edit and reload via the watcher. |
| `PROXY_EXTRA_CONF_PATH` | `/etc/nginx/conf.d` | The same directory as nginx sees it. |
| `PROXY_ACCESS_DIR` | empty | Optional directory with access lists (files with only `allow` and `deny` lines) to view and, when writable for UID 10001, edit. |
| `PROXY_ACCESS_PATH` | `/etc/nginx/snippets` | The same directory as nginx sees it, used in `include`. |
| `PROXY_CERT_DIR` | empty | Directory with one subdirectory per certificate holding `fullchain.pem` (certbot's `live/`), as the UI sees it. |
| `PROXY_CERT_PATH` | `PROXY_CERT_DIR` | The same directory as nginx sees it, used in `ssl_certificate`. |
| `PROXY_LOG_DIR` | `/var/log/nginx` | nginx's log directory, used in `access_log`. |
| `PROXY_ACCESS` | empty | Access choices as `Label=/path/to/snippet.conf; ...`. Empty: private networks only, or public. |
| `PROXY_SIGN_IN` | empty | Sign-in services as `Label=kind http://address:port; ...`, kind one of `authelia`, `authentik`, `oauth2-proxy`, `tinyauth`. |
| `PROXY_HTTP3` | empty | `1` offers HTTP/3 in the form, once nginx is [set up](#http3) for it. |
| `PROXY_CLIENT_CA` | empty | Authorities for client certificates as `Label=/path/to/ca.pem; ...`, as nginx sees the files. |
| `PROXY_TEMPLATE` | empty | Jinja2 template for the server blocks instead of the built-in one. |
| `UPDATE_CHECK` | `1` | Look for a newer version of this UI on GitHub twice a day; `0` turns it off. See [Updating](#updating). |
| `NGINX_UPDATE_CHECK` | `1` | Look for newer nginx versions on nginx.org twice a day when `PROXY_CONF_DIR` is set; `0` turns it off. |
| `TZ` | `Europe/Zurich` | Time zone for displayed times and the periods of the overview. |

### Users and passwords

The UI always asks for a sign-in: with a user name and password, or through a provider you set up ([Sign-in with OpenID Connect](#sign-in-with-openid-connect)). It keeps its own users in `DATA_DIR/htpasswd` (bcrypt). If that file is missing on start, the UI creates it with one user, `admin-` and six random characters, and a random password of 16 characters, and prints both once to its log. Every user can do everything.

The Account page (your user name in the side bar) changes your password and your user name, and adds or removes users. Each change asks for your current password; a wrong one counts as a failed sign-in. A password needs at least 12 characters, at least one of them neither a letter nor a digit, and at most 72 bytes. A new password ends your other sessions; the one you use stays signed in. You cannot remove yourself, so one user always remains.

Forgotten password, for the UI's own users (`AUTH_FILE` not set): stop the UI, delete `/data/htpasswd` and start the UI again; it creates a new user and prints it to the log. Stop it first, so that no change on the Account page can write the old users back. `docker compose run` uses the volume your project mounts at `/data`, whatever its name:

```sh
docker compose stop openappsec-ui &&
  docker compose run --rm --no-deps --entrypoint rm openappsec-ui -f /data/htpasswd &&
  docker compose up -d --wait openappsec-ui &&    # returns once it is healthy
  docker compose logs openappsec-ui | grep -A4 "first start" | tail -5    # the newest one
```

The UI prints the credentials before the file is saved. If a start fails in between, the next start creates and prints new ones; if a log line was lost anyway, reset as above.

Users managed outside the UI: set `AUTH_FILE` to an htpasswd file with bcrypt entries (`htpasswd -B`) and mount its directory, not the file: many tools save a file by replacing it, and a container with only the file mounted keeps seeing the old version. The UI re-reads the file when it changes; a new password ends that user's sessions. Passwords longer than 72 bytes are cut to 72 bytes, as `htpasswd` does. The Account page then only shows a notice.

To move from `AUTH_FILE` to the Account page: stop the UI and leave the file unchanged until you are done. While the service still has `AUTH_FILE` and its mount, copy the file into the volume mounted at `/data`. Then remove `AUTH_FILE` and the mount from the service and start it with `docker compose up -d --wait`. Sign in and check that the Account page lists the users you expect.

```sh
docker compose stop openappsec-ui &&
  docker compose run --rm --no-deps --entrypoint sh openappsec-ui -c '
    set -e
    if [ "$AUTH_FILE" != /data/htpasswd ] || [ -L /data/htpasswd ]; then    # skip if it is that regular file already
      if [ -e /data/htpasswd ] && [ ! -e /data/htpasswd.bak ]; then cp -P /data/htpasswd /data/htpasswd.bak; fi    # earlier users, kept once
      cp "$AUTH_FILE" /data/.htpasswd-new
      chmod 600 /data/.htpasswd-new
      sync
      mv /data/.htpasswd-new /data/htpasswd
    fi
    chmod 600 /data/htpasswd
    sync'
```

The copy is synced to disk and then renamed into place, as a regular file, so a crash leaves either the complete file or none, and the original stays untouched until you are done. A user file the UI had before is kept as `htpasswd.bak`; a repeated run does not overwrite that copy.

Going back to a version before 0.4: with `AUTH_FILE` set, nothing changes; keep it and its mount. Without it, note that those versions have no users of their own and no login at all: before you start the older image, set `AUTH_FILE: /data/htpasswd` for the service. It then uses the current users and passwords from the data volume, not an older copy, and the login stays on.

The UI keeps its session key in `DATA_DIR/session.key`.

### Sign-in with OpenID Connect

People can sign in to this UI through Authelia, authentik, Keycloak or another provider for OpenID Connect. This is about the UI itself; to put a sign-in in front of one of your sites, see `PROXY_SIGN_IN`.

1. Create a confidential client (an application) for the UI at the provider, with the authorization code flow and this redirect URI: `<BASE_URL>/login/oidc/callback`, for example `https://appsec.example.com/login/oidc/callback`.
2. Set the variables for the UI and recreate its container:

   ```yaml
   environment:
     OIDC_ISSUER: https://auth.example.com
     OIDC_CLIENT_ID: openappsec-ui
     OIDC_CLIENT_SECRET: ${OIDC_CLIENT_SECRET}
     OIDC_GROUPS: admins          # who may use the UI
     OIDC_LABEL: Authelia         # "Sign in with Authelia"
   ```

3. The UI itself has to reach the provider over HTTPS, by the same name as the browser. In the example stack all networks of the UI are internal, so attach it to one that leads there as well. For a certificate of your own authority, mount a file with the authorities and name it in `SSL_CERT_FILE`; it replaces the built-in list, so add the public ones if the UI looks for updates.

**Authelia:** `OIDC_ISSUER` is Authelia's address. The client:

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: openappsec-ui
        client_name: openappsec-ui
        client_secret: '$pbkdf2-sha512$...'   # authelia crypto hash generate pbkdf2 --variant sha512
        authorization_policy: two_factor
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris: ['https://appsec.example.com/login/oidc/callback']
        scopes: [openid, profile, groups]
```

**authentik:** create an application with an OAuth2/OpenID provider. `OIDC_ISSUER` is `https://auth.example.com/application/o/<slug>/`. Choose a signing key: without one, authentik signs with the client secret, which the UI refuses. The groups are part of the scope `profile`.

**Keycloak:** `OIDC_ISSUER` is `https://auth.example.com/realms/<realm>`; turn "Client authentication" on. Keycloak sends no groups by default: add a mapper of the type "Group Membership" with the claim name `groups` and "Full group path" off.

What to know:

- Everybody let in can do everything, like the UI's own users. Prefer `OIDC_GROUPS`: at some providers people can change their user name themselves, and `OIDC_USERS` compares just that name, in the same spelling.
- The admin list applies first. An address that is not on it reaches neither the sign-in nor the way back from the provider.
- A session lasts up to 12 hours, also if the provider removes the account or the group in the meantime. To end all of these sessions at once, change `OIDC_GROUPS` or `OIDC_USERS` and recreate the container.
- Signing out ends the sessions in this UI, not the one at the provider.
- The UI's own users stay as a way in when the provider is down. `PASSWORD_LOGIN: "0"` turns them off; set it only once the other sign-in works, and remove it to get back in.
- If a sign-in fails, the page says so in general words and the container log says why.

### Backups

Once a day the UI copies its database and, when it keeps its own users (no `AUTH_FILE`), `htpasswd` into `DATA_DIR/backups/<time in UTC>/`, and keeps the newest `BACKUP_KEEP_DAYS` copies (3 by default). The database copy is consistent: the UI takes it while it keeps running. Each copy is about as large as the database. If the volume has no room for a new copy, the oldest ones make place for it, but never the newest; if that is not enough, the Settings page says that the copy failed. Policy changes are backed up separately, before each change, in `DATA_DIR/policy-backups`.

The copies lie on the same volume as the data, so they do not help when the volume is lost. Copy `backups/` somewhere else as well, for example with your host's backup or snapshots of the volume.

To restore a copy, stop the UI, put the files back and start it again. Take the newest copy from before the problem:

```sh
docker compose stop openappsec-ui &&
  docker compose run --rm --no-deps --entrypoint sh openappsec-ui -c '
    set -e
    ls /data/backups
    copy=/data/backups/2026-12-14T030000Z    # the one to restore
    rm -f /data/openappsec-ui.db-wal /data/openappsec-ui.db-shm
    cp "$copy/openappsec-ui.db" /data/openappsec-ui.db
    if [ -f "$copy/htpasswd" ]; then cp "$copy/htpasswd" /data/htpasswd; fi
    rm -f /data/session.key    # ends every session: the copy does not know who signed out since
    chmod 600 /data/openappsec-ui.db /data/htpasswd 2>/dev/null || true' &&
  docker compose up -d --wait openappsec-ui
```

Then sign in and check the events, the admin list on the Settings page and the users on the Account page. Events and agent lines logged after the copy are read again from the agent's log as far as Docker still keeps it.

## Security

- Access is limited to the admin list, checked by the app on every request; requests from other addresses get 403. A change that would remove the address you are using is refused. Restricting the reverse proxy to your admin network as well is recommended.
- The UI asks for a user name and password on its own login page, which password managers can fill. Passwords are stored as bcrypt hashes; the first password is random and appears only in the container log. Sessions last 12 hours; signing out ends all sessions of that user, and changing a password ends that user's other sessions. After 5 failed sign-ins within 5 minutes, the client address is locked for 5 minutes; after 5 failed sign-ins for one user name, from any addresses, that name is locked for 5 minutes as well. If the user file cannot be read or has no bcrypt entry, the UI does not start; if it breaks later, nobody can sign in until it is fixed.
- The sign-in through OpenID Connect uses the authorization code flow with PKCE, state and nonce. The UI checks the signature of the ID token against the provider's keys and accepts only signatures made with a private key (RS, PS, ES and EdDSA). It talks to the provider over HTTPS only and does not keep the provider's tokens.
- Every form uses a CSRF token and is accepted only from `BASE_URL`.
- The UI only reads from Docker, through the socket proxy. It never gets the Docker socket itself.
- Run the UI as exactly one process (one container, one uvicorn worker, as the image does). Nginx changes, the login limit and the background jobs live in that process; a second one would run them twice.
- The image installs only the dependency versions and hashes in `requirements.txt`, on a base image pinned by digest.
- The tuning service has no authentication of its own. Keep it on an internal network.
- Event data is escaped everywhere it is shown.

## Development

```sh
python3.13 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt -r requirements-build.txt
.venv/bin/pip install --no-deps --no-build-isolation -e .
.venv/bin/ruff check src tests && .venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest
```

`requirements.txt` (image) and `requirements-dev.txt` (tests) pin every dependency with its hashes, `requirements-build.txt` the build backend (setuptools), so that the package is built without fetching anything unpinned. After a change to the dependencies in `pyproject.toml`, compile the first two again with Python 3.13 and pip-tools (`requirements-build.txt` comes from `requirements-build.in` the same way):

```sh
pip-compile --strip-extras --generate-hashes --allow-unsafe --no-emit-index-url -o requirements.txt pyproject.toml
pip-compile --strip-extras --generate-hashes --allow-unsafe --no-emit-index-url --extra dev -o requirements-dev.txt pyproject.toml
```

[dev/README.md](dev/README.md) describes a local stack with an agent, NGINX and a test backend to run the UI against.

## License

MIT, see [LICENSE](LICENSE).
