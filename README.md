<p align="center">
  <img src="src/oas_waf_control/web/static/logo.svg" width="72" height="72" alt="">
</p>

<h1 align="center">OAS WAF Control</h1>

<p align="center">
  The user interface of OAS WAF. It shows what the web application firewall <a href="https://github.com/oas-waf/oas-waf">OAS WAF</a> finds, and changes its policy and the nginx sites.
</p>

<p align="center">
  <img src="docs/images/hero.png" width="860" alt="The overview on a desktop in light colors and on a phone in dark colors">
</p>

## What it does

- **Overview:** four numbers (sites online, requests in 24 hours, blocked, open events), problems and open events in one line each, requests and suspicious requests per half hour, the attack types and the countries (with a country database), and for each site whether it answered in each of the last 24 hours. The sites are folded in and can be folded out; the browser remembers it. "Choose sites" takes sites out of this list and its number, for example internal ones; they stay protected. The first number is green only if every site is online and checked; a site that you left out on purpose is named there. A time without a check of five minutes or more is a line below the numbers that can be hidden. A new installation starts with four first steps.
- **Statistics:** a page below Events with the last 24 hours, 7 days or 30 days, each beside the period before: requests, what was blocked, found and not blocked, or let through by an exception, what really happens at each site (attacks, private files, request limit, countries), and the busiest addresses. Whoever is blocked can be found on the page Events by the number on the page that they see.
- **Events:** what was blocked, or what would have been blocked at a site set to "Watch only", grouped per site by path, attack type and parameter. An attack type has a plain name, such as "Database attack", with the technical word (SQL Injection) small beside it or on hovering; the filter finds both. The open groups are the ones without an exception; the others are under "With exception". Requests for files that no site offers, as scanners send them, are one closed row "Search for weaknesses" at the top and need nothing from you. The list starts with the last 7 days; one click adds the older ones. Requests that an exception matched although nothing was found in them are left out; a link shows them. The same holds for [self-tests from the server](#checks-from-the-server-itself). Each group shows the address that sent its newest event, and with a GeoIP file every address shows its country.
- **Hiding:** an event group or an address can be hidden from Open as "Bad actor" or "Noise" without touching the protection. The Hidden tab lists them with "Show again". A Bad actor hide ends when a later attack from it was not blocked and not changed by an exception; the group then returns to Open, marked "came back". Noise hides stay until you remove them. Hiding never deletes events.
- **Exceptions:** create one in `local_policy.yaml` next to the event with a short form, or with every field: edit the condition patterns, take a suggested broader rule when similar events appear, preview the change, and edit it later. Before you save, it says in plain words what is not checked any more and for whom, and what reaches further than it looks, such as a finding in a header, has to be confirmed. The page of the event then says when the change is in force and whether a request has met it, and takes it back with one click. Events an exception already matches are marked.
- **Protection settings of a site:** "Protect private files" (as the site, block, watch only, off), whether an attack is blocked when it is certain, likely or possible, how long a text may be (2 to 16 MiB) and what happens to a longer one, a request limit, also for failed logins, countries, and the addresses to learn from. A change counts for one site: an entry of the policy file that other sites use too is copied for it first.
- **This interface:** OAS WAF never checks it, because its own forms hold patterns that look like attacks. The UI writes a rule for its address into the policy, with practices that are off, and no page changes it. The sign-in and the list of admin addresses protect it.
- **Trusted addresses:** a list of addresses and networks, such as your own as an admin, whose requests are let through and logged, for one site or for all (see [Trusted addresses](#trusted-addresses)).
- **Sites:** one list of every site with its protection ("Block attacks", "Watch only" or "Off"), learning level, access and open events. Add and edit nginx sites (host name, upstream, certificate, access, whether OAS WAF checks the requests) in a form, edit existing hand-written `.conf` files as text or move them to the form, and edit the access lists the sites use. nginx tests every change in a copy of its configuration before any file is written.
- **Learning:** how well OAS WAF knows each site, what it learned to be ordinary in which field and when, what still waits, and which model it uses. OAS WAF tells this from version 1.0.0-rc.7 on; words that are no longer ordinary stay in the list for 90 days. It also says how many false alarms the learning avoided in the last 7 days; an attack that looks like the ordinary use of the site can be among them.
- **Begin again:** if OAS WAF learned something wrong, let it forget one field or the whole site. When the address behind a site changes, in the form or in a file by hand, the UI asks once whether another program is there now. With "Yes, begin again" OAS WAF forgets what was ordinary for the old one, and a page shows what else belonged to it: the exceptions for this site only and the addresses to learn from. Another port, or HTTPS instead of HTTP at the same address, asks nothing. The orders stand in `learning.json` beside the policy, and OAS WAF does them within seconds, without a restart. It needs version 1.0.0-rc.7 of the agent, and does not work beside a learning service, which keeps what was learned itself.
- **Learning questions:** if a learning service (`oas-learnd`) runs beside the agent, say whether what it asks about is harmless or an attack, with an overview of the sites that have open questions. An answer can be changed later, or taken back so that the question is open again.
- **Audit log (under Settings):** who changed what on these pages and who signed in, also what was refused, with the time and the address. It also has the temporary exceptions that the UI deleted at their end. Passwords and tokens are never in it, and nobody can change or delete lines in the UI. Every line is also in the log of the container.
- **Status:** live status and numbers of the container of OAS WAF (health check, uptime, restarts, CPU, memory, processes), what OAS WAF says about itself, the other containers, problems in the protection settings, recent log errors/warnings, and every line it logged in the last 30 days. Earlier versions of the policy can be restored; each says which change came after it.
- **Notifications:** each user chooses what to be told, by ntfy, mail or a webhook, for example that the protection is down or that an attack wave began (see [Notifications](#notifications)).
- **Users:** sign in with your own users. The first one is created on the first start; under Settings, Users, passwords and user names are changed and users added or removed. People can also [sign in through OpenID Connect](#sign-in-with-openid-connect), with Authelia, authentik or Keycloak.

It works on phones as well, in light and dark colors, and loads nothing from other servers.

## Screenshots

| Events, with a short form for an exception | The same in dark colors |
| --- | --- |
| <img src="docs/images/events-light.png" alt="Open events and an exception form, light"> | <img src="docs/images/events-dark.png" alt="Open events and an exception form, dark"> |
| **Sites** | **Exceptions** |
| <img src="docs/images/sites.png" alt="All sites with protection, learning level, access and open events"> | <img src="docs/images/exceptions.png" alt="The exceptions"> |

<p align="center">
  <img src="docs/images/phone-events.png" width="240" alt="Open events on a phone">
  <img src="docs/images/phone-event.png" width="240" alt="One event with the exception form on a phone">
  <img src="docs/images/phone-sites.png" width="240" alt="Sites on a phone">
</p>

All names and addresses in the pictures are examples.

## How it works

The UI is a single container (Python, FastAPI, SQLite).

- **Events:** it follows the log output of the container `oas-agent` (security events are JSON lines on stdout) through a read-only Docker socket proxy and keeps them in SQLite for `OAS_CONTROL_RETENTION_DAYS`. Every other line the agent logs (policy loads, errors) is kept for `OAS_CONTROL_AGENT_LOG_RETENTION_DAYS`.
- **Credentials in events:** the agent writes `***` in place of passwords, tokens and sessions. The UI does the same once more with each line that it stores, by the names of headers and parameters.
- **Policy:** it edits `local_policy.yaml` in place, in the form v1beta1 or v1beta2. Comments, order and formatting are kept; only the changed lines differ. Before each write it checks that the file has not changed since the page was loaded, saves a backup (the last 30 are kept), validates the result and replaces the file atomically. The agent loads a change within seconds and says so in its log, or refuses it and says why. The menu shows both.
- **Learning (optional):** the agent learns by itself. With `OAS_CONTROL_TUNING_URL` the UI also shows the suggestions of `oas-learnd`.
- **Traffic (optional):** with `OAS_CONTROL_NGINX_LOG_DIR` it reads the nginx access logs and keeps hourly request counts per site and source address for `OAS_CONTROL_RETENTION_DAYS`.
- **nginx (optional):** with `OAS_CONTROL_PROXY_CONF_DIR` it writes nginx server blocks into a directory of its own, and with two more settings it edits existing sites and access lists; a small script in the nginx container tests and loads every change.
- **CrowdSec (optional):** with a bouncer key it shows whether the address of an event is banned.

An exception has one of four effects:

| Effect | What OAS WAF does with a matching request |
|---|---|
| Allow only the finding (`skip`) | lets what is found in the named parameter pass; the rest of the request is still checked. An attack in the same parameter gets through too. With a rule, such as `base-env`, it ignores only what this rule finds. Without either of them, everything that is found is ignored. Other rules, countries and the request limit still count, also for the named parameter. |
| Allow whole request (`accept`) | lets the whole request through. With a parameter condition this also lets an attack in another parameter through, so the UI suggests "Allow only the finding" when you keep the event's parameter, and marks the others in the list. With a condition on a parameter, a value or a rule, countries and limits still count. |
| Do not record (`suppressLog`) | no longer writes an event for it; whether it is blocked does not change. |
| Always block (`drop`) | always blocks it, harmless requests too. |

All filled-in fields must match, each with one of its values. There can be as many fields and values as you need. [exceptions.md](https://github.com/oas-waf/oas-waf/blob/main/docs/behaviour/exceptions.md) of the agent describes the fields.

- Patterns are regular expressions for the whole value. The agent looks neither ahead nor back and refers to no group. It would refuse the whole policy with a pattern that it cannot use, so the UI does not save one.
- **Place and method.** `paramLocation` says where a finding has to stand: in the URL parameters, the fields of the body, a body without fields, a cookie, a header, the referer or the path. `method` limits an exception to some methods. An exception from an event gets its place by itself. The path and a body without fields have no name, so a parameter cannot stand beside them. Beside a place, a name counts as it was sent: `_num` stands for no number there. If nothing but a place or a method limits an exception that lets something through, also for one site alone, the UI asks first.
- **End.** An exception can last 1, 4 or 24 hours, or until a day and a time in the time zone of the UI (`expires`). It then has to name some sites or addresses, not all. At its end it stops by itself, and within about two minutes the UI deletes it from the policy, also a trusted address with an end and one that was written by hand; after a time off, it does so at its start. All that ended go in one write, with one copy under Backups. If the policy cannot be written, the list shows them as ended and the UI tries again every minute. "End now" deletes one at once. The audit log says under the user "OAS WAF Control" what was deleted and when it ended, the event page still says that a temporary exception applied, and events that come back are open again. An exception from a restored backup that has ended goes again too. If it was the last own exception of a site, those of the default count there from then on, as after every deletion. An end that cannot be read, or a name that is there twice, is left for you to correct.
- The UI offers these three only if the running OAS WAF says that it reads them (`exception_keys` in its numbers, about a minute after its start). An older version refuses the whole policy because of them. Before you go back to one, open "Going back to an older version of OAS WAF" at the end of the Exceptions page: it says which exceptions lose their place (only those that allow a finding in a named parameter), which ones are deleted, what is not blocked any more then, and where the exceptions of the default count again. It does all of it in one step. Backups with such exceptions are not restored as long as an older version runs.
- Without a place, `paramName` counts for the address, the body, headers and cookies alike. A name like a path then also counts for the path itself and for a body without parameter names, and `_num` in a name for every number there. The UI offers no exception for such a name from an event, and asks if you enter one.
- A path with a segment `.` or `..` stands for another place than its text says. The agent applies no exception with a URL to it, except "Always block", and the preview says so. For a path with `;`, also as `%3b`, the form suggests two patterns, because servers read it in two ways.
- Where the path of an event has a credential, the event shows `***` instead. The form then suggests `[^/]*` at that place, which matches anything up to the next slash.

A server block should answer only to its own name. The template of the site form refuses requests with two different names; for sites you moved to the form, your own `OAS_CONTROL_PROXY_TEMPLATE` and hand-written files, add this to each server block for HTTPS:

```nginx
set $names "$host $http_host";
if ($names !~* "^([^ ]+) \1\.?(:[0-9]*)?$") {
    return 400;
}
```

With [HTTP/3](#http3), where `$http_host` can be empty, use this instead, and pass the name on with `proxy_set_header Host $host;`:

```nginx
set $names "$http3 $host $http_host";
if ($names !~* "^(h3 [^ ]+ |(h3)? ([^ ]+) \3\.?(:[0-9]*)?)$") {
    return 400;
}
```

### Trusted addresses

Work as an admin can look like an attack. On the Exceptions page, "Add address" under "Trusted addresses" takes one or more addresses or networks and a site, or all sites. Each becomes an entry of its own. OAS WAF then lets everything from there through without checking it, and writes an event for each request. The events count as let through by an exception.

- An entry can have an end too, for a guest or a device that is there for some hours.
- An entry is an ordinary exception "Allow whole request" with only an address, and maybe an end, in `local_policy.yaml`; for a site without a rule of its own also with the host. There is no second list, and an exception of that form you wrote by hand appears here too.
- The agent uses the default rule's exceptions for a site only while the site's rule has none of its own. So an entry for all sites is attached to the default rule and to every rule that has exceptions. If earlier entries are missing somewhere, the Exceptions page says where and offers "Apply them there too".
- Everyone behind the address gets through. Keep networks small; the UI refuses more than a /16 (IPv4) or /32 (IPv6) unless they are private. Remove an address that no longer belongs to you.
- The agent has to see the real client address. If your sites stand behind a proxy or CDN and NGINX does not restore it, you would trust everyone who comes through that proxy.
- CrowdSec's scenarios for the agent count detected attacks as well as blocked ones, so CrowdSec can still ban a trusted address. Put it on an allowlist there too (CrowdSec 1.6.8 or later):

  ```sh
  cscli allowlists create trusted -d "Trusted addresses"
  cscli allowlists add trusted 192.0.2.7
  ```

## Requirements

- Docker with Compose v2 on Linux
- a host name for the UI and a TLS certificate for it (the UI sets secure cookies, so it works only over HTTPS)
- the agent of OAS WAF, `oas-agent`, with a policy file; `oas-learnd` is needed for the learning levels and the learning questions only

## Installation

[deploy/](deploy/) holds a complete stack: `oas-agent`, nginx with the module of OAS WAF, a read-only Docker socket proxy and the UI, and in a file of its own the learning service with its database.

| File | Purpose |
|---|---|
| [deploy/compose.yaml](deploy/compose.yaml) | the agent, nginx, the socket proxy and the UI |
| [deploy/compose.learning.yaml](deploy/compose.learning.yaml) | `oas-learnd` and its database, for suggestions and for several agents that learn together |
| [deploy/compose.notify.yaml](deploy/compose.notify.yaml) | a network that leads outside, for the messages of the UI |
| [deploy/.env.example](deploy/.env.example) | settings to copy to `.env` |
| [deploy/nginx/nginx.conf](deploy/nginx/nginx.conf) | loads the module, names the socket of the agent and closes requests on port 80 for unknown names |
| [deploy/nginx/conf.d/oas-waf-control.conf](deploy/nginx/conf.d/oas-waf-control.conf) | the UI's server blocks, and commented ones for an application |
| [deploy/local_policy.yaml.example](deploy/local_policy.yaml.example) | a policy that only detects at first |

### New installation

1. Copy the folder `deploy` and the script `contrib/nginx-reload-watcher.sh` to the server, for example both into `/opt/oas-waf`, and there:

   ```sh
   mkdir -p policy/rules nginx/certs nginx/sites
   cp local_policy.yaml.example policy/local_policy.yaml
   cp .env.example .env
   ```

2. Edit `.env`: `OAS_VERSION` (one version for all images), `OAS_CONTROL_BASE_URL` (the address as typed in the browser), `OAS_CONTROL_ADMIN_ALLOW` (your admin addresses or network) and `TZ` (your time zone, such as `Europe/Zurich`). Compose does not start without them.

3. Let the UI (UID 10001) write the policy and the sites. It writes a temporary file next to the policy and renames it, so it needs the directory. The agent (UID 10002) only reads it:

   ```sh
   chown -R 10001 policy nginx/sites && chmod -R a+rX policy nginx/sites
   ```

4. Put the certificate into `nginx/certs/live/<host>/fullchain.pem` and `privkey.pem`, and replace `appsec.example.com` everywhere in `nginx/conf.d/oas-waf-control.conf` with your host name.

5. Start:

   ```sh
   docker compose up -d --wait   # returns once every service is running and healthy
   ```

6. Read the first user name and password. The UI creates a user with a random name and password on its first start and prints them once, to its log only:

   ```sh
   docker compose logs oas-waf-control | grep -A4 "first start"
   ```

7. Open `OAS_CONTROL_BASE_URL` and sign in. Click your user name at the bottom of the side bar (on a phone under "More") to open Users in the settings, and change the password, and the user name if you like. The menu shows "Requests are checked" about a minute after the first start, once the agent has said so with its numbers, and "Protection settings loaded" after it has loaded the policy file. If requests are not checked, for example because the agent is stopped or nginx cannot reach it, every page says so at its top.

Then add your applications on the Sites page ("Add a site"). A new site is checked with the default. "Own settings" gives it a protection, limits and exceptions of its own.

**OAS WAF never checks the interface itself**, so that you cannot lock yourself out: its forms hold patterns that look like attacks. At its start the UI writes a rule for the host of `OAS_CONTROL_BASE_URL` into the policy, with the mode `inactive` and without limits and countries. It stands at the top of the Sites page, no page changes it, and it moves when the address changes. The sign-in and the list of admin addresses protect the interface, so keep that list short; the UI warns while everybody is on it. Give the interface a host name of its own: if another program has paths of the same host, only the paths of the UI are left out, and the UI says so. The UI refuses an exception "Always block" that could also hit its own host (attached to the default rule or the UI's rule without a Host condition that leaves the UI out). If a policy change locks you out anyway, copy the previous version back from the host: the backups are in `OAS_CONTROL_DATA_DIR/policy-backups`, the newest last, for example `docker compose cp oas-waf-control:/data/policy-backups/<file> ./policy/local_policy.yaml`.

While the agent starts, or if it does not answer, `waf_agent_down` of nginx decides: with `pass` the requests go on without being checked, with `block` they get 503. The form of a site has a choice for it.

### Updating

```sh
docker compose pull
docker compose run --rm --no-deps oas-nginx nginx -t   # does the new nginx accept your configuration?
docker compose up -d --wait
```

`compose.yaml` needs `TZ` in `.env`, such as `TZ=Europe/Zurich`. Add it before the first command if your `.env` is from a version that did without it: without it, every `docker compose` command stops and names it.

`OAS_VERSION` in `.env` sets the version of all images; the [releases page](https://github.com/oas-waf/oas-waf/releases) lists them. The UI keeps its database, policy backups and users in the volume `oas-waf-control-data`.

**New versions:** the menu shows the running version and says when there is a newer release; the settings also say when the UI last looked. For this it asks GitHub twice a day for the releases of OAS WAF and sends nothing about your installation. It needs a network with internet access for that, which the networks in `deploy/` do not give it; without one the Settings page says that it could not check. To allow it, use [deploy/compose.notify.yaml](deploy/compose.notify.yaml) as well, which adds one for the UI alone. `OAS_CONTROL_UPDATE_CHECK=0` turns it off. The UI never updates itself.

The database has a schema version. On start the UI brings an older database up to date, step by step, and refuses to start with a database a newer version has written: to go back to an older version, restore a copy of the database from before the update (see [Backups](#backups)).

If the UI edits your nginx sites, update the script in the nginx container too: take `contrib/nginx-reload-watcher.sh` from the same release, replace the old one and restart the nginx container.

### From a version before 1.0.0

The UI takes over the data of its versions 0.27 and 0.28, which had the name openappsec-ui: users, events, settings, the admin list and hidden events.

1. Take a copy of the data volume.
2. Put `OAS_CONTROL_` in front of each variable of the UI: `BASE_URL` is now `OAS_CONTROL_BASE_URL`. `TZ` keeps its name. The UI does not start with an old name and names the new one.
3. `OAS_CONTROL_AGENT_CONTAINER` is the container of `oas-agent`, by default `oas-agent`. The UI follows one agent. `OAS_CONTROL_TUNING_URL` is empty by default; set it to `http://oas-learnd` if you run the learning service.
4. The policy folder is `/etc/oas` in the containers of the agent and the UI, in place of `/ext/appsec`.
5. Mount the volume with your data at `/data`. At its first start the UI renames the database to `oas-waf-control.db` and brings it up to date.
6. nginx files: the module of OAS WAF knows other directives, and nginx does not start with one that it does not know. Change all files before you start the new nginx, with the container of the new UI, its variables and its mounts:

   ```sh
   docker compose stop oas-nginx oas-waf-control
   docker compose run --rm --no-deps oas-waf-control python -m oas_waf_control.nginx_update --check   # only says what would change
   docker compose run --rm --no-deps oas-waf-control python -m oas_waf_control.nginx_update
   ```

   | Before | Now |
   |---|---|
   | `waf_engine rust;`, `waf_engine cpp;`, `cp-nano-nginx-attachment on;` | `waf on;` |
   | `cp-nano-nginx-attachment off;` | `waf off;` |
   | `ngx_cp_async_mode`, `cp_worker_processes`, `waf_observer`, `waf_observer_socket` | taken out |

   This holds for the sites of the form, your files in `OAS_CONTROL_PROXY_EXTRA_CONF_DIR` and those in `OAS_CONTROL_PROXY_ACCESS_DIR`. Copies of all changed files stay in `OAS_CONTROL_DATA_DIR/nginx-files`. `nginx.conf` itself you change by hand, as in [deploy/nginx/nginx.conf](deploy/nginx/nginx.conf): the module is `ngx_http_oas_module.so`, and `waf_agent_socket` names the socket of the agent. The page Sites shows files that are still from an earlier version, with a button that changes them.
7. Sites whose files do not say `waf on;` or `waf off;` go by `nginx.conf`. The page Sites names them, and a button writes `waf on;` there. In the command, this is `--waf-on`.

### Add the UI to an existing stack

Copy the services `socket-proxy` and `oas-waf-control`, the volume `oas-waf-control-data` and the networks `ui` and `docker-api` from [deploy/compose.yaml](deploy/compose.yaml) into the compose project that runs the agent, and adjust:

- `OAS_CONTROL_AGENT_CONTAINER`: the agent's container name, as `docker ps` shows it.
- The policy directory: the host directory that the agent mounts at `/etc/oas`, writable for UID 10001.
- The service lists its variables in `environment:`, so a value only in `.env` has no effect unless the service passes it.
- `OAS_CONTROL_ADMIN_ALLOW`: the compose file needs a value. It only seeds an empty admin list on the first start.
- The reverse proxy in a container: attach that service to the `ui` network as well (`networks: [..., ui]`), as `oas-nginx` is in the example. Without a shared network it cannot reach `oas-waf-control`. `OAS_CONTROL_TRUSTED_PROXIES` stays the `ui` subnet.
- The reverse proxy on the host: publish the port instead (`ports: ["127.0.0.1:8090:8090"]`, which needs a non-internal network) and set `OAS_CONTROL_TRUSTED_PROXIES` to that network's gateway (`docker network inspect <project>_<network>`), not `127.0.0.1`.
- Basic authentication on the reverse proxy is not needed with the login page and would ask twice; keep an address restriction there if you like.

The reverse proxy must pass the client address in `X-Real-IP`; the UI trusts this header only from `OAS_CONTROL_TRUSTED_PROXIES`. In a container, let nginx ask Docker's DNS at request time, so that it follows the UI to a new address after an update:

```nginx
resolver 127.0.0.11 valid=10s ipv6=off;
set $oas_waf_control http://oas-waf-control:8090;

location / {
    proxy_pass $oas_waf_control;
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

### CrowdSec

With `OAS_CONTROL_CROWDSEC_LAPI_URL` and `OAS_CONTROL_CROWDSEC_BOUNCER_KEY` the event list shows whether a source address is banned. The UI's networks in the example are internal, so it reaches only services in the same project. For a LAPI in another compose project, attach the UI to that project's network (declared as `external: true`); for a LAPI on another host, add a non-internal network to the UI. Keep `docker-api` and `oas-backend` internal. If the LAPI cannot be reached, the column stays empty.

### Countries

With `OAS_CONTROL_GEOIP_DB` the UI looks up the country of each source address in a local MaxMind DB file and shows it next to the address; no address leaves the host. Any such file with country records works:

- **CrowdSec's GeoLite2 City:** CrowdSec's `geoip-enrich` parser keeps `GeoLite2-City.mmdb` in its data directory (`/var/lib/crowdsec/data` in its container). CrowdSec writes it readable for root only, and the directory also holds CrowdSec's own database, so do not mount that directory into the UI. Copy the file into a directory of its own instead, mount that one read-only at `/geoip`, set `OAS_CONTROL_GEOIP_DB=/geoip/GeoLite2-City.mmdb`, and refresh the copy once a day, for example with `/etc/cron.daily/oas-waf-control-geoip`. Make it executable and keep the name without a dot (Debian's `run-parts` skips names with dots, such as `.sh`), and run it once by hand so that the file is there before the UI starts:

  ```sh
  #!/bin/sh
  # copy CrowdSec's GeoLite2 City for the UI when it changed; the copy is renamed into place,
  # so the UI never reads a half-written file
  src=/path/to/crowdsec/data/GeoLite2-City.mmdb
  dir=/path/to/oas-waf-control/geoip
  dst=$dir/GeoLite2-City.mmdb
  cmp -s "$src" "$dst" || { install -d -m 0755 "$dir" && install -m 0644 "$src" "$dst.new" && mv -f "$dst.new" "$dst"; }
  ```
- **DB-IP's [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite):** free and without an account, a new file every month, licensed under CC BY 4.0. Unpack the MMDB file (`gunzip`) into a directory and replace it each month.
- **MaxMind's GeoLite2 Country:** free with a MaxMind account; `geoipupdate` keeps it current.

Mount a directory, not the file itself: a file mounted on its own stays the version from the container's start when it is replaced. The UI (UID 10001) must be able to read the file and enter its directory, for example with mode 0644 for the file and 0755 for the directory. It reads the file into memory and checks once a minute whether it changed; a file that cannot be read leaves the last good one in use. The UI holds the file in memory, twice for a moment while it reads a new version: GeoLite2 City is about 50 MB, so give a container with a memory limit about 128 MB more; a country-only file is much smaller. The settings page shows the file in use, the day it was built and the credit its licence asks for.

To block or allow countries, the agent needs such a file too, in its own variable `GEOIP_DB`. Its [operate.md](https://github.com/oas-waf/oas-waf/blob/main/docs/operate.md#5-countries) says how.

### Sorting and filtering

The list of sites and the single events sort by a click on the title of a column, a second click turns the order round. On a phone there is "Sort by" instead. Filters can be combined, and a value in a row, such as a state or an attack type, is a filter too. What is set stands above the list with a cross, and the list of sites says how many are left. The choice is in the address, so it can be kept as a bookmark, comes back after a site was switched, and works without JavaScript. The last order is kept for each user.

The exceptions, the access lists, the copies of the policy and the log of the agent work the same way. The exceptions say how many requests used them, as far as events are kept, and can be filtered by site, effect, end and whether they were ever used.

"Set the chosen sites to" changes only sites that are listed and ticked, and the question names them. "Watch only everywhere" means every site, whatever the list shows.

### Hiding a notice

A yellow notice at the top of a page has a cross. Hidden means gone for you, on every device, until its reason changes, until it goes away and comes back, or until its time is over: 7 days for a warning, 30 days for a hint. A red notice, such as "New protection settings refused", cannot be hidden. It can be made a narrow line for an hour, and the menu keeps saying the same. The settings list it under Hidden notices, with "Show again".

<a id="checks-from-the-server-itself"></a>
### Self-tests from the server

Two requests from the server itself show whether a site is checked. Send them to an address of nginx on the loopback interface, and only over the loopback interface, so that the address of the sender is `127.0.0.1` or `::1`:

```sh
for path in '/.env' '/?q=%3Cscript%3Ealert(1)%3C/script%3E'; do
  curl -sk -o /dev/null -w '%{http_code}\n' -A 'Mozilla/5.0 (oas livetest)' --resolve app.example.com:443:127.0.0.1 "https://app.example.com$path"
done
```

Events shows them as "Self-test" and says whether they were blocked. They do not count as attacks on the overview and do not wait for a decision. Only the address of the connection can make a request a self-test, never a header. A request whose address nginx took from a header is an ordinary event, and so is one whose headers in the event say that another program passed it on.

<a id="whether-a-site-runs"></a>
### Whether a site is online

The overview and the list of sites say for each site whether it is online, and since when. This comes from the same access logs as the [requests](#traffic-on-the-overview), and for sites without visitors from [questions](#find-outages) that OAS WAF Control asks itself. Three things are told apart: whether nginx serves the site, whether the app behind it answers, and whether its requests are checked.

| What it says | When |
| --- | --- |
| Online | The app answered within the last hour, and the requests are checked. An error of the app itself (500) and a sign-in in front of it (401, 302) are answers too. |
| App offline | nginx answered with 502, 503 or 504 at least twice, for at least 30 seconds, without a good answer in between. A short restart changes nothing. Also when 80 % of the answers in five minutes are such errors and the last one is. |
| Offline | nginx itself did not answer OAS WAF Control twice. |
| Visitors get an error page | The same as "App offline", because OAS WAF is away and the site says `waf_agent_down block;`. |
| Container missing, or container stopped | nginx still runs, but it would not start again, see [below](#containers-that-are-gone). |
| Some requests fail, or the last answer was an error | Some of these errors among good answers, or one that nobody has followed up. After a restart of the app this can stay for up to five minutes. |
| Not checked | The site is online, but its requests are not checked although they should be. |
| Online, not checked | The same on purpose: `waf off;` in nginx, or its protection is off. That is no problem and stays green, and the overview says how many there are. |
| Online, but not known whether checked | The app answers, but the numbers of OAS WAF are missing or old, or the nginx file of the site does not say `waf on;`. It does not count as online. |
| Not known yet | Nobody has visited the site for an hour, and OAS WAF Control could not ask it. |

A `waf off;` in a file that the nginx file of a site includes counts too, if OAS WAF Control has the file: in the folders of `OAS_CONTROL_PROXY_ACCESS_DIR` and `OAS_CONTROL_PROXY_EXTRA_CONF_DIR`. For any other file, the list of sites names it and says that it can say otherwise.

A change shows within about 15 seconds after the visit that proves it, and an open overview asks again every minute. An error 503 that the app sends itself, for example during its own maintenance, cannot be told from one of nginx.

The bars of a site on the overview are its last 24 hours by the same rules: an hour in which the app was offline is yellow, one in which nginx reached nobody red, and one without any answer grey. What happened while OAS WAF Control was not running is read from the logs later, and what nobody knows stays grey: it is never shown as an outage.

### Find outages

If nobody has visited a site for 15 minutes, OAS WAF Control asks it itself: `GET /`, at most every 5 minutes for each site and spread over that time. The question goes to your own nginx, with the name of the site, as one of a visitor would. It is never sent to the address that this name has elsewhere, and a redirect is not followed. So it asks only sites whose files of nginx it can read, and only names without a pattern. A site that listens only on another port than the one it asks is left out, and so is one where nginx answers by itself, for example with a redirect, although an app is behind it: the answer would say nothing about that app.

- **Check address:** for such a site you can enter another path on it, such as `/health`: in the form of the site under "Connection to the app", or on the page of its nginx file. OAS WAF Control asks there instead of `/`, in the same way. It has to be a path that nginx passes on to the app, best one without a sign-in, and has no host name and no parameters. If a file of nginx has several names, the first one whose server block passes that path on is asked, so a name that only redirects is left out. The page says what the last question got, and whether something in nginx stands in the way. The check address is kept by OAS WAF Control: it is not in the nginx file, a change of it does not load nginx again, and it goes when the site is removed.
- **Where nginx is:** the template sets `OAS_CONTROL_NGINX_ADDRESS` to `oas-nginx`. Without it, OAS WAF Control takes the address from which nginx brings the requests to this interface, if it is private and one of `OAS_CONTROL_TRUSTED_PROXIES`. With nginx in the network of the host that is the gateway of the network. It uses the scheme and the port of `OAS_CONTROL_BASE_URL`, and all sites are asked there. The certificate is not checked.
- **What counts:** any answer of the service, also 301, 401, 403 and 404. 502, 503, 504 and none within 20 seconds do not. If nginx itself refuses the question, for example because of an access list or a limit, the state is "not known", with the time of the last answer: that is no proof for the service, and none against it. Allow the address of OAS WAF Control in that access list if you want to know more. Settings shows it.
- **What it does not do:** the questions are left out of the numbers of requests and of the events, and OAS WAF does not learn from them. In the access log they have the user agent `OAS-WAF-Control site check` with a mark of your installation.

Settings, Find outages, switches it off. A site that nobody visits is then "not known" after an hour.

<a id="containers-that-are-gone"></a>
### Containers that are gone

nginx looks for the names in its files when it starts, and does not start if it cannot find one. So if the container of an app was removed, renamed or stopped, a running nginx goes on, but after its next start every site is offline. OAS WAF Control says so at that site and on the overview, also if the site is hidden there, five minutes after the container is gone. Start the container, or change or remove the site.

It looks once a minute, with one question to Docker if all is well. It compares the names in the nginx files that it can read, also in included ones, with the names, compose services and aliases of the containers in the networks of nginx. It says nothing about what it cannot know:

- a name that OAS WAF Control has never seen as one of a container that ran: your name server can know it. A container that is stopped is seen too.
- a name that nginx has found although the container was gone: it started later, and runs.
- addresses, names with a dot, such as `host.docker.internal`, and those that nginx has from `extra_hosts`. If a hosts file is mounted into the nginx container, it says nothing at all.
- addresses with a variable, and servers of an `upstream` block with `resolve`: nginx starts without them.
- nginx in the network of the host, or in the network `bridge`: it finds no container by its name.
- if Docker does not answer, or if it is not clear which container is nginx. It is the one with the name, the compose service or the address in `OAS_CONTROL_NGINX_ADDRESS`, or the one that brings the requests to this interface.

### Notifications

OAS WAF Control can tell each admin what cannot wait until somebody looks: by [ntfy](https://ntfy.sh/), by mail, or by a webhook. Nothing is sent until somebody has entered a target.

**1. A way out.** All networks of the UI are internal. [deploy/compose.notify.yaml](deploy/compose.notify.yaml) adds one that leads outside, for the UI alone and without a published port:

```sh
docker compose -f compose.yaml -f compose.notify.yaml up --detach --wait
```

Without it the pages say why nothing can be sent. The same network lets the UI look for newer versions.

**2. Once for all**, under Settings, Notifications: "Send via" has the address of the ntfy server with a token if it needs one, the mail server, and whether webhooks are allowed. "Attack wave" says from when on an attack is one, for all sites and for a single one.

**3. Each user alone**, on the same page under "My notifications": the targets, which occasion goes to which channel, all sites or chosen ones, quiet hours with the occasions that still come through, a summary once a day or a week, English or German, and a test message for each channel. A new user begins with "Protection down" and "Attack wave", which has an effect once there is a target. As long as nobody would hear that the protection is gone, the overview says so in a line that can be closed.

| Occasion | When |
| --- | --- |
| Protection down | For a minute, OAS WAF does not answer, requests are not checked or nobody knows whether they are, or new protection settings were refused. And once when it is over. |
| Attack wave | Within 10 minutes a site gets at least 20 events, and at least 3 times what is usual there, or events from 5 senders. "Usual" is what 95 % of all windows of 10 minutes in the last 14 days stayed below, those without events included, but at least 5. One message for the whole server names all sites; a last one follows after 30 minutes without a new reason. While the attack goes on, there is one more message if a window of 10 minutes has at least 10 times as many blocked requests as the one told last (and at least 50), if another site gets above its threshold, or if 24 hours have passed since the last message. At least 30 minutes lie between two of them. Requests that an exception let through, refused countries and limits other than the rate do not count. The numbers can be changed for all sites and for a single one. With 50 events there are fewer messages. |
| Known visitor blocked | A blocked request from a trusted address or from one where somebody was signed in to OAS WAF Control in the last 12 hours, or three within 10 minutes from an address that got at least 20 good answers of this site on at least 3 of the last 14 days. This last one needs the access logs. At most one message per hour and site, and one per day for the same address. |
| App of a site offline | For five minutes nginx got only errors (502, 503, 504) from the app, by the access log of the site ("App offline"), or nginx itself did not answer for the site ("Site offline"). And once when it answers again. |
| Certificate expires soon | A fifth of its whole life is left, but at most three weeks, and once more when it has ended. This needs `OAS_CONTROL_PROXY_CERT_DIR`. |
| New version of OAS WAF | There is a newer release of OAS WAF. |
| Summary | Every day or every week at the chosen time. |

[Self-tests from the server](#checks-from-the-server-itself) never cause a notification.

**What is in a message:** the site, the kind, the number, the time and a link to the page of OAS WAF Control. Never anything of what a visitor sent. Addresses of visitors are in mails; by ntfy and webhook only if the user ticks it. Host names that no site has are called "other names". The links open only for those who may use this interface.

**Sending:** messages wait in the database, so a restart loses none that had not begun, and none goes out twice. One that was being sent when the UI stopped is not repeated; the page Notifications says that it may not have arrived. After a failure the UI tries again, first after 30 seconds and in the end every three hours, and gives up after a day. A channel that fails is shown there too, and its tile in the settings turns amber. After 20 messages in an hour a user gets one that says so, and then only what is about the protection until the hour is over. Test messages are limited to 10 per hour.

**Which addresses are contacted:** only `http://` and `https://` addresses and mail servers. A redirect is not followed, certificates are checked, and of an answer only the status is kept. Users enter addresses here, and OAS WAF Control shares networks with services that trust whoever reaches them. So before each connection it looks at the address that the name stands for, and uses exactly that one:

- Never contacted: the ports 2375 and 2376 of the Docker API on any host, the container itself, link-local and multicast addresses, and every network that the UI itself is in. There are the agent, the proxy of the Docker API and the learning service, and CrowdSec if you attached it. The gateway of these networks, which is the host, belongs to them.
- The servers in the settings (ntfy, mail, sign of life) may have every other address, also a private one, such as an ntfy server elsewhere in your network.
- A webhook, which each user enters alone, goes to public addresses. For a receiver in your own network, name its address or network in `OAS_CONTROL_NOTIFY_ALLOW`, for example `192.168.1.20/32`.
- A server in another container of the same host is reached by the address of the host in your network and its published port.
- To send to a container by a network that it shares with the UI, name that network in `OAS_CONTROL_NOTIFY_ALLOW`, for example `172.31.5.0/24`. Use a network that has nothing else in it. The agent, the socket proxy, the learning service and the LAPI of CrowdSec stay refused there too. The same variable is needed if the UI runs without a container, or in the network of the host: then your whole network counts as beside it.

**An ntfy server of your own:** its address may be a private one, and its certificate has to be valid. If it asks for a sign-in, create an access token (`ntfy token add <user>`) and enter it in the settings; a user name with a password is not supported. There is one token for all users, so its ntfy user needs the right to write to the topic of each (`ntfy access <user> <topic> write-only`). If an access list protects the server, it has to allow the address that the messages come from:

- From another machine, that is the address of this host.
- On the same host, with nginx or ntfy directly on the host, it is the address of the UI in the network `outside`. `docker network inspect oas-waf_outside` shows its subnet.
- On the same host, with nginx or ntfy in a container behind a published port, it is usually the gateway of that container's own network.

The access log of the server shows the address. If the token or the access list stops a message, the page Notifications says so.

**Secrets:** the token for ntfy, the password for mail, the addresses of webhooks and the one for the sign of life can be entered and replaced, but no page shows them again. They are in `OAS_CONTROL_DATA_DIR/notify-secrets.json`, readable for the UI only and not encrypted, and not in the daily copies: enter them again after a restore without that file. A token or password is dropped when its server changes. Topics and mail addresses are in the database and so in its copies.

**Webhook:** a `POST` with this JSON. Fields may be added later; `version` changes when one gets another meaning.

```json
{
  "version": 1,
  "id": "attack:1798545540:begin",
  "occasion": "attack",
  "state": "begin",
  "title": "Attack wave: app.example.com",
  "text": "app.example.com: 31 requests from 2 addresses in 10 minutes, 30 blocked. Mostly: Search for weaknesses. As of 29.12. 14:03.",
  "time": "2026-12-29T13:03:00Z",
  "link": "https://appsec.example.com/events?view=list&site=app.example.com",
  "sites": ["app.example.com"],
  "kind": "Vulnerability Scanning",
  "events": 31,
  "blocked": 30,
  "senders": 2
}
```

`occasion` is `gone`, `attack`, `own`, `site`, `certificate`, `version`, `summary`, `test` or `limit` (more messages than fit into an hour), `state` is `begin`, `end` or `news`; an `attack` that goes on is `news` between the two. The `id` of a message is the same if it is tried again. `kind`, `events`, `blocked` and `senders` come with `attack` and `own`, `addresses` with them if the user ticked it, and `name` with `certificate` and `version`. `"*"` in `sites` stands for host names that no site has.

**A sign of life:** no program can report its own end. With an address under "Sign of life", such as a push monitor of Uptime Kuma, the UI calls it once a minute as long as it runs and requests are checked. The monitor says when the calls stop, also when the whole server is down.

### Traffic on the overview

The agent does not count requests, so the overview takes them from the nginx access logs. Write one log per site, named `<site>.access.log`, in the default `combined` format:

```nginx
server {
    server_name app.example.com;
    access_log /var/log/nginx/app.example.com.access.log;   # combined is the default format
    ...
}
```

Requests of the overview are those of the last 24 hours in half hours; the page Statistics below Events has longer times.

Mount the log directory read-only into the UI and point `OAS_CONTROL_NGINX_LOG_DIR` at it:

```yaml
    environment:
      OAS_CONTROL_NGINX_LOG_DIR: /nginx-logs
    volumes:
      - /path/to/nginx/logs:/nginx-logs:ro
```

The UI must be able to read the files (UID 10001). Give it a group that may read the logs with `group_add` (for example the group nginx writes them with, often `adm`), rather than making the logs readable for every user on the host: they contain source addresses and request lines. It reads new lines every 15 seconds and remembers its position and the first bytes of each file, so a restart neither loses nor repeats lines as long as the files stay in place. A file that is replaced or truncated (log rotation, also `copytruncate`) is read again from its start; lines written to the old file after the last read are not counted, and rotated files (`.1`, `.gz`) are not read. If a file cannot be read (for example after a rotation that creates it without read access for the UI), the overview and the page Statistics say so. Other files in the directory, such as `access.log` or error logs, are ignored. On the first start the UI reads each file once from the beginning and counts the lines of the last `OAS_CONTROL_RETENTION_DAYS`.

The overview does not mark periods it could not read: requests in a log that was unreadable and then rotated away are missing from the counts without a note once the new file can be read.

The site of a request is the name of its log file; for events it is the requested host name, or the rule when the event has none. Events count as "let through by exception" when the agent overrode its verdict because of an exception (`waapOverride` Accept or Ignore), as "blocked" when it prevented the request, and as "found, not blocked" otherwise.

### nginx

The Sites page edits two things in nginx: the sites themselves, and, on its tab "Access lists", the lists of addresses they use. A host added in the form is one file, `<host>.conf`, in a directory that belongs to the UI, beside `00-oas-waf-control.conf` with the websocket `map`. Existing files and access lists are only touched if you mount their directories and change them in the UI.

The UI does not reload nginx itself: `contrib/nginx-reload-watcher.sh` runs in the nginx container and does two things for every change:

1. **Test first.** It copies the whole configuration, as nginx reads it from `nginx.conf` on, into a temporary directory, puts the change in and runs `nginx -t` on the copy. It refuses a change that does not pass, one that gives two server blocks the same host name, and one to a file nginx does not load. No file nginx reads has been touched until then, so a restart of nginx at that moment finds only the old, working files.
2. **Then load.** Only after that the UI writes the files. The watcher runs `nginx -t` again, reloads, and checks that nginx replaced its worker processes the way it does when it loads a configuration. If nginx does not load the change, or no answer comes within 45 seconds, the UI puts the previous files back, has nginx reload them and shows nginx's message. The same happens with a change cut off by a crash of the UI, at its next start; give both containers a restart policy. Until the watcher confirms that reload, the UI keeps trying, says so on the page and makes no other change. Files that someone else changed in the meantime are left as they are.

The files are compared once more before they are written: a file that someone else edited during the test is left as it is, and the change is refused.

"Test only" in the forms runs the first step and stops. The test finds what `nginx -t` finds: wrong directives and addresses, missing files and certificates, upstream names that do not resolve. It cannot know whether an upstream answers or whether a rule does what you meant. Warnings from nginx are shown after saving. An edit or removal based on an outdated page is refused. Connections that are already open, such as websockets, stay with the old worker processes until they are closed, as after every nginx reload; `worker_shutdown_timeout` limits how long.

An include with `..` in its path, or with a pattern for hidden files such as `.*`, cannot be tested safely, so every change is refused while your configuration has one; write the full path instead. `nginx.conf` itself and files included outside of its `http` and `stream` blocks cannot be changed through the UI at all: a configuration could load modules there. The copy is made in `/tmp` of the nginx container and removed after the test. If that is not writable there, set `WATCH_TMP` in its environment to a directory that is. The copy holds your configuration files for that moment, readable for root only; certificates and keys are linked, not copied. Log files keep their real paths, and `nginx -t` opens them: a test of a site with a new log file may leave that file behind, empty.

A configuration can pass the test and still fail to load, for example because another process holds a port; nginx then keeps running the old one and writes the reason to its error log. The watcher waits 15 seconds for the new worker processes (`WATCH_RELOAD_TIMEOUT` in its environment; keep it well below the 45 seconds of the UI) and otherwise reports the change as not loaded, so it is undone. It looks for them in `/proc`, so it has to run in the nginx container.

**Existing sites:** a server block for an exact host name takes precedence over one with a wildcard or a regular expression. If such a block of yours serves `app.example.com` today, a proxy host of that name takes over its traffic, with the upstream and the access rule chosen in the form. nginx does not warn about this; it only reports two blocks with the same name. The other way round, removing a proxy host removes only its block: if such a block (or nginx's default server) matches the name, it answers again, with its own upstream and access rule. To take a name offline, also check those blocks and the DNS entry.

**Names without a site:** if no server block on a port is marked `default_server`, nginx sends requests for unknown names to the first block it reads, which can be a proxy host. Its upstream and access rule then apply to them. Define the default yourself if you have none on ports 80 and 443, for IPv4 and IPv6, for example:

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;  # nginx 1.19.4 or later
    waf_silent on;            # no answer to what the agent blocks
    waf_body off;             # the head alone decides, as nothing here reads a body
    client_max_body_size 0;   # no 413 for a long body, which nobody reads here
    error_page 301 400 403 404 405 414 494 497 500 501 502 503 504 505 /none;  # what nginx refuses itself

    location / { try_files /none @unknown; }
    location @unknown { return 444; }

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/acme;
        try_files $uri @unknown;
    }
}
```

- **Examined first.** Scanners ask for the bare address or for made-up names. nginx answers a `return` before it asks the agent, so with `return 444;` alone in the server block there would be no event and nobody to ban. `try_files` comes after the agent. There must be no file `/none`, so every request goes on to `@unknown`, where `return 444;` closes the connection without sending a byte. The agent examines them with the default rule, if `waf on;` holds there.
- **Blocked requests.** With `waf_silent on;`, the connection is closed for what the agent blocks too, without the page and the number of the policy. This directive and `waf_body` need the nginx module of 1.0.0-rc.8 or later; with an older one, nginx does not start.
- **Requests with a body.** Nobody reads the body here, so an attack that only the body shows is not found. With `waf_body off;` the agent decides by the address and the headers, so a request for `/.env` and the like gives an event with a body too. Use it only where nothing reads a body.
- **Known sites** need a server block of their own on port 80 for the redirect. The form writes one, unless "Redirect HTTP to HTTPS" is off; then the connection is closed. For a file of your own and for a moved site, see to it yourself. The redirect itself is not examined; whoever follows it is, on port 443. For a site where that matters, `location / { try_files /none @https; }` and `location @https { return 301 https://$host$request_uri; }` examine it as well.
- **The first certificate** of a name (HTTP-01, `certbot certonly --webroot`): the form writes a site only with a certificate that is there, so until then the name is unknown, and the last `location` above answers the challenge from `/var/www/acme`. Mount that folder into nginx, as the commented line in [deploy/compose.yaml](deploy/compose.yaml) does. Anything that is not there is closed like the rest.
- **Renewals.** Once the site is there, its redirect sends the challenge on to port 443, and Let's Encrypt follows it. Put `location ^~ /.well-known/acme-challenge/ { root /var/www/acme; }` into the field for extra `location` blocks inside `server`, or use DNS-01, which needs none of this.
- **From an earlier version:** the `nginx.conf` of `deploy/` redirected every name on port 80. Before you take over the new one, give each site that has no server block on port 80 its own, also the UI in `conf.d/oas-waf-control.conf`.

**HTTPS upstreams:** nginx does not verify the certificate of an `https://` upstream unless told to, so the connection is encrypted, but the other side is not authenticated. If the way to the upstream is not trusted, set `proxy_ssl_verify on;` and `proxy_ssl_trusted_certificate` (and `proxy_ssl_name` if needed) in the `http` block or in your own template.

**New nginx versions:** the menu, this page and the Settings page show which nginx runs and whether it is the newest stable version. This page also says when nginx.org has a newer release of the same branch (1.30.x), or that the stable branch has moved on (1.30 to 1.32; for mainline, 1.31 to 1.33), after which the old branch normally gets no more fixes. For this the UI reads nginx.org's public download page twice a day; it sends nothing about your installation. It needs a network with internet access for that, which the networks in `deploy/` do not give it; without one the page says that it could not check. `OAS_CONTROL_NGINX_UPDATE_CHECK=0` turns it off. Builds of a distribution, such as `nginx/1.24.0 (Ubuntu)`, are not compared, because they get fixes without a new number. The UI never updates nginx itself: the module of OAS WAF must be built for exactly the version you run, otherwise nginx does not start. The image `ghcr.io/oas-waf/oas-nginx` has both; [Updating](#updating) describes the update.

**Who you trust with this:** nginx includes every `*.conf` file in the directory, so whoever can write there can configure nginx, for all sites and not only for the hosts listed in the UI, and can also answer in the watcher's place. Give only the UI write access, and turn the feature on only if you accept that a compromised UI could change nginx's configuration. The checks in the form protect against mistakes and against values that add directives, not against someone who can write files there.

1. Create the directory on the host, writable for the UI (UID 10001):

   ```sh
   mkdir -p /path/to/nginx/oas-waf-control && chown 10001 /path/to/nginx/oas-waf-control
   ```

   The watcher writes its answers there too. If your nginx container runs with `cap_drop: ALL`, its root user may not write to a directory of another user, so share the directory through the group instead: `chown 10001:0 /path/to/nginx/oas-waf-control && chmod 2775 /path/to/nginx/oas-waf-control`.

2. nginx: mount the directory and the watcher, include the directory in the `http` block, and start the watcher next to nginx:

   ```yaml
     nginx:
       volumes:
         - /path/to/nginx/oas-waf-control:/etc/nginx/oas-waf-control
         - /path/to/oas-waf-control/contrib/nginx-reload-watcher.sh:/usr/local/bin/nginx-reload-watcher.sh:ro
       command: ["/bin/sh", "-c", "sh /usr/local/bin/nginx-reload-watcher.sh /etc/nginx/oas-waf-control & exec nginx -g 'daemon off;'"]
   ```

   If your image starts nginx through its own entrypoint script, start the watcher there instead, in the background before nginx. The watcher neither reads nor writes through links in the directory, so it cannot be used to overwrite files elsewhere in the container; apart from the directory it writes only the temporary copy for the test.

   ```nginx
   http {
       ...
       include /etc/nginx/oas-waf-control/*.conf;
   }
   ```

3. The UI: mount the same directory read-write and the certificates read-only (the whole Let's Encrypt directory, because `live/` links into `archive/`):

   ```yaml
     oas-waf-control:
       environment:
         OAS_CONTROL_PROXY_CONF_DIR: /proxy-hosts
         OAS_CONTROL_PROXY_CERT_DIR: /certs/live
         OAS_CONTROL_PROXY_CERT_PATH: /etc/letsencrypt/live   # the same directory as nginx sees it
       volumes:
         - /path/to/nginx/oas-waf-control:/proxy-hosts
         - /path/to/letsencrypt:/certs:ro
   ```

The UI reads only `fullchain.pem` (to list the names a certificate covers) and never opens a private key. The read-only mount alone does not prevent it, though; file permissions do. certbot normally keeps the key files readable for root only (0600) and, on many systems, `live/` and `archive/` closed to other users as well. If the form lists no certificates, let the UI's user enter these two directories (`chmod 0755`), and leave the key files as they are. Then check that the keys are out of its reach, including the older ones in `archive/`. This must print no `READABLE` line:

```sh
docker compose exec oas-waf-control sh -c 'n=0; for f in /certs/live/*/privkey*.pem /certs/archive/*/privkey*.pem; do [ -e "$f" ] || [ -L "$f" ] || continue; n=$((n+1)); cat "$f" >/dev/null 2>&1 && echo "READABLE: $f"; done; echo "$n key files checked"'
```

`0 key files checked` means it found none: the path is different, or the two directories are still closed to the UI's user.

The built-in template writes a plain server block: `listen 443 ssl` with HTTP/2, the certificate, `access_log <OAS_CONTROL_PROXY_LOG_DIR>/<host>.access.log combined` (so the overview counts the site), the access rule, the usual proxy headers (`X-Forwarded-For` holds the client address alone, as nginx sees it: a value the client sends is replaced, so an application that reads the first entry cannot be told another address; sites written by earlier versions get this with their next save) and optionally a redirect from HTTP and a request body limit. Access defaults to private networks only (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, loopback and fc00::/7). This relies on nginx seeing the real client address: if clients reach nginx through Docker's userland proxy or another proxy, they all appear as a private address (172.16.0.0/12 includes Docker's networks), so run nginx with host networking or set up `real_ip`. The built-in template uses `http2 on;`, which needs nginx 1.25.1 or later. With `OAS_CONTROL_PROXY_ACCESS` you offer your own snippets instead, for example `LAN only=/etc/nginx/snippets/lan-only.conf; Admins=/etc/nginx/snippets/admin-only.conf`; the first is the default, and "Public" is always offered.

If your server blocks look different (own `listen` snippets, security headers), give the UI your own template with `OAS_CONTROL_PROXY_TEMPLATE`: a Jinja2 file (run in a sandbox) with the variables `host`, `upstream`, `cert_path`, `log_dir`, `access` (the access directives), `access_key` (the primary access key), `access_keys` (list of all chosen access keys), `redirect_http`, `websockets`, `max_body`, `custom_location`, `custom_server`, `http3` (true or false), and for the options below `server_options` (directives for the HTTPS `server` block), `location_options` (for `location /`), `host_header` (the value for `proxy_set_header Host`), and `waf` and `agent_down`, which are a part of `server_options` too. If a host uses an option and your template lacks the variable it needs, the form says so and does not save. Each site says whether nginx asks the agent, so your template needs `server_options`, or `waf {{ waf }};` of its own. Keep `proxy_set_header` lines in `location /`, and `add_header`, `proxy_hide_header`, `error_page` and `auth_request_set` in the `server` block: nginx drops those of the `server` block for a `location` that has one of its own, which could turn off an option. The standard fields are checked against strict patterns (`OAS_CONTROL_PROXY_CERT_PATH` and `OAS_CONTROL_PROXY_LOG_DIR` are taken as you set them); the optional Advanced fields (`custom_location` inside `location /` and `custom_server` inside the HTTPS `server` block) accept raw nginx directives, are checked for balanced braces and quotes, and are validated by `nginx -t` with automatic rollback on failure. Note that the selected Access rule is placed inside `location /` only, so any extra `location` block added via `custom_server` does not inherit it and must declare its own access directives. If you use a custom `OAS_CONTROL_PROXY_TEMPLATE`, include `{{ custom_location | indent(8) }}` and `{{ custom_server | indent(4) }}` (guarded with `{% if ... %}`) to enable those fields. New hosts are checked with the default until you give them protection settings of their own.

**Options for a site:** in the form, for new sites and for those [moved there from a file](#moved-sites).

- *OAS WAF*: whether OAS WAF checks the requests (`waf on;` or `waf off;`), and what nginx does if it does not answer (`waf_agent_down`). What happens to an attack is chosen in the list of sites.
- *HTTP/3*: see [below](#http3).
- *HTTPS only (HSTS)*: for this site for two years (the default for a new site), or with all subdomains and for the browsers' preload list; "Off" leaves it out. Browsers remember it, so turning it off here does not take it back.
- *Show inside other pages* (`X-Frame-Options`) and *Ask search engines not to list this site* (`X-Robots-Tag`). The UI's header replaces one the application sends.
- *Send the host name of the upstream*: for an application that answers only to its own name; it gets the site's name in `X-Forwarded-Host`.
- *No request buffering*, *no response buffering*: for large uploads and live output. The agent still inspects request bodies.
- *Sign-in* and *Client certificate*: see below. Until you have set them up, the form shows how.

**Sign-in:** nginx can ask a service about every request (`auth_request`) and send people who are not signed in to its page. Tell the UI which services you run:

```yaml
  oas-waf-control:
    environment:
      OAS_CONTROL_PROXY_SIGN_IN: "Authelia=authelia http://authelia:9091; Google=oauth2-proxy http://oauth2-proxy:4180"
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
- The agent inspects requests before and after the sign-in, and those to the service's pages.
- Authelia, tinyauth and oauth2-proxy were tested with the real services, authentik only with a stand-in.

**Client certificates:** `OAS_CONTROL_PROXY_CLIENT_CA: "Staff=/etc/nginx/ca/staff.pem"` names one or more certificate authorities (the path as nginx sees it). A site can then ask for a certificate from one of them; without one, nginx answers 400. The application gets the result in `X-SSL-Client-Verify` (`SUCCESS` or `NONE`) and `X-SSL-Client-S-DN`. The form refuses to ask for one if the same server block also listens without TLS, because nothing is checked there. With *Also let requests without a client certificate through*, it has to check the first of them itself. What is said above about the user's headers in your own `location` blocks, and about direct access to the application, goes for these two as well. Use nginx 1.26.3, 1.27.4 or later for this: older ones could accept a certificate on a second site that was checked for the first ([CVE-2025-23419](https://nginx.org/en/security_advisories.html)).

<a id="http3"></a>
**HTTP/3** uses UDP instead of TCP, which helps on poor connections. Browsers open a site over HTTP/2 first, read in the `Alt-Svc` header that it offers HTTP/3, and change over by themselves. To set it up:

1. Use the image `ghcr.io/oas-waf/oas-nginx`. Its module also tells the agent the host name of requests over HTTP/3.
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

4. Set `OAS_CONTROL_PROXY_HTTP3: "1"` for the UI and recreate its container. The form then offers HTTP/3 for every site.

Notes:
- The UI cannot check steps 1 to 3. nginx's test shows only some mistakes, such as a second `reuseport`.
- A reload of nginx can stop uploads that run over HTTP/3, and the UI reloads nginx with every change of a site or access list. Over HTTP/2 they go on. Leave HTTP/3 off for sites with large uploads from a browser.
- For a moved site, the UI adds a `quic` listener next to each of its `listen` directives with `ssl`. Over HTTP/3, `$http_host` can be empty. If the site answers by it (`if`), or reads it and also passes it on (`proxy_set_header Host`), the form refuses and says what to use instead ([How it works](#how-it-works) has the lines). It does not see comparisons outside of the site, such as a `map`, or in files it cannot read.
- With your own `OAS_CONTROL_PROXY_TEMPLATE`, `server_options` then also has `listen 443 quic;`, `listen [::]:443 quic;` and the `Alt-Svc` header for port 443. If your template listens elsewhere or has `quic` lines of its own, leave the choice off in the form.
- Turned off again, browsers that remember the offer (one day) try HTTP/3 once more and then go on over HTTP/2.

The UI serializes its changes within its process; run it with one worker (as the image does).

To also see and edit existing hand-written `.conf` files (for example in nginx's `conf.d/`), mount that directory into **both** nginx (included in `http { ... }`, so `nginx -t` actually tests every edit) and the UI, and set `OAS_CONTROL_PROXY_EXTRA_CONF_DIR` (explicit opt-in; without it, the UI continues to touch only files it created):

```yaml
  nginx:
    volumes:
      - /path/to/nginx/conf.d:/etc/nginx/conf.d:ro   # included in nginx.conf (`include /etc/nginx/conf.d/*.conf;`)
  oas-waf-control:
    environment:
      OAS_CONTROL_PROXY_EXTRA_CONF_DIR: /nginx-conf-d
    volumes:
      - /path/to/nginx/conf.d:/nginx-conf-d    # :ro for view-only, or writable for UID 10001 to edit
```

Existing files are edited as text, with their comments. Notes:
- If nginx sees the directory somewhere else than `/etc/nginx/conf.d`, set `OAS_CONTROL_PROXY_EXTRA_CONF_PATH` to that path. If it is wrong, the test says that nginx does not load the file, and nothing is written.
- Editing requires UID 10001 to have write access to both the directory and the file; saved files are replaced atomically (becoming owned by UID 10001, keeping the file mode, with Unix LF line endings).
- Symlinks in `OAS_CONTROL_PROXY_EXTRA_CONF_DIR` (such as a `sites-enabled` layout) are listed as read-only (`symlink`) and never read or overwritten.
- Files serving the UI's own host or defining `default_server` cannot be removed from the UI, and edits that remove the UI's host are refused.
- The Access column names an access list only when the file includes exactly that one, in `location /` or for the whole server block, and has no other access rules. It says *Public* only when the file has no access rules and includes no file the UI cannot read (only files in `OAS_CONTROL_PROXY_ACCESS_DIR` are read). Anything else is *Own rules*: check the file.

**Removing a site** takes its protection settings along: its rules, and the practices, triggers and exceptions that nothing else uses. The page says first what goes. Exceptions for several sites stay, and so do a rule with a pattern such as `*.example.com` while it fits another site, and the settings of a host that another file still serves, also by a pattern. What was kept about the state of the site and its own thresholds for notifications go as well; events and counts of requests stay. nginx comes first: if the policy cannot be written then, the page says so and offers to try again.

**Settings without a site** are protection settings for which nginx has no site here. They stand folded below the list of sites, have no state and count nowhere as a site. Nothing removes them by itself: another nginx may serve the site, or its file cannot be read here.

<a id="moved-sites"></a>
**Moving a site to the form:** "Move to form" shows the existing file and the new one side by side. The new file has exactly the same directives in the same blocks. The form then holds the host name, upstream, certificate, access list, body limit and buffering; everything else (listeners, headers, log files, further locations, includes the UI does not know) stays as it was written, in the fields for custom directives, and `OAS_CONTROL_PROXY_TEMPLATE` is not used for such a host. The UI moves one site at a time, and only when you confirm it. It refuses, and says why, if the form cannot hold a file: more than one server block or host name, a default server, a certificate outside `OAS_CONTROL_PROXY_CERT_PATH`, or access rules that are not one of the access lists. nginx answers a name it does not know with the first server block it loads, unless one is marked `default_server`; moving a file can change which one is first, so the page warns if it does not see such a mark for every address and port of the site.

A moved site then has the options of the form as well. Where its file or an included one already sets something, such as HSTS, the form shows it as "As written".

- What you choose takes the place of the same directive in the site's own text. nginx would otherwise refuse some of them, and send others twice.
- If the directive stands in an included file (say `security-headers.conf`), the UI copies the other lines of that file into the site and takes out the `include`. Later changes to the file no longer reach this site. The file itself and other sites stay as they are.
- For that, the UI must be able to read the included files: it reads single files in `OAS_CONTROL_PROXY_ACCESS_DIR`. If a site includes others, it keeps working, but the form does not save an option for it and names the file.
- If you turn "Send the host name of the upstream" off again, the UI writes `proxy_set_header Host $host;`, whatever the file said before.
- The redirect from HTTP and websockets stay where the file has them.

**Access lists:** these are files that hold nothing but `allow` and `deny` lines, for a site to `include` in `location /`. To see and edit them, mount their directory into the UI as well:

```yaml
  nginx:
    volumes:
      - /path/to/nginx/snippets:/etc/nginx/snippets:ro
  oas-waf-control:
    environment:
      OAS_CONTROL_PROXY_ACCESS_DIR: /nginx-snippets
      OAS_CONTROL_PROXY_ACCESS_PATH: /etc/nginx/snippets   # the same directory as nginx sees it (this is the default)
    volumes:
      - /path/to/nginx/snippets:/nginx-snippets   # writable for UID 10001 to edit
```

- The page shows each list with its addresses, notes and the sites that use it. A change counts for all of these sites. A list that is used cannot be removed until it is removed from those sites first. Other files in the directory are not listed and not changed.
- Saving writes the file anew: the comments above the first rule become its description, a comment beside or above a rule becomes its note.
- Every list can be picked under Access in the form, besides those from `OAS_CONTROL_PROXY_ACCESS`. A site can also combine more than one access list: allowlists combine as a union, while blocklists and explicit `deny` entries take precedence and subtract from the allowed addresses (blocklists with `allow` exceptions cannot be combined). Combined rules are written directly into the site's file and refreshed atomically whenever any of those lists is edited in the UI; editing a list file directly on the host outside the UI does not update combined sites until saved in the UI.
- A list that allows everyone else is written without `allow all;`: nginx allows whoever no rule names, and that line would switch off all rules after it. Lists saved before 0.19.1 have it until you save them again.
- A change that would deny your own address is refused if the site of the UI uses the list. If the UI does not see that, because its site is configured somewhere else, it asks before it saves a list that stops allowing you. It also asks if you give the host of the UI another access list whose rules it cannot read.
- A list can follow the admin devices of the settings: it then allows the same addresses, denies everyone else, and changes with it. While a list does not have the newest addresses yet, this page and the Settings page say so; if nginx does not take the change over, the UI tries again every minute. An empty admin list is not taken over, it would deny everyone.

Whoever can sign in to the UI can change these files, and with them who reaches your sites.

### Environment variables

The UI does not start with a name of a version before 1.0.0, such as `BASE_URL`, and says which one takes its place.

| Variable | Default | Meaning |
|---|---|---|
| `OAS_CONTROL_BASE_URL` | (required) | Public address of the UI, e.g. `https://appsec.example.com`: scheme and host, a port if it is not the usual one, and no path. Forms are only accepted from this origin. Another value stops the start, also `http://` for anything but the computer itself, because browsers keep the UI's cookies only over HTTPS. |
| `OAS_CONTROL_ADMIN_ALLOW` | empty | Comma-separated addresses and CIDR networks allowed to use the UI. Taken over into the settings as long as the list there is empty, so on the first start; then managed in the settings, under Admin devices. Entries with the same name are shown as one device. An entry that is not an address or network stops the start, as in `OAS_CONTROL_ADMIN_ALLOW_OVERRIDE` and `OAS_CONTROL_TRUSTED_PROXIES`. |
| `OAS_CONTROL_ADMIN_ALLOW_OVERRIDE` | empty | If set, replaces the stored list for the UI. Use it to regain access. nginx access lists that follow the admin list keep following the stored list. |
| `OAS_CONTROL_TRUSTED_PROXIES` | empty | Addresses or networks of reverse proxies whose `X-Real-IP` header is trusted. |
| `OAS_CONTROL_POLICY_PATH` | `/etc/oas/local_policy.yaml` | Policy file. |
| `OAS_CONTROL_AGENT_CONTAINER` | `oas-agent` | Name of the agent container whose logs are read. |
| `OAS_CONTROL_DOCKER_HOST` | `tcp://socket-proxy:2375` | Docker socket proxy. |
| `OAS_CONTROL_TUNING_URL` | empty | Address of `oas-learnd`, such as `http://oas-learnd`, for learning levels and suggestions. Empty: the agent learns alone. |
| `OAS_CONTROL_TUNING_TENANT` | the one of `oas-agent` and `oas-learnd` | The tenant in the learning service. Set it only if `TUNING_TENANT` of the agent is set, to the same value. |
| `OAS_CONTROL_DATA_DIR` | `/data` | Database, its daily copies (`backups`), policy backups, session key and the built-in users (`htpasswd`). |
| `OAS_CONTROL_RETENTION_DAYS` | `90` | How long events are kept, in days (at least 1). |
| `OAS_CONTROL_AGENT_LOG_RETENTION_DAYS` | `30` | How long every line the agent logs is kept for the Status page, in days (at least 1). |
| `OAS_CONTROL_AUDIT_RETENTION_DAYS` | `365` | How long the audit log is kept, in days (at least 1): who changed what in the UI, and who signed in. |
| `OAS_CONTROL_BACKUP_KEEP_DAYS` | `3` | How many daily copies of the database and the built-in users are kept in `OAS_CONTROL_DATA_DIR/backups`, see [Backups](#backups). `0` turns them off. |
| `OAS_CONTROL_AUTH_FILE` | empty | htpasswd file with bcrypt entries, managed outside the UI. When set, the UI takes its users from there and the page Users cannot change them. When empty, the UI keeps its users in `OAS_CONTROL_DATA_DIR/htpasswd`. |
| `OAS_CONTROL_PASSWORD_LOGIN` | `1` | `0` turns the sign-in with a password of this UI off. Needs `OAS_CONTROL_OIDC_ISSUER`. |
| `OAS_CONTROL_OIDC_ISSUER` | empty | Address of the OpenID Connect provider, see [Sign-in with OpenID Connect](#sign-in-with-openid-connect). Empty: no such sign-in. |
| `OAS_CONTROL_OIDC_CLIENT_ID` | empty | Client ID of this UI at the provider. |
| `OAS_CONTROL_OIDC_CLIENT_SECRET` | empty | Client secret. `OAS_CONTROL_OIDC_CLIENT_SECRET_FILE` names a file with it instead, for example a Docker secret. |
| `OAS_CONTROL_OIDC_GROUPS` | empty | Comma-separated groups whose members may use the UI. This or `OAS_CONTROL_OIDC_USERS` is required. |
| `OAS_CONTROL_OIDC_USERS` | empty | Comma-separated user names that may use the UI. `*` lets in everybody the provider lets through. |
| `OAS_CONTROL_OIDC_LABEL` | `single sign-on` | Name of the provider on the sign-in button. |
| `OAS_CONTROL_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim with the user name. `email` counts only if the provider says that the address is verified. |
| `OAS_CONTROL_OIDC_GROUPS_CLAIM` | `groups` | Claim with the groups. |
| `OAS_CONTROL_OIDC_SCOPES` | empty | Scopes to ask for, separated by spaces. Empty: `openid profile`, `groups` if the provider offers it, and `email` if that is the user name claim. |
| `OAS_CONTROL_CROWDSEC_LAPI_URL` | empty | CrowdSec local API, e.g. `http://crowdsec:8080`. |
| `OAS_CONTROL_CROWDSEC_BOUNCER_KEY` | empty | Bouncer key for the local API (`cscli bouncers add oas-waf-control`). With an `http://` URL the key is sent unencrypted, so use plain HTTP only on a private Docker network; use `https://` for a LAPI on another host. The key only reads decisions. |
| `OAS_CONTROL_GEOIP_DB` | empty | MaxMind DB file for the country of source addresses, such as GeoLite2 Country or City or DB-IP's IP to Country Lite, see [Countries](#countries). Empty: no countries. |
| `OAS_CONTROL_NGINX_LOG_DIR` | empty | Directory with the nginx access logs (`<site>.access.log`, combined format) for the request counts on the overview. Empty: the overview shows attacks only. |
| `OAS_CONTROL_NGINX_ADDRESS` | empty | Where OAS WAF Control reaches nginx, such as `oas-nginx` or `http://10.0.0.1:8080`, to ask [sites without visitors](#find-outages). Empty: the address from which nginx brings the requests to this interface. |
| `OAS_CONTROL_PROXY_CONF_DIR` | empty | Directory the UI writes its hosts into (read-write mount, included by nginx). Empty: the Sites page shows the sites of the policy file only and explains the setup. |
| `OAS_CONTROL_PROXY_EXTRA_CONF_DIR` | empty | Optional second directory of existing hand-written nginx `.conf` files (for example `conf.d`) to view and, when writable for UID 10001, edit and reload via the watcher. |
| `OAS_CONTROL_PROXY_EXTRA_CONF_PATH` | `/etc/nginx/conf.d` | The same directory as nginx sees it. |
| `OAS_CONTROL_PROXY_ACCESS_DIR` | empty | Optional directory with access lists (files with only `allow` and `deny` lines) to view and, when writable for UID 10001, edit. |
| `OAS_CONTROL_PROXY_ACCESS_PATH` | `/etc/nginx/snippets` | The same directory as nginx sees it, used in `include`. |
| `OAS_CONTROL_PROXY_CERT_DIR` | empty | Directory with one subdirectory per certificate holding `fullchain.pem` (certbot's `live/`), as the UI sees it. |
| `OAS_CONTROL_PROXY_CERT_PATH` | `OAS_CONTROL_PROXY_CERT_DIR` | The same directory as nginx sees it, used in `ssl_certificate`. |
| `OAS_CONTROL_PROXY_LOG_DIR` | `/var/log/nginx` | nginx's log directory, used in `access_log`. |
| `OAS_CONTROL_PROXY_ACCESS` | empty | Access choices as `Label=/path/to/snippet.conf; ...`. Empty: private networks only, or public. |
| `OAS_CONTROL_PROXY_SIGN_IN` | empty | Sign-in services as `Label=kind http://address:port; ...`, kind one of `authelia`, `authentik`, `oauth2-proxy`, `tinyauth`. |
| `OAS_CONTROL_PROXY_HTTP3` | empty | `1` offers HTTP/3 in the form, once nginx is [set up](#http3) for it. |
| `OAS_CONTROL_PROXY_CLIENT_CA` | empty | Authorities for client certificates as `Label=/path/to/ca.pem; ...`, as nginx sees the files. |
| `OAS_CONTROL_PROXY_TEMPLATE` | empty | Jinja2 template for the server blocks instead of the built-in one. |
| `OAS_CONTROL_UPDATE_CHECK` | `1` | Look for a newer version of OAS WAF on GitHub twice a day; `0` turns it off. See [Updating](#updating). |
| `OAS_CONTROL_NOTIFY_ALLOW` | empty | Comma-separated networks where messages may go although the UI is in them itself, and private ones where webhooks may go, see [Notifications](#notifications). |
| `OAS_CONTROL_NGINX_UPDATE_CHECK` | `1` | Look for newer nginx versions on nginx.org twice a day when `OAS_CONTROL_PROXY_CONF_DIR` is set; `0` turns it off. |
| `TZ` | `Europe/Zurich` | Time zone for displayed times, the end of an exception and the periods of the overview. `compose.yaml` does not start without it. |

### Users and passwords

The UI always asks for a sign-in: with a user name and password, or through a provider you set up ([Sign-in with OpenID Connect](#sign-in-with-openid-connect)). It keeps its own users in `OAS_CONTROL_DATA_DIR/htpasswd` (bcrypt). If that file is missing on start, the UI creates it with one user, `admin-` and six random characters, and a random password of 16 characters, and prints both once to its log. Every user can do everything.

The page Users in the settings (also behind your user name in the side bar) changes your password and your user name, and adds or removes users. Each change asks for your current password; a wrong one counts as a failed sign-in. A password needs at least 12 characters, at least one of them neither a letter nor a digit, and at most 72 bytes. A new password ends your other sessions; the one you use stays signed in. You cannot remove yourself, so one user always remains.

Forgotten password, for the UI's own users (`OAS_CONTROL_AUTH_FILE` not set): stop the UI, delete `/data/htpasswd` and start the UI again; it creates a new user and prints it to the log. Stop it first, so that no change on the page Users can write the old users back. `docker compose run` uses the volume your project mounts at `/data`, whatever its name:

```sh
docker compose stop oas-waf-control &&
  docker compose run --rm --no-deps --entrypoint rm oas-waf-control -f /data/htpasswd &&
  docker compose up -d --wait oas-waf-control &&    # returns once it is healthy
  docker compose logs oas-waf-control | grep -A4 "first start" | tail -5    # the newest one
```

The UI prints the credentials before the file is saved. If a start fails in between, the next start creates and prints new ones; if a log line was lost anyway, reset as above.

Users managed outside the UI: set `OAS_CONTROL_AUTH_FILE` to an htpasswd file with bcrypt entries (`htpasswd -B`) and mount its directory, not the file: many tools save a file by replacing it, and a container with only the file mounted keeps seeing the old version. The UI re-reads the file when it changes; a new password ends that user's sessions. Passwords longer than 72 bytes are cut to 72 bytes, as `htpasswd` does. The page Users then only shows a notice.

To move from `OAS_CONTROL_AUTH_FILE` to the page Users: stop the UI and leave the file unchanged until you are done. While the service still has `OAS_CONTROL_AUTH_FILE` and its mount, copy the file into the volume mounted at `/data`. Then remove `OAS_CONTROL_AUTH_FILE` and the mount from the service and start it with `docker compose up -d --wait`. Sign in and check that the page Users lists the users you expect.

```sh
docker compose stop oas-waf-control &&
  docker compose run --rm --no-deps --entrypoint sh oas-waf-control -c '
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

The UI keeps its session key in `OAS_CONTROL_DATA_DIR/session.key`.

### Sign-in with OpenID Connect

People can sign in to this UI through Authelia, authentik, Keycloak or another provider for OpenID Connect. This is about the UI itself; to put a sign-in in front of one of your sites, see `OAS_CONTROL_PROXY_SIGN_IN`.

1. Create a confidential client (an application) for the UI at the provider, with the authorization code flow and this redirect URI: `<OAS_CONTROL_BASE_URL>/login/oidc/callback`, for example `https://appsec.example.com/login/oidc/callback`.
2. Set the variables for the UI and recreate its container:

   ```yaml
   environment:
     OAS_CONTROL_OIDC_ISSUER: https://auth.example.com
     OAS_CONTROL_OIDC_CLIENT_ID: oas-waf-control
     OAS_CONTROL_OIDC_CLIENT_SECRET: ${OAS_CONTROL_OIDC_CLIENT_SECRET}
     OAS_CONTROL_OIDC_GROUPS: admins          # who may use the UI
     OAS_CONTROL_OIDC_LABEL: Authelia         # "Sign in with Authelia"
   ```

3. The UI itself has to reach the provider over HTTPS, by the same name as the browser. In the example stack all networks of the UI are internal, so attach it to one that leads there as well. For a certificate of your own authority, mount a file with the authorities and name it in `SSL_CERT_FILE`; it replaces the built-in list, so add the public ones if the UI looks for updates.

**Authelia:** `OAS_CONTROL_OIDC_ISSUER` is Authelia's address. The client:

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: oas-waf-control
        client_name: oas-waf-control
        client_secret: '$pbkdf2-sha512$...'   # authelia crypto hash generate pbkdf2 --variant sha512
        authorization_policy: two_factor
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris: ['https://appsec.example.com/login/oidc/callback']
        scopes: [openid, profile, groups]
```

**authentik:** create an application with an OAuth2/OpenID provider. `OAS_CONTROL_OIDC_ISSUER` is `https://auth.example.com/application/o/<slug>/`. Choose a signing key: without one, authentik signs with the client secret, which the UI refuses. The groups are part of the scope `profile`.

**Keycloak:** `OAS_CONTROL_OIDC_ISSUER` is `https://auth.example.com/realms/<realm>`; turn "Client authentication" on. Keycloak sends no groups by default: add a mapper of the type "Group Membership" with the claim name `groups` and "Full group path" off.

What to know:

- Everybody let in can do everything, like the UI's own users. Prefer `OAS_CONTROL_OIDC_GROUPS`: at some providers people can change their user name themselves, and `OAS_CONTROL_OIDC_USERS` compares just that name, in the same spelling.
- The admin list applies first. An address that is not on it reaches neither the sign-in nor the way back from the provider.
- A session lasts up to 12 hours, also if the provider removes the account or the group in the meantime. To end all of these sessions at once, change `OAS_CONTROL_OIDC_GROUPS` or `OAS_CONTROL_OIDC_USERS` and recreate the container.
- Signing out ends the sessions in this UI, not the one at the provider.
- The UI's own users stay as a way in when the provider is down. `OAS_CONTROL_PASSWORD_LOGIN: "0"` turns them off; set it only once the other sign-in works, and remove it to get back in.
- If a sign-in fails, the page says so in general words and the container log says why.

### Backups

Once a day the UI copies its database and, when it keeps its own users (no `OAS_CONTROL_AUTH_FILE`), `htpasswd` into `OAS_CONTROL_DATA_DIR/backups/<time in UTC>/`, and keeps the newest `OAS_CONTROL_BACKUP_KEEP_DAYS` copies (3 by default). The database copy is consistent: the UI takes it while it keeps running. Each copy is about as large as the database. If the volume has no room for a new copy, the oldest ones make place for it, but never the newest; if that is not enough, the Settings page says that the copy failed. Policy changes are backed up separately, before each change, in `OAS_CONTROL_DATA_DIR/policy-backups`. The passwords and tokens of the [notifications](#notifications) are not in the copies; the topics and mail addresses of the users are.

The copies lie on the same volume as the data, so they do not help when the volume is lost. Copy `backups/` somewhere else as well, for example with your host's backup or snapshots of the volume.

To restore a copy, stop the UI, put the files back and start it again. Take the newest copy from before the problem:

```sh
docker compose stop oas-waf-control &&
  docker compose run --rm --no-deps --entrypoint sh oas-waf-control -c '
    set -e
    ls /data/backups
    copy=/data/backups/2026-12-14T030000Z    # the one to restore
    rm -f /data/oas-waf-control.db-wal /data/oas-waf-control.db-shm
    cp "$copy"/*.db /data/oas-waf-control.db    # its name in copies from before 1.0.0 was another one
    if [ -f "$copy/htpasswd" ]; then cp "$copy/htpasswd" /data/htpasswd; fi
    rm -f /data/session.key    # ends every session: the copy does not know who signed out since
    chmod 600 /data/oas-waf-control.db /data/htpasswd 2>/dev/null || true' &&
  docker compose up -d --wait oas-waf-control
```

Then sign in and check the events, the admin devices and the users in the settings. Events and agent lines logged after the copy are read again from the agent's log as far as Docker still keeps it.

## Security

- Access is limited to the admin list, checked by the app on every request; requests from other addresses get 403. A change that would remove the address you are using is refused. Restricting the reverse proxy to your admin network as well is recommended.
- The UI asks for a user name and password on its own login page, which password managers can fill. Passwords are stored as bcrypt hashes; the first password is random and appears only in the container log. Sessions last 12 hours; signing out ends all sessions of that user, and changing a password ends that user's other sessions. After 5 failed sign-ins within 5 minutes, the client address is locked for 5 minutes; after 5 failed sign-ins for one user name, from any addresses, that name is locked for 5 minutes as well. If the user file cannot be read or has no bcrypt entry, the UI does not start; if it breaks later, nobody can sign in until it is fixed.
- The sign-in through OpenID Connect uses the authorization code flow with PKCE, state and nonce. The UI checks the signature of the ID token against the provider's keys and accepts only signatures made with a private key (RS, PS, ES and EdDSA). It talks to the provider over HTTPS only and does not keep the provider's tokens.
- Every form uses a CSRF token and is accepted only from `OAS_CONTROL_BASE_URL`.
- The UI only reads from Docker, through the socket proxy. It never gets the Docker socket itself.
- Run the UI as exactly one process (one container, one uvicorn worker, as the image does). Nginx changes, the login limit and the background jobs live in that process; a second one would run them twice.
- The image installs only the dependency versions and hashes in `requirements.txt`, on a base image pinned by digest.
- The learning service has no authentication of its own. Keep it on an internal network.
- Messages go only to addresses that are not beside the UI, see [Notifications](#notifications).
- Event data is escaped everywhere it is shown.

## Development

```sh
python3.13 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt -r requirements-build.txt
.venv/bin/pip install --no-deps --no-build-isolation -e .
.venv/bin/ruff check src tests dev && .venv/bin/ruff format --check src tests dev
.venv/bin/mypy src
.venv/bin/pytest
```

`requirements.txt` (image) and `requirements-dev.txt` (tests) pin every dependency with its hashes, `requirements-build.txt` the build backend (setuptools), so that the package is built without fetching anything unpinned. After a change to the dependencies in `pyproject.toml`, compile the first two again with Python 3.13 and pip-tools (`requirements-build.txt` comes from `requirements-build.in` the same way):

```sh
pip-compile --strip-extras --generate-hashes --allow-unsafe --no-emit-index-url -o requirements.txt pyproject.toml
pip-compile --strip-extras --generate-hashes --allow-unsafe --no-emit-index-url --extra dev -o requirements-dev.txt pyproject.toml
```

[dev/README.md](dev/README.md) describes a local stack with an agent, nginx and a test backend to run the UI against, and how to check with the agent what the UI writes into a policy.

## Thanks

OAS WAF began as a fork of [open-appsec](https://www.openappsec.io/) by Check Point Software Technologies, and the form of its policy files comes from there. Thank you for making it open source. OAS WAF is an independent project and not affiliated with Check Point.

## License

MIT, see [LICENSE](LICENSE).

Parts by others that come with the interface:

- The flags of the countries are from [flag-icons](https://github.com/lipis/flag-icons) 7.10.0 by Panayiotis Lipiridis, MIT, see [flags/LICENSE.txt](src/oas_waf_control/web/static/flags/LICENSE.txt).
- The fonts are Atkinson Hyperlegible Next and Mono by the Braille Institute, SIL Open Font License 1.1, see [fonts/OFL.txt](src/oas_waf_control/web/static/fonts/OFL.txt).
