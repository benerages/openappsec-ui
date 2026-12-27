# How the agent applies exceptions

Tested against open-appsec agent **1.1.38** with the NGINX attachment, using
the local stack in [`dev/`](../dev/README.md) and `dev/exception_matrix.py`.
The host `app.example.com` ran in `prevent-learn` mode with
`minimum-confidence: high`.

Each case added one v1beta1 exception, referenced it from the host's rule,
waited for the agent's "Web AppSec Policy Loaded Successfully" event and then
sent `GET /search?id=1' OR 1=1--` twice. Without an exception the request is
blocked (`403`, event `securityAction: Prevent`). The event reports
`matchedParameter: id`, `matchedSample: 1' or 1=1--` and
`waapIncidentType: SQL Injection`.

## Results (`action: accept`)

| Key | Value | Result |
|---|---|---|
| `url` | `/search` | allowed |
| `url` | `^/search$` | allowed |
| `url` | `/sea` | blocked |
| `hostName` | `app.example.com` | allowed |
| `hostName` | `^app\.example\.com$` | allowed |
| `hostName` | `app.exam` | blocked |
| `paramName` | `id` | allowed |
| `paramName` | `^id$` | allowed |
| `paramName` | `i` | blocked |
| `paramValue` | `1' or 1=1--` (the event's `matchedSample`) | allowed |
| `paramValue` | `1' OR 1=1--` (the raw value) | allowed |
| `paramValue` | `^1' or 1=1\-\-$` | allowed |
| `paramValue` | `or 1` | blocked |
| `sourceIp` | client address | allowed |
| `sourceIp` | `/16` range containing the client | allowed |
| `protectionName` | `SQL Injection` (the event's `waapIncidentType`) | blocked |
| `url` + `paramName` | `/search` + `id` | allowed |
| `url` + `paramName` | `/search` + `zzz` | blocked |
| `url` on the default rule, request to a host without its own rule | `/search` | allowed |
| `url` on the default rule, request to a host whose own rule has no exceptions | `/search` | allowed |
| `url` on the default rule, request to a host whose own rule has another exception | `/search` | blocked |
| `url` on the default rule and on the host's own rule, next to another exception | `/search` | allowed |
| `url` on the `app.example.com` rule, request to another host | `/search` | blocked |

"Allowed" means `200`, and the events carry `securityAction: Detect` and
`waapOverride: Accept`, so accepted requests are still logged.

## `action: suppressLog`

With `url: /search` the request is still blocked (`403`), and the agent writes
no event for it.

## `action: skip`, `drop`, and `accept` with a parameter

A second run used three requests to `/search`: `A` with the attack in `id`, `B` with a
harmless `id=1` and the attack in `q`, and `C` without an attack (`q=hello`).

| Exception | A | B | C | Events |
|---|---|---|---|---|
| none | 403 | 403 | 200 | `Prevent` for `id` and `q` |
| `skip`, `paramName: id` | 200 | 403 | 200 | A: `Detect` / `waapOverride: Ignore`; B: `Prevent` for `q` |
| `skip`, `paramName: id` + `paramValue: .*` | 200 | 403 | 200 | same as above |
| `accept`, `paramName: id` | 200 | **200** | 200 | `Detect` / `Accept` for `id` and `q` |
| `skip`, `url: /search` | 200 | 200 | 200 | `Detect` / `Ignore` |
| `drop`, `url: /search` | 403 | 403 | **403** | `Prevent` / `Drop` |
| `accept`, `sourceIdentifier: <client address>` | 200 | 200 | 200 | `Detect` / `Accept` |
| `accept`, `url: [/nope, /search]` | 200 | 200 | 200 | `Detect` / `Accept` |
| `accept`, `url: /nope` | 403 | 403 | 200 | `Prevent` |

- `skip` with a parameter condition leaves only that parameter uninspected; an attack in
  another parameter is still blocked. Without a parameter condition it skips the whole request.
- `accept` with a parameter condition lets the whole request through as soon as a parameter
  of that name is present, including an attack in another parameter.
- `drop` blocks every matching request, harmless ones too.
- Several values of one key match if any value matches ("in list"). The local policy has no
  negated conditions ("not equals", "not in list") and no "key exists"; in the agent source
  (`exceptions_section.cc`) an exception becomes `equals` conditions joined by `or` (values of
  one key) and `and` (keys). A parameter that only has to be present can be written as
  `paramName` plus `paramValue: .*`.
- Without its own source identifier settings, `sourceIdentifier` is the client address, the
  same as `sourceIp`.

## The host name as the client writes it

A site in `prevent-learn` mode with its own rule, requests to nginx with different `Host` headers:

| `Host` | Attack (no exception) | `drop` with `^app\.example\.com$` | `drop` with `(?i)^app\.example\.com\.?(:[0-9]*)?$` |
|---|---|---|---|
| `app.example.com` | 403 | 403 | 403 |
| `app.example.com:443` | 403 | **200** | 403 |
| `APP.example.com` | 403 | **200** | 403 |
| `app.example.com.` | 403 | **200** | 403 |
| `app.example.com:` (no number) | 403 | **200** | 403 |

The agent finds the rule in all cases, so attacks are blocked whatever the spelling. `hostName`,
however, is compared with the header as the client sent it. For an exception that lets something
through this is harmless (it does not apply, and the request is inspected), but a `drop` exception
can be avoided that way.

A request can also name two hosts: `GET https://app.example.com/ HTTP/1.1` with `Host: other.example.net`.
nginx goes by the request line (as the standard says) and serves `app.example.com`; the agent compares
`hostName` with the header. Attacks are still detected, and the right rule decides. But whatever the
pattern,

- a `drop` exception with a `hostName` condition does not apply,
- the other way round, an attack on a site can use an exception of the default rule (`Any`) that is
  meant for another host name.

Over HTTP/2 and HTTP/3, nginx itself refuses a request whose `:authority` and `host` differ. For
HTTP/1.1 this closes it, in every server block for HTTPS; clients that keep to the standard never send
two names:

```nginx
set $names "$host $http_host";
if ($names !~* "^([^ ]+) \1\.?(:[0-9]*)?$") {
    return 400;
}
```

For a site with HTTP/3, where `$http_host` can be empty, use this instead:

```nginx
set $names "$http3 $host $http_host";
if ($names !~* "^(h3 [^ ]+ |(h3)? ([^ ]+) \3\.?(:[0-9]*)?)$") {
    return 400;
}
```

With this check, pass the name on with `proxy_set_header Host $host;`. nginx keeps the empty `$http_host`
it has read here, so over HTTP/3 the application would get no name.

There is a second way to a wrong name. If no server block is marked `default_server`, nginx sends
requests for names it does not know to the first one it loads. The agent does not know the name either
and applies the default rule: measured with a site in `prevent-learn` mode and a default rule that only
detects, an attack with `Host: unknown.example.net` got through to the site. A server block of its own
for unknown names closes this for all sites, see `deploy/nginx/nginx.conf`.

The built-in template of the site form closes both: a site answers only to its own name. New sites have
this, and older ones after you save them again. Sites moved to the form keep their own directives, and
your own `PROXY_TEMPLATE` is used as it is: add the lines there yourself.

## HTTP/3

Tested with nginx 1.30.9 and the attachment at commit `4c88f638`: attacks over HTTP/3 are detected
and blocked like those over HTTP/1.1 and HTTP/2, and the right rule decides. But without a change to
the attachment the agent gets no host name: a browser sends only `:authority`, nginx makes a `Host` header of it for HTTP/2 but not
for HTTP/3, and the attachment reads that header. So over HTTP/3

- events have an empty `httpHostName`; the UI shows the rule instead,
- an exception with a `hostName` condition does not apply, and a `drop` exception with one is avoided.

The image `ghcr.io/benerages/openappsec-nginx` has the change: the attachment adds the
missing header, and then exceptions with and without `hostName`, `accept` and `drop`, work the same over
all three versions. With another image, do not turn on HTTP/3 for a site that depends on such an
exception, or attach the exception to the site's own rule and leave the condition out.

A reload of nginx can break connections over HTTP/3: in the test, uploads that were running stopped and
never finished, while those over HTTP/2 went on. The UI reloads nginx with every change of a site or
access list.

## Only two fields and two values

With `accept`, `suppressLog` and `drop` the agent checks at most two keys of an exception, and at most
two values of a key. It ignores the rest without a message, so a third key makes the exception apply
to **more** requests than it says. `skip` checks everything.

Tested with agent 1.1.38, an attack in the parameter `q` (for `drop` a harmless request) and these
conditions, all of which match: `hostName`, `sourceIp`, `paramName: ^q$` and `url: ^/free$`.

| Action | Keys | `/free` | `/other` | `/` |
|---|---|---|---|---|
| `accept` | `hostName`, `url` | 200 | 403 | 403 |
| `accept` | `hostName`, `sourceIp`, `url` | 200 | **200** | **200** |
| `accept` | `hostName`, `paramName`, `url` | 200 | **200** | **200** |
| `skip` | `hostName`, `sourceIp`, `url` | 200 | 403 | 403 |
| `skip` | `hostName`, `paramName`, `sourceIp`, `url` | 200 | 403 | 403 |
| `drop` | `hostName`, `url` | 403 | 200 | 200 |
| `drop` | `hostName`, `sourceIp`, `url` | 403 | **403** | **403** |
| `suppressLog` | `hostName`, `url` | not logged | logged | logged |
| `suppressLog` | `hostName`, `sourceIp`, `url` | not logged | **not logged** | **not logged** |

The order in the file does not matter. The agent takes the keys in its own order: `countryCode`,
`countryName`, `hostName`, `paramName`, `paramValue`, `protectionName`, `sourceIdentifier`, `sourceIp`,
`url`. So the path is the first to be lost.

Three values of one key, `url: [^/a$, ^/b$, ^/c$]`:

| Action | `/a` | `/b` | `/c` | `/d` |
|---|---|---|---|---|
| `accept` | 200 | 200 | **403** | 403 |
| `skip` | 200 | 200 | 200 | 403 |
| `drop` (harmless request) | 403 | 403 | **200** | 200 |

`sourceIp` and `paramName` behave the same. One value with alternatives, `^/a$|^/b$|^/c$` or
`^(?:/a|/b|/c)$`, works with every action.

The reason is in the agent's source: the policy is written with as many operands as there are keys or
values (`appsec_practice_section.cc`), but the part that applies `accept`, `drop` and `suppressLog`
reads `operand1` and `operand2` only (`WaapOverride.h`).

The agent image `ghcr.io/benerages/openappsec-agent` checks everything from version 1.1.38-2 on. Another
agent may read the same policy later, so the UI refuses such exceptions with every agent.

## Learning from skipped fields

The agent learns for the name of a parameter, whatever the path. Up to 1.1.38-5, and in open-appsec's own
agent, it also learns from what an exception with `skip` leaves uninspected. An exception for one form can
so turn off the protection of a field of the same name in all others. From 1.1.38-6 on, the agent image
`ghcr.io/benerages/openappsec-agent` does not learn from it. What was learned before stays. The UI offers
exceptions from a service profile only with such an agent, which it knows by the labels of the image.

## Requests without a finding

When an exception matches a request, the agent logs it, also if it found nothing in it. In such an
event the attack type, the parameter and the value are empty, `securityAction` is `Detect`, the
severity `Info` and `waapOverride` is `Accept` (with `accept`) or `None` (with `skip`). An attack that
`skip` lets through as a whole has the same empty fields, but `waapOverride: Ignore`. The UI leaves
requests without a finding out of the lists and counts, with a link that shows them.

## Conclusions for the UI

- `hostName`, `url`, `paramName` and `paramValue` are matched as a regular
  expression against the whole value: a partial value does not match, an
  escaped and anchored value does. The UI writes `^` + escaped value + `$`, so
  a value with regex metacharacters (such as `.` in a path) matches only
  itself. It escapes only regex metacharacters (`\.^$|?*+()[]{}`) and leaves
  other characters as they are.
- For a `drop` exception the UI turns a plain host name into a pattern for every way to write it,
  `(?i)^app\.example\.com\.?(:[0-9]*)?$`, and the list marks saved ones that can be avoided.
- `sourceIp` takes a single address or a CIDR range; the UI writes the address
  as it is.
- `protectionName` is not applied to web application (WAAP) events; in the
  agent source it is used by the IPS signatures. The UI does not offer it.
- Several keys in one exception must all match (AND), but `accept`, `suppressLog` and `drop` check
  [only two of them](#only-two-fields-and-two-values). The UI refuses more than two with these
  actions, marks saved exceptions that have more, and suggests `skip` then.
- An exception on a host's rule applies only to that host. An exception on the
  default rule (`Any`) applies to hosts without a rule and to hosts whose rule
  has no exceptions of its own: the agent takes the default rule's list only
  while a rule's own list is empty (measured on 2026-12-24 with agent
  1.1.38-5). So the UI attaches a new exception of the default rule to every
  rule with its own exceptions as well, and gives a rule that gets its first one
  the default rule's too. For a policy where some are left out, the Exceptions
  page says so and offers to attach them. To limit an exception to one host, keep
  the `hostName` condition (the UI preselects it).
- `suppressLog` does not unblock a request; it only stops the logging. The UI
  labels it "Stop logging only".
- The UI offers all four actions. With the event's parameter or more than two fields checked it
  suggests `skip`, otherwise `accept`, and it marks `accept` exceptions with a parameter or value condition
  as letting the whole request through.
- The first requests after the agent starts may pass while the WAF warms up.

## Policy reload

With `autoPolicyLoad=true` the agent computes a checksum of `local_policy.yaml`
every 30 seconds and loads the file when the checksum has changed
(`DeclarativePolicyUtils::periodicPolicyLoad` in the agent source). It reacts to
content, not to the inode, so replacing the file by rename (as the UI does) works
the same as writing it in place. In the test, 9 of 10 successive changes were
loaded 29–42 seconds after the write.

One change was not loaded at all. It was written right after the agent had
reported loading the previous one. The agent had already taken the new checksum,
then cleared its "apply" flag when the previous load finished, and the file did
not change again. `open-appsec-ctl --apply-policy` does not help in that state
("Policy didn't change"). Restarting the agent container loads the current file.

The UI therefore waits up to 90 seconds for "Web AppSec Policy Loaded
Successfully" after a write. After that it says the agent has not confirmed the
policy and suggests restarting the agent or restoring a backup.

With several agents in `AGENT_CONTAINER`, a change is loaded once every running agent has reported it, and
the 90 seconds count for the ones that are missing. `oas-agent` also reports a file that it refuses, with
"Web AppSec Policy Not Loaded" and the problems in it. The UI shows that at once, until this agent
loads a policy or the file is written again.
