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
| `url` on the default rule | `/search` | allowed |

"Allowed" means `200`, and the events carry `securityAction: Detect` and
`waapOverride: Accept`, so accepted requests are still logged.

## `action: suppressLog`

With `url: /search` the request is still blocked (`403`), and the agent writes
no event for it.

## Conclusions for the UI

- `hostName`, `url`, `paramName` and `paramValue` are matched as a regular
  expression against the whole value: a partial value does not match, an
  escaped and anchored value does. The UI writes `^` + escaped value + `$`, so
  a value with regex metacharacters (such as `.` in a path) matches only
  itself. It escapes only regex metacharacters (`\.^$|?*+()[]{}`) and leaves
  other characters as they are.
- `sourceIp` takes a single address or a CIDR range; the UI writes the address
  as it is.
- `protectionName` is not applied to web application (WAAP) events; in the
  agent source it is used by the IPS signatures. The UI does not offer it.
- Several keys in one exception must all match (AND).
- An exception on the default rule (`Any`) applies to hosts without their own
  rule.
- `suppressLog` does not unblock a request; it only stops the logging. The UI
  labels it "Stop logging only".
- The first requests after the agent starts may pass while the WAF warms up.
