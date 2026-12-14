# Local test stack

An open-appsec agent with the NGINX attachment, a dummy backend and a
read-only Docker socket proxy. It is used to check agent behaviour
(exceptions, policy reload) and to run the UI against real agent logs.
Never point it at a production agent.

```sh
mkdir -p dev/policy
cp dev/policy.base.yaml dev/policy/local_policy.yaml
docker compose -f dev/compose.yaml up -d

# blocked (403) in prevent-learn mode once the agent is warm
curl -H 'Host: app.example.com' "http://127.0.0.1:18080/search?id=1'%20OR%201=1--"
```

| Service | Address |
|---|---|
| NGINX with attachment | `http://127.0.0.1:18080` (hosts `app.example.com`, `shop.example.com`) |
| Docker socket proxy (logs only) | `tcp://127.0.0.1:12375` |
| Policy file | `dev/policy/local_policy.yaml` (git-ignored, reloaded by the agent on change) |

The first requests after the agent starts may pass while the WAF warms up.

`dev/exception_matrix.py` runs the exception checks described in
[`docs/agent-behavior.md`](../docs/agent-behavior.md).

To run the UI against this stack:

```sh
BASE_URL=http://127.0.0.1:8090 ADMIN_ALLOW=127.0.0.1 DOCKER_HOST=tcp://127.0.0.1:12375 \
POLICY_PATH=dev/policy/local_policy.yaml DATA_DIR=data \
.venv/bin/uvicorn openappsec_ui.web.app:create_app --factory --port 8090
```
