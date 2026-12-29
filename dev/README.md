# Local test stack

`oas-agent`, nginx with its module, a dummy backend and a read-only Docker socket proxy, to run the UI against
real events. Never point it at an agent in use.

```sh
mkdir -p dev/policy/rules
cp dev/policy.base.yaml dev/policy/local_policy.yaml
docker compose -f dev/compose.yaml up -d --wait

# blocked (403), as the site app.example.com is in prevent-learn
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: app.example.com' "http://127.0.0.1:18080/.env"
```

| Service | Address |
|---|---|
| nginx | `http://127.0.0.1:18080` (hosts `app.example.com`, `shop.example.com`) |
| Docker socket proxy (logs only) | `tcp://127.0.0.1:12375` |
| Policy file | `dev/policy/local_policy.yaml` (git-ignored, loaded again by the agent on a change) |

`AGENT_IMAGE` and `NGINX_IMAGE` name other images, for example ones that you have built.

To run the UI against this stack:

```sh
OAS_CONTROL_BASE_URL=http://127.0.0.1:8090 OAS_CONTROL_ADMIN_ALLOW=127.0.0.1 OAS_CONTROL_DOCKER_HOST=tcp://127.0.0.1:12375 \
OAS_CONTROL_AGENT_CONTAINER=oas-agent-dev OAS_CONTROL_POLICY_PATH=dev/policy/local_policy.yaml OAS_CONTROL_DATA_DIR=data \
.venv/bin/uvicorn oas_waf_control.web.app:create_app --factory --port 8090
```

## What the UI writes into a policy

`dev/policy_samples.py` writes a policy file for each kind of change that the UI makes, in both forms. The agent
has to take each of them. Do this when something changes in how the UI writes policies, or with a new agent:

```sh
.venv/bin/python dev/policy_samples.py out
for f in out/*.yaml; do
  docker run --rm --network none -v "$PWD/out:/etc/oas:ro" ghcr.io/oas-waf/oas-agent:1.0.0-rc.1 \
    check-policy "/etc/oas/${f##*/}" > out/said || { echo "$f"; cat out/said; }
done
```

Only the files with an Allow exception for nothing but a parameter get a warning, which the UI gives as well.
