#!/bin/sh
# Start an image the way deploy/compose.yaml does and wait until it is healthy.
# With a second argument, the image must also be that version.
set -eu
image=$1
want=${2:-}

name=oas-waf-control-smoke-test
trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -e OAS_CONTROL_BASE_URL=https://appsec.example.com -e OAS_CONTROL_ADMIN_ALLOW=192.0.2.0/24 -e OAS_CONTROL_UPDATE_CHECK=0 -v /data "$image" >/dev/null

i=0
until docker exec "$name" python -c \
  'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8090/healthz", timeout=4)' 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 30 ] || [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]; then
    echo "the image does not become healthy:"
    # without the user and password that a first start prints
    docker logs "$name" 2>&1 | grep -vi password | tail -n 40
    exit 1
  fi
  sleep 1
done

version=$(docker exec "$name" python -c 'import oas_waf_control; print(oas_waf_control.__version__)')
if [ -n "$want" ] && [ "$version" != "$want" ]; then
  echo "the tag says $want, but src/oas_waf_control/__init__.py says $version"
  exit 1
fi
echo "version $version is healthy"
