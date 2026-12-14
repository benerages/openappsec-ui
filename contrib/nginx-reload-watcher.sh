#!/bin/sh
# Runs inside the nginx container next to nginx. openappsec-ui writes proxy host files into a
# directory nginx includes and then asks, through a request file, for a config test and a reload.
# This script answers: it runs `nginx -t`, reloads only when the test passes, and writes the result
# for the UI. It needs nothing beyond a POSIX shell (busybox is fine).
#
# Usage: nginx-reload-watcher.sh /etc/nginx/openappsec-ui
set -u
dir=${1:?usage: nginx-reload-watcher.sh <proxy host directory>}
interval=${WATCH_INTERVAL:-1}
request="$dir/.reload-request"
result="$dir/.reload-result"

while :; do
    if [ -f "$request" ]; then
        token=$(head -c 64 "$request" | tr -cd 'A-Za-z0-9')
        rm -f "$request"
        if output=$(nginx -t 2>&1); then
            if reload=$(nginx -s reload 2>&1); then
                status=ok
            else
                status=failed
            fi
            output="$output
$reload"
        else
            status=failed
        fi
        printf '%s %s\n%s\n' "$token" "$status" "$output" > "$result.tmp"
        chmod 644 "$result.tmp"
        mv -f "$result.tmp" "$result"
    fi
    sleep "$interval"
done
