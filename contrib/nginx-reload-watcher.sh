#!/bin/sh
# Runs inside the nginx container next to nginx. openappsec-ui writes proxy host files into a
# directory nginx includes and then asks, through a request file, for a config test and a reload.
# This script answers: it runs `nginx -t`, reloads only when the test passes, and writes the result
# for the UI. It needs nothing beyond a POSIX shell (busybox is fine).
#
# The directory is writable by the UI, so nothing in it is trusted: links are not followed, the
# token is reduced to letters and digits, and the result is created fresh (it refuses to write
# through an existing name).
#
# Usage: nginx-reload-watcher.sh /etc/nginx/openappsec-ui
set -u
dir=${1:?usage: nginx-reload-watcher.sh <proxy host directory>}
interval=${WATCH_INTERVAL:-1}
request="$dir/.reload-request"
result="$dir/.reload-result"
umask 022

if [ ! -d "$dir" ]; then
    echo "nginx-reload-watcher: $dir is not a directory; waiting for it" >&2
fi

while :; do
    if [ -f "$request" ] && [ ! -L "$request" ]; then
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
        rm -f "$result.tmp"
        if (set -C; printf '%s %s\n%s\n' "$token" "$status" "$output" > "$result.tmp") 2>/dev/null; then
            mv -f "$result.tmp" "$result"
        else
            echo "nginx-reload-watcher: could not write $result.tmp" >&2
        fi
    fi
    sleep "$interval"
done
