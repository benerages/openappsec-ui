#!/bin/sh
# Runs inside the nginx container next to nginx. openappsec-ui writes proxy host files into a
# directory nginx includes and then asks, through a request file, for a config test and a reload.
# This script answers: it runs `nginx -t`, reloads only when the test passes, and writes the result
# for the UI. It needs nothing beyond a POSIX shell (busybox is fine).
#
# The request has two lines: a token for the answer, and the server names of the host being added
# or changed (may be empty). If nginx reports that another server block uses one of them too, the
# change is refused before it is loaded. "ok" means: the test passed and nginx accepted the reload
# signal. Requests are answered one after the other.
#
# Whoever can write to the directory can configure nginx (it includes the files there) and can
# answer in this script's place, so only the UI should have write access. What the checks here do:
# this script, often run as root, never writes outside the directory, because it neither reads nor
# writes through links, and only characters of host names are taken from the request.
#
# Usage: nginx-reload-watcher.sh /etc/nginx/openappsec-ui
set -uf  # -f: a name like *.example.com is not a file pattern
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
        size=$(head -c 65537 "$request" | wc -c)
        data=$(head -c 65536 "$request")
        token=$(printf '%s\n' "$data" | sed -n 1p | tr -cd 'A-Za-z0-9')
        names=$(printf '%s\n' "$data" | sed -n 2p | tr -cd 'a-z0-9.*_ -')
        rm -f "$request"
        if [ "$size" -gt 65536 ]; then
            status=failed
            output="nginx-reload-watcher: the list of server names is too long to check"
        elif output=$(nginx -t 2>&1); then
            clash=
            for name in $names; do
                case $output in *"conflicting server name \"$name\""*) clash=1 ;; esac
            done
            if [ -n "$clash" ]; then
                status=failed
                reload=
            elif reload=$(nginx -s reload 2>&1); then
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
            # -T: never move into a directory, also when the name is a link to one
            rm -f "$result"
            mv -fT "$result.tmp" "$result" || echo "nginx-reload-watcher: could not write $result" >&2
        else
            echo "nginx-reload-watcher: could not write $result.tmp" >&2
        fi
    fi
    sleep "$interval"
done
