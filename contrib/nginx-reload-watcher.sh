#!/bin/sh
# Runs inside the nginx container next to nginx. openappsec-ui writes proxy host files into a
# directory nginx includes and then asks, through a request file, for a config test and a reload.
# This script answers: it runs `nginx -t`, reloads only when the test passes, and writes the result
# for the UI. It needs nothing beyond a POSIX shell and awk (busybox is fine).
#
# The request has two lines: a token for the answer, and the server names of the host being added
# or changed (may be empty). If nginx reports that another server block uses one of them too, the
# change is refused before it is loaded. Requests are answered one after the other.
#
# nginx takes the reload signal even if it then cannot apply the configuration (it keeps the old one
# and writes the reason to its error log). "ok" therefore means: the test passed, and after the
# reload nginx started new worker processes and told the old ones to finish. This is read from
# /proc, so the script must run where it sees nginx's processes (the same container).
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
proc=${WATCH_PROC:-/proc}
reload_timeout=${WATCH_RELOAD_TIMEOUT:-15}  # seconds; the UI waits 45 for the whole answer

# nginx's processes, one "<pid> <parent> master|worker" per line, without workers shutting down
nginx_processes() {
    set +f
    for status in "$proc"/[0-9]*/status; do
        name=
        { read -r _ name < "$status"; } 2>/dev/null
        [ "$name" = nginx ] || continue
        title=$(tr '\0' ' ' < "${status%/status}/cmdline") 2>/dev/null
        case $title in
            "nginx: master process"*) kind=master ;;
            "nginx: worker process is shutting down"*) continue ;;
            "nginx: worker process"*) kind=worker ;;
            *) continue ;;
        esac
        pid=${status%/status}
        parent=$(sed -n 's/^PPid:[^0-9]*//p' "$status" 2>/dev/null)
        printf '%s %s %s\n' "${pid##*/}" "$parent" "$kind"
    done
    set -f
}

# workers_replaced <processes before>: one master has new workers, and none of its old ones is left
workers_replaced() {
    printf '%s\n--\n%s\n' "$1" "$(nginx_processes)" | awk '
        $1 == "--" { after = 1; next }
        $3 != "worker" { next }
        !after { old[$1 " " $2] = 1; next }
        ($1 " " $2) in old { busy[$2] = 1; next }
        { new[$2] = 1 }
        END { for (m in new) if (!(m in busy)) exit 0; exit 1 }'
}

# wait_for_workers <processes before>: prints why, if nginx did not load the configuration
wait_for_workers() {
    case $1 in
        *master*) ;;
        *) echo "nginx-reload-watcher: no nginx master process found in $proc, so it is unknown whether nginx loaded the configuration. Run this script in the nginx container."
           return 1 ;;
    esac
    end=$(($(date +%s) + reload_timeout))
    while :; do
        workers_replaced "$1" && return 0
        [ "$(date +%s)" -le "$end" ] || break
        sleep 0.2 2>/dev/null || sleep 1
    done
    echo "nginx-reload-watcher: nginx did not replace its worker processes within $reload_timeout seconds after the reload, so it probably still runs the previous configuration. Check its error log."
    return 1
}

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
            else
                before=$(nginx_processes)
                status=failed
                if reload=$(nginx -s reload 2>&1); then
                    if note=$(wait_for_workers "$before"); then status=ok; fi
                    reload="$reload
$note"
                fi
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
