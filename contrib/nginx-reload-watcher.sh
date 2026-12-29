#!/bin/sh
# Runs inside the nginx container next to nginx. oas-waf-control writes proxy host files into a
# directory nginx includes and then asks, through a request file, for a config test and a reload.
# This script answers: it runs `nginx -t`, reloads only when the test passes, and writes the result
# for the UI. It needs nothing beyond a POSIX shell and awk (busybox is fine).
#
# The request has two lines: a token for the answer, and the server names of the host being added
# or changed (may be empty). If nginx reports that another server block uses one of them too, the
# change is refused before it is loaded. Requests are answered one after the other.
#
# A second request file only asks for a test, nothing is reloaded: after the same two lines it names
# the changed files, one "write|remove loaded|any|unused <path>" each, and the content of the N-th
# one is in .reload-candidate.N. The script copies the configuration nginx would load to a temporary
# directory, puts the changed files in there and runs `nginx -t` on the copy. So a change is tested
# before it is anywhere near the files nginx reads on its next start. "loaded" refuses a file that
# nginx would not load at all, "unused" one that it does load. The answer is "checked" or "refused".
# (It is a file of its own so that a script from before there were tests never takes one for a
# request to reload.)
#
# nginx takes the reload signal even if it then cannot apply the configuration (it keeps the old one
# and writes the reason to its error log). "ok" therefore means: the test passed, and nginx replaced
# its workers as it does in a reload, where the new ones start while all the old ones still run.
# (A worker that died is replaced too, but only after it is gone, and runs the old configuration.)
# This is read from /proc, so the script must run where it sees nginx's processes (the same
# container).
#
# Whoever can write to the directory can configure nginx (it includes the files there) and can
# answer in this script's place, so only the UI should have write access. What the checks here do:
# this script, often run as root, writes only to the directory and to a private temporary one for the
# copy. It neither reads nor writes through links in the directory, takes only characters of host
# names and plain paths from the request, and refuses an include that could lead out of the copy. It
# also refuses to test another nginx.conf, or another file that is included outside of the http and stream blocks:
# there a configuration could load a module, code that would then run as the user of this script.
#
# Usage: nginx-reload-watcher.sh /etc/nginx/oas-waf-control
set -uf  # -f: a name like *.example.com is not a file pattern
dir=${1:?usage: nginx-reload-watcher.sh <proxy host directory>}
dir=$(printf '%s\n' "$dir" | sed -e 's|//*|/|g' -e 's|\(.\)/$|\1|')
interval=${WATCH_INTERVAL:-1}
check_request="$dir/.check-request"
taken="$dir/.reload-request.taken"
nl='
'
result="$dir/.reload-result"
version_file="$dir/.nginx-version"
umask 022
export LC_ALL=C  # lengths in bytes
proc=${WATCH_PROC:-/proc}
reload_timeout=${WATCH_RELOAD_TIMEOUT:-15}  # seconds; the UI waits 45 for the whole answer

# nginx's processes, one "<pid> <parent> master|worker|draining" per line. Starts no other process,
# because the moment to be seen lasts only 100 ms.
nginx_processes() {
    set +f
    for status in "$proc"/[0-9]*/status; do
        name='' parent='' title=''
        { while read -r key value; do
            case $key in
                Name:) name=$value; [ "$name" = nginx ] || break ;;
                PPid:) parent=$value; break ;;
            esac
        done < "$status"; } 2>/dev/null
        [ "$name" = nginx ] || continue
        { read -r title < "${status%/status}/cmdline"; } 2>/dev/null
        case $title in
            "nginx: master process"*) kind=master ;;  # also a new worker that has no title yet
            "nginx: worker process is shutting down"*) kind=draining ;;
            "nginx: worker process"*) kind=worker ;;
            *) continue ;;
        esac
        pid=${status%/status}
        echo "${pid##*/} $parent $kind"
    done
    set -f
}

# compare <processes before the reload> <new ones seen next to all old workers so far>
# Prints "done", "unproven" (replaced, but not seen how) or "wait", and then the new ones seen.
compare() {
    now=$(nginx_processes)
    printf '%s\n' "$1" "--" "$now" "-- $2" | awk '
        $1 == "--" { part++; for (i = 2; i <= NF; i++) seen[$i] = 1; next }
        !part { before[$1] = $2; was[$1] = $3; next }
        { parent[$1] = $2; kind[$1] = $3 }
        END {
            for (p in before) {
                m = before[p]
                # a child with the title of a master is a worker that has no title yet
                if (was[p] == "draining" || !(m in before)) continue
                olds[m]++
                if (p in kind) here[m]++
                if (p in kind && kind[p] != "draining") busy[m] = 1
            }
            answer = "wait"
            for (p in kind) {
                m = parent[p]
                if (p in before || !(m in kind)) continue
                if (olds[m] && here[m] == olds[m]) seen[p] = 1
                if (kind[p] == "worker" && !(m in busy)) {
                    if (p in seen) answer = "done"
                    else if (answer == "wait") answer = "unproven"
                }
            }
            for (p in seen) answer = answer " " p
            print answer
        }'
}

# Reloads nginx and waits until it runs the new configuration; prints what went wrong, if anything.
reload_nginx() {
    end=$(($(date +%s) + reload_timeout))
    before=$(nginx_processes)
    nginx -s reload 2>&1 || return 1
    case $before in
        *master*) ;;
        *) echo "nginx-reload-watcher: no nginx master process found in $proc, so it is unknown whether nginx loaded the configuration. Run this script in the nginx container."
           return 1 ;;
    esac
    seen=
    while [ "$(date +%s)" -le "$end" ]; do
        answer=$(compare "$before" "$seen")
        seen=${answer#* }
        case $answer in
            done*) return 0 ;;
            wait*) sleep 0.02 2>/dev/null ;;
            # nginx was too fast for this script, or a worker died: a second reload tells
            *) sleep 0.2 2>/dev/null
               seen=
               before=$(nginx_processes)
               nginx -s reload 2>&1 || return 1 ;;
        esac
    done
    echo "nginx-reload-watcher: nginx did not replace its worker processes within $reload_timeout seconds after the reload, so it probably still runs the previous configuration. Check its error log."
    return 1
}

# read_own <file name> <bytes>: copies a file of the directory to standard output, at most that many
# bytes. It is opened once, and only used if the opened file is that file itself and not one a link
# points to.
read_own() {
    [ -f "$dir/$1" ] || return 1
    {
        real=$(readlink /proc/self/fd/3) && [ "$real" = "$(cd "$dir" && pwd -P)/$1" ] || return 1
        head -c "$2" <&3
    } 3< "$dir/$1"
}

# Copies one configuration file; its includes point into the copy ("root") and are listed in "list",
# with "top" for those outside of the http and stream blocks if this file is so itself ("top").
# Splits the file as nginx does, so that "include" in a comment or a quoted text is left alone.
# Paths are listed in one form, without // and /./. One with .. could lead out of the copy, also as a
# pattern that matches it (.*, .?, .[.]; a leading dot is only matched by a dot). One with a quote, backslash or control character could not be written back safely: status 3, and the
# path is all that is listed.
# shellcheck disable=SC2016 # an awk program: its $ belong to awk
copy_program='
function flush(   path) {
    if (word == "") return
    if (including) {
        path = word
        if (path ~ /^["\047]/) path = substr(path, 2, length(path) - 2)
        if (path !~ /^\//) path = prefix "/" path
        if (path ~ /(^|\/)\.\.(\/|$)/ || path ~ /(^|\/)\.[^\/]*[*?[]/ || path ~ /["\\]/ || path ~ /[[:cntrl:]]/) {
            gsub(/[[:cntrl:]]/, "?", path)
            print path > (list ".refused")
            exit 3
        }
        gsub(/\/+/, "/", path)
        while (sub(/\/\.\//, "/", path)) ;
        print (top && !(depth && block ~ /^(http|stream)$/) ? "top" : "below"), path >> list
        word = "\"" root path "\""
        including = 0
    } else if (!words && word ~ /^(include|"include"|\047include\047)$/) including = 1
    if (!words) directive = word
    words++; out = out word; word = ""
}
{
    # most lines: one directive without anything special
    if (quote == "" && word == "" && !including && $0 !~ /include/ && $0 ~ /^[^"\047{}\\#]*;[ \t\r]*$/) {
        words = 0; including = 0; print; next
    }
    line = $0 "\n"; len = length(line); out = ""
    for (i = 1; i <= len; i++) {
        c = substr(line, i, 1)
        if (quote != "") {
            word = word c
            if (c == "\\") { i++; word = word substr(line, i, 1) }
            else if (c == quote) quote = ""
        } else if (c == " " || c == "\t" || c == "\r" || c == "\n") { flush(); out = out c }
        else if (c == ";" || (c == "{" && word !~ /\$$/) || (c == "}" && word == "")) {
            flush(); out = out c; words = 0; including = 0
            if (c == "{" && !depth++) {
                block = directive
                if (block ~ /^["\047]/) block = substr(block, 2, length(block) - 2)
            }
            else if (c == "}") depth--
        }
        else if (word == "" && c == "#") { out = out substr(line, i, len - i); i = len - 1 }
        else if (word == "" && (c == "\"" || c == "\047")) { quote = c; word = c }
        else if (c == "\\") { i++; word = word c substr(line, i, 1) }
        else word = word c
    }
    printf "%s", out
}
END { printf "%s", word }'

plain_path() { sed -e 's|//*|/|g' -e ':again' -e 's|/\./|/|' -e 't again'; }

# candidate <path>: prints "<number> <write|remove>" if the request changes this file, or the file
# this one is a link to (as from sites-enabled to sites-available)
candidate() {
    change=$(printf '%s\n' "$changes" | awk -v path="$1" '$3 == path { print NR, $1; exit }')
    if [ -z "$change" ] && real=$(real_path "$1"); then
        change=$(printf '%s\n' "$targets" | awk -v path="$real" '$3 == path { print $1, $2; exit }')
    fi
    [ -z "$change" ] || echo "$change"
}

add_to_queue() { queue="$queue${queue:+$nl}$1"; }

# real_path <path>: with links followed; the file itself need not exist
real_path() {
    if [ -e "$1" ]; then readlink -f "$1" 2>/dev/null; return; fi
    real_dir=$(readlink -f "${1%/*}/" 2>/dev/null) && [ -d "$real_dir" ] && echo "${real_dir%/}/${1##*/}"
}

# queue_includes: adds the files the patterns in $work/list stand for, changed ones included
queue_includes() {
    while read -r level pattern; do
        set +f
        IFS=$nl
        for file in $pattern; do
            if [ -e "$file" ] || [ -L "$file" ]; then include_file "$file"; fi
        done
        # new files: the directory is there already, maybe under another name
        for directory in ${pattern%/*}/; do
            directory=${directory%/}
            real=$(readlink -f "$directory/" 2>/dev/null) && [ -d "$real" ] || continue
            unset IFS
            while read -r _ action path; do
                [ "$action" = write ] && [ "${path%/*}" = "${real%/}" ] || continue
                # shellcheck disable=SC2254 # a pattern on purpose
                case ${path##*/} in ${pattern##*/}) include_file "$directory/${path##*/}" ;; esac
            done <<TARGETS
$targets
TARGETS
            IFS=$nl
        done
        unset IFS
        set -f
    done < "$work/list"
}

# include_file <path>: one that is included at $level
include_file() {
    add_to_queue "$1"
    [ "$level" != top ] || top_files="$top_files$nl$1"
}

# copy_configuration: follows the includes from nginx.conf and copies every file to $root
copy_configuration() {
    queue=$conf
    copied=
    top_files=$nl$conf  # what is outside of the http and stream blocks
    found=  # the numbers of the changes nginx would see
    while [ -n "$queue" ]; do
        file=${queue%%"$nl"*}
        case $queue in *"$nl"*) queue=${queue#*"$nl"} ;; *) queue= ;; esac
        top=
        case "$top_files$nl" in *"$nl$file$nl"*) top=top ;; esac
        # a second time if it turns out later that it is outside of them too
        case "$nl$copied$nl" in *"$nl$top:$file$nl"* | *"${nl}top:$file$nl"*) continue ;; esac
        copied="$copied$nl$top:$file"
        source=$file
        case "$file/" in  # never outside of $root, whatever a pattern matched
            */../* | */./*) echo "nginx-reload-watcher: $file cannot be tested safely; write the full path."; return 1 ;;
        esac
        # shellcheck disable=SC2046 # two words without special characters
        set -- $(candidate "$file")
        found="$found ${1:-} "
        if [ -n "$top" ] && [ -n "${1:-}" ]; then
            echo "nginx-reload-watcher: $file is outside of the http and stream blocks of nginx's configuration. It can only be changed by hand."
            return 1
        fi
        # also for a removed file: without its directory in the copy, the real one would be linked
        # there, with the file still in it
        mkdir -p "$root${file%/*}" && : > "$work/list" || return 1
        case ${2:-} in
            remove)
                # the link itself may go, but not a file it still points to
                case " $(printf '%s\n' "$changes" | sed -n "$1p") " in *" $file "*) continue ;; esac
                [ -L "$file" ] || continue
                echo "nginx-reload-watcher: $file is a link to the file that would be removed; remove the link first."
                return 1 ;;
            write) source=$work/$1 ;;
        esac
        if [ ! -f "$source" ] && [ "$source" != /dev/null ]; then
            echo "nginx-reload-watcher: $file is included, but it is not a file"
            return 1
        fi
        awk -v root="$root" -v prefix="$prefix" -v list="$work/list" -v top="$top" "$copy_program" "$source" > "$root$file"
        case $? in
            0) ;;
            3) echo "nginx-reload-watcher: $file includes $(cat "$work/list.refused"). A path with .., a pattern that starts with a dot, a quote or a backslash cannot be tested safely; write the full path."
                return 1 ;;
            *) echo "nginx-reload-watcher: $file could not be copied for the test"; return 1 ;;
        esac
        queue_includes
    done
    # relative paths start at the directory of nginx.conf, so everything else there is linked
    find "$root$prefix" -type d > "$work/list"
    while IFS= read -r copy; do
        set +f
        for file in "${copy#"$root"}"/*; do
            set -f
            [ -e "$file" ] && [ ! -e "$copy/${file##*/}" ] || continue
            case $(candidate "$file") in *remove) continue ;; esac
            ln -s "$file" "$copy/${file##*/}" || return 1
        done
        set -f
    done < "$work/list"
}

# check_changes: tests the configuration with $changes applied, in $work; prints nginx's messages
check_changes() {
    root=$work/root
    conf=${WATCH_NGINX_CONF:-$(nginx -V 2>&1 | tr ' ' '\n' | sed -n 's/^--conf-path=//p')}
    conf=$(printf '%s\n' "$conf" | plain_path)
    case "$conf/" in
        */../* | [!/]*) echo "nginx-reload-watcher: the path of nginx.conf ($conf) cannot be used for the test"; return 1 ;;
    esac
    prefix=${conf%/*}
    number=0
    targets=  # "<number> <write|remove> <path>" with links followed
    while read -r action need path extra; do
        number=$((number + 1))
        case "$action $need" in "write loaded" | "write any" | "remove loaded" | "remove any" | "remove unused") ;; *) path= ;; esac
        case $path in /*) ;; *) path= ;; esac
        case "$path/" in / | *[!A-Za-z0-9._/-]* | */../* | *//*) path= ;; esac
        if [ -z "$path" ] || [ -n "$extra" ]; then
            echo "nginx-reload-watcher: the list of changed files is not valid"
            return 1
        fi
        real=$(real_path "$path") && targets="$targets$number $action $real$nl"
        [ "$action" = write ] || continue
        if ! read_own ".reload-candidate.$number" 4194305 > "$work/$number" 2>/dev/null ||
            [ "$(wc -c < "$work/$number")" -gt 4194304 ]; then
            echo "nginx-reload-watcher: the new content of $path could not be read, or is larger than 4 MiB"
            return 1
        fi
    done <<CHANGES
$changes
CHANGES
    copy_configuration || return 1
    number=0
    while read -r _ need path; do
        number=$((number + 1))
        case "$need$found" in
            loaded*" $number "* | any*) continue ;;
            loaded*) echo "nginx-reload-watcher: nginx does not load $path, so a change of it would have no effect. Check that nginx includes this directory, and that the UI has the right path for it." ;;
            unused*" $number "*) echo "nginx-reload-watcher: nginx still loads $path, so it cannot be removed. It may be included by a pattern such as *.conf, or by a file the UI does not see." ;;
            *) continue ;;
        esac
        return 1
    done <<CHANGES
$changes
CHANGES
    messages=$(nginx -t -c "$root$conf" 2>&1)
    tested=$?
    printf '%s\n' "$messages" | sed "s|$root||g"
    return "$tested"
}

# check <changes>: check_changes in a private temporary directory
check() {
    # a bare file name is one in this directory
    changes=$(printf '%s\n' "$1" | awk -v dir="$dir" 'NF { if ($3 !~ /\//) $3 = dir "/" $3; print }')
    work=$(umask 077; mktemp -d "${WATCH_TMP:-/tmp}/nginx-check.XXXXXX" 2>&1) || {
        echo "nginx-reload-watcher: no temporary directory for the test ($work). Set WATCH_TMP to a writable directory, for example a tmpfs."
        return 1
    }
    check_changes
    passed=$?
    rm -rf "$work"
    return "$passed"
}

# clashes <nginx messages>: whether another server block uses one of $names too
clashes() {
    for name in $names; do
        case $1 in *"conflicting server name \"$name\""*) return 0 ;; esac
    done
    return 1
}

# Says which nginx this container has, for the UI's hint about newer versions. It also tells the UI
# that this script answers requests for a test: older ones did not write this file.
tell_version() {
    [ -d "$dir" ] || return 0
    told=yes
    rm -f "$version_file" "$version_file.tmp"
    (set -C; nginx -v 2>&1 | sed -n 's/^nginx version: //p' > "$version_file.tmp") 2>/dev/null &&
        mv -fT "$version_file.tmp" "$version_file" ||
        echo "nginx-reload-watcher: could not write $version_file" >&2
}

if [ ! -d "$dir" ]; then
    echo "nginx-reload-watcher: $dir is not a directory; waiting for it" >&2
fi

told=
while :; do
    [ -n "$told" ] || tell_version
    request="$dir/.reload-request"
    [ -f "$request" ] || request=$check_request
    if [ -f "$request" ] && [ ! -L "$request" ]; then
        # taken away first, so that a newer request is never removed unread
        mv -fT "$request" "$taken" 2>/dev/null || { sleep "$interval"; continue; }
        data=$(read_own .reload-request.taken 65537 2>/dev/null; echo "end $?")
        rm -f "$taken"
        case $data in *"end 0") ;; *) sleep "$interval"; continue ;; esac
        data=${data%end 0}
        token=$(printf '%s\n' "$data" | sed -n 1p | tr -cd 'A-Za-z0-9')
        names=$(printf '%s\n' "$data" | sed -n 2p | tr -cd 'a-z0-9.*_ -')
        if [ "${#data}" -gt 65536 ]; then
            status=failed
            [ "$request" != "$check_request" ] || status=refused
            output="nginx-reload-watcher: the list of server names is too long to check"
        elif [ "$request" = "$check_request" ]; then
            status=refused
            if output=$(check "$(printf '%s\n' "$data" | sed 1,2d)") && ! clashes "$output"; then
                status=checked
            fi
        elif output=$(nginx -t 2>&1); then
            if clashes "$output"; then
                status=failed
                reload=
            else
                status=failed
                if reload=$(reload_nginx); then status=ok; fi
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
