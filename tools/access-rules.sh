#!/bin/sh
# Asks real web servers what the audit has to know: for each rule on standard
# input, whether a visitor from this machine gets a page and one from elsewhere
# does not.
#
#   grep -v '^#' hokorobi-audit/src/test/resources/org/mhatta/hokorobi/audit/apache-rules.tsv \
#       | cut -f 2 | tools/access-rules.sh apache > verdicts
#
# Run it as root in a container of Debian or Ubuntu with apache2, nginx-light and
# curl: it needs port 8097 and adds two addresses for documentation to "lo".
set -u
kind=${1:-}
case $kind in apache|nginx) ;; *) sed -n '2,/^set -u/s/^# \{0,1\}//p' "$0"; exit 2 ;; esac
work=$(mktemp -d) || exit 2
chmod 755 "$work"
mkdir "$work/www" "$work/logs"
echo ok > "$work/www/index.html"
echo 'a:x' > "$work/pw"
chmod -R a+rX "$work"
for a in 77 78; do ip addr add 198.51.100.$a/32 dev lo 2>/dev/null; done
stop() {
    [ ! -s "$work/pid" ] || kill "$(cat "$work/pid")" 2>/dev/null
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        [ -e "$work/pid" ] || return 0
        sleep 0.1
    done
}
trap stop EXIT
ask() {
    curl -s --noproxy '*' -o /dev/null -m 5 -w '%{http_code}' "$@"
}
while IFS= read -r line; do
    [ -n "$line" ] || continue
    body=$(printf '%s\n' "$line" | sed "s# ; #\n#g; s#PW#$work/pw#g")
    outside=
    case $body in *@@*) outside=${body%%@@*}; body=${body#*@@} ;; esac
    if [ "$kind" = apache ]; then
        {
            printf 'PidFile %s/pid\nErrorLog %s/logs/e\nServerName x\nUser www-data\n' "$work" "$work"
            for m in mpm_event authn_core authz_core authn_file authz_host authz_user auth_basic access_compat setenvif rewrite dir mime; do
                echo "LoadModule ${m}_module /usr/lib/apache2/modules/mod_$m.so"
            done
            printf 'Listen 0.0.0.0:8097\nDocumentRoot %s/www\nTypesConfig /etc/mime.types\n%s\n' "$work" "$outside"
            printf '<Directory %s/www>\nOptions FollowSymLinks\n%s\n</Directory>\n' "$work" "$body"
        } > "$work/conf"
        apache2 -f "$work/conf" -k start 2>"$work/err" || { echo "not valid: $line" >&2; continue; }
    else
        printf 'pid %s/pid;\nerror_log %s/logs/e;\nevents {}\nhttp { access_log off; %s\nserver { listen 8097; root %s/www; location / { %s } } }\n' \
            "$work" "$work" "$outside" "$work" "$body" > "$work/conf"
        nginx -c "$work/conf" 2>"$work/err" || { echo "not valid: $line" >&2; continue; }
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ "$(ask http://127.0.0.1:8097/index.html)" = 000 ] || break
        sleep 0.1
    done
    here=$(ask http://127.0.0.1:8097/index.html)
    there=$(ask --interface 198.51.100.77 http://198.51.100.78:8097/index.html)
    stop
    verdict=same
    [ "$here" != 200 ] || [ "$there" = 200 ] || verdict=open
    printf '%s\t%s\n' "$verdict" "$line"
done
