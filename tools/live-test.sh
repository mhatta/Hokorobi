#!/bin/sh
# The live test of a release: scans an onion service of your own over the
# real Tor network, with the zip that will be published.
#
#   tools/live-test.sh --address-file FILE --webroot DIR [options] hokorobi-VERSION.zip
#
#   --address-file FILE   the onion address of a service that you run
#   --webroot [HOST:]DIR  the directory that it serves as "/"; with HOST, over ssh
#   --sudo                write there with sudo (over ssh: sudo without a password)
#   --access-log FILE     the web server's log, on the same machine: to see that
#                         a scan without a token asks for nothing else
#   --secrets-file FILE   the server's IP address, host name and the like, one a line
#   --bridges-file FILE   a bridge that works; without it, bridges are not tested
#   --clearnet NAME       a clearnet site of yours to compare the service with ...
#   --clearnet-webroot [HOST:]DIR   ... and the directory that it serves as "/"
#   --i2p ADDRESS         an I2P site of yours, to scan through an I2P router whose
#                         SAM bridge is running ...
#   --i2p-webroot [HOST:]DIR   ... and the directory that it serves as "/"
#   --sam ADDRESS:PORT    ... and the bridge, if it is not at 127.0.0.1:7656
#   --keep                keep the reports, and say where they are
#
# It puts three small files on the site for some minutes, and never touches a
# file that is there already:
#
#   .well-known/hokorobi.txt   the token
#   .env, adminer.php          harmless copies of a mistake
#
# If the site's machine has Java 17 or later, the audit runs there too, from a
# directory in /tmp that is deleted afterwards.  With --sudo it can read all.
#
# Needs unzip, python3 and openssl.  Takes about half an hour.
# Exit status: 0 all passed, 1 something failed, 2 not started or given up,
# 3 something was left out.
set -u
umask 077

usage() {
    sed -n '2,/^set -u/s/^# \{0,1\}//p' "$0"
}
die() {
    echo "live-test: $*" >&2
    exit 2
}

address_file='' webroot='' host='' clearnet='' clearnet_webroot='' i2p='' i2p_webroot='' sam=127.0.0.1:7656 sudo='' access_log='' secrets='' bridges='' keep='' zip=''
while [ $# -gt 0 ]; do
    case $1 in
        --help|-h) usage; exit 0 ;;
        --sudo) sudo=1; shift; continue ;;
        --keep) keep=1; shift; continue ;;
        --*) [ $# -ge 2 ] || die "$1 needs a value" ;;
        *) [ -z "$zip" ] || die "one zip at a time"; zip=$1; shift; continue ;;
    esac
    case $1 in
        --address-file) address_file=$2 ;;
        --webroot) webroot=$2 ;;
        --access-log) access_log=$2 ;;
        --secrets-file) secrets=$2 ;;
        --bridges-file) bridges=$2 ;;
        --clearnet) clearnet=$2 ;;
        --clearnet-webroot) clearnet_webroot=$2 ;;
        --i2p) i2p=$2 ;;
        --i2p-webroot) i2p_webroot=$2 ;;
        --sam) sam=$2 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
    shift 2
done
if [ -z "$zip" ] || [ -z "$address_file" ] || [ -z "$webroot" ]; then
    die "the zip, --address-file and --webroot are needed (see --help)"
fi
for f in "$zip" "$address_file" ${secrets:+"$secrets"} ${bridges:+"$bridges"}; do
    [ -r "$f" ] || die "cannot read $f"
done
for c in unzip python3 openssl; do
    command -v $c >/dev/null || die "$c is needed"
done
case $webroot in
    /*) ;;
    *:/*) host=${webroot%%:*}; webroot=${webroot#*:} ;;
    *) die "--webroot is [HOST:]/an/absolute/path" ;;
esac
webroot=${webroot%/}
clearnet_host='' clearnet_dir=''
if [ -n "$clearnet$clearnet_webroot" ]; then
    if [ -z "$clearnet" ] || [ -z "$clearnet_webroot" ]; then
        die "--clearnet and --clearnet-webroot belong together"
    fi
    case $clearnet_webroot in
        /*) clearnet_dir=$clearnet_webroot ;;
        *:/*) clearnet_host=${clearnet_webroot%%:*}; clearnet_dir=${clearnet_webroot#*:} ;;
        *) die "--clearnet-webroot is [HOST:]/an/absolute/path" ;;
    esac
    clearnet_dir=${clearnet_dir%/}
fi
i2p_host='' i2p_dir=''
if [ -n "$i2p$i2p_webroot" ]; then
    if [ -z "$i2p" ] || [ -z "$i2p_webroot" ]; then
        die "--i2p and --i2p-webroot belong together"
    fi
    case $i2p_webroot in
        /*) i2p_dir=$i2p_webroot ;;
        *:/*) i2p_host=${i2p_webroot%%:*}; i2p_dir=${i2p_webroot#*:} ;;
        *) die "--i2p-webroot is [HOST:]/an/absolute/path" ;;
    esac
    i2p_dir=${i2p_dir%/}
fi
# They become part of a command line on the server
for p in "$webroot" "$access_log" "$clearnet_dir" "$i2p_dir"; do
    case $p in *[!A-Za-z0-9._/-]*) die "only letters, digits and . _ - / in paths on the server: $p" ;; esac
done
case $clearnet in -*|*[!A-Za-z0-9.-]*) die "not the name of a site: $clearnet" ;; esac
case $i2p in -*|*[!a-z0-9.-]*) die "not the address of an I2P site, in small letters: $i2p" ;; esac
for h in "$host" "$clearnet_host" "$i2p_host"; do
    case $h in -*|*[!A-Za-z0-9.@_-]*) die "not a host for ssh: $h" ;; esac
done

work=$(mktemp -d "${TMPDIR:-/tmp}/hokorobi-live.XXXXXX") || exit 2
created=
server_pid=
audit_dir=
clearnet_token=

# Runs a command on the machine of the site
on_site() {
    if [ -n "$host" ]; then
        # shellcheck disable=SC2029
        ssh "$host" "${sudo:+sudo -n }sh -c '$1'"
    else
        ${sudo:+sudo} sh -c "$1"
    fi
}
# put NAME FILE: refuses to write over anything.  Not for a pipe: it would run in
# a shell of its own, and what is to be deleted would be forgotten.
put() {
    on_site "set -C; umask 022; cat > $webroot/$1" < "$2" || return 1
    created="$created $1"
}
remove_all() {
    for f in $created; do
        on_site "rm -f $webroot/$f" || { echo "live-test: STILL ON THE SITE, delete it: $webroot/$f" >&2; return 1; }
    done
    created=
}
on_clearnet() {
    if [ -n "$clearnet_host" ]; then
        # shellcheck disable=SC2029
        ssh "$clearnet_host" "${sudo:+sudo -n }sh -c '$1'"
    else
        ${sudo:+sudo} sh -c "$1"
    fi
}
remove_clearnet() {
    [ -z "$clearnet_token" ] || on_clearnet "rm -f $clearnet_dir$clearnet_token" \
        || { echo "live-test: STILL ON THE SITE, delete it: $clearnet_dir$clearnet_token" >&2; return 1; }
    clearnet_token=
}
remove_audit() {
    # Only ever a name that this script made, and only if it made the directory
    [ -z "$audit_dir" ] || on_site "rm -rf $audit_dir" || { echo "live-test: STILL ON THE SERVER, delete it: $audit_dir" >&2; return 1; }
    audit_dir=
}
finish() {
    status=$?
    trap - EXIT HUP INT TERM
    [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null
    remove_all
    remove_clearnet
    remove_audit
    [ -z "${made_dir:-}" ] || on_site "rmdir $webroot/.well-known" 2>/dev/null
    if [ -n "$keep" ]; then
        echo "The reports are in $work.  They hold the address."
    else
        rm -rf "$work"
    fi
    exit "$status"
}
trap finish EXIT
trap 'exit 130' HUP INT TERM

passed=0 failed=0 left_out=0
pass() { passed=$((passed + 1)); echo "PASS  $*"; }
fail() {
    failed=$((failed + 1)); echo "FAIL  $*"
    [ ! -s "$work/err" ] || grep -v 'checking: \|^  at ' "$work/err" | tail -3 | mask
}
# For what is shown: people paste it elsewhere
mask() {
    sed "s/[a-z2-7]\{56\}\.onion/ADDRESS.onion/g; ${clearnet:+s/$(echo "$clearnet" | sed 's/\./\\./g')/CLEARNET/g; }${i2p:+s/$(echo "$i2p" | sed 's/\./\\./g')/ADDRESS.i2p/g; }s/^/        /"
}
# What a scan with exit status 3 could not check: the reason why
reasons() {
    sed -n '/^Not checked:/,/^$/p' "$work/$1.out" | sed '1d; /^$/d' | mask > "$work/reasons"
    head -8 "$work/reasons"
    [ "$(wc -l < "$work/reasons")" -le 8 ] || echo "          ... ($(wc -l < "$work/reasons" | tr -d ' ') in all)"
}
skip() { left_out=$((left_out + 1)); echo "SKIP  $*"; }

# scan NAME [options]: report in NAME.out, exit status in $got
scan() {
    name=$1; shift
    echo "      ... $name, since $(date +%H:%M:%S)"
    "$bin" scan --data-dir "$work/data" --address-file "$address_file" "$@" > "$work/$name.out" 2> "$work/err"
    got=$?
    cp "$work/err" "$work/$name.err"
}
# For those that test something else than what a scan finds
short='--max-pages 5 --max-files 2 --ports none'

unzip -q -d "$work/zip" "$zip" || die "cannot unpack $zip"
bin=$(echo "$work"/zip/hokorobi-*/bin/hokorobi)
[ -x "$bin" ] || die "$zip holds no hokorobi"

# Before anything is written: the site must be the one that is served
for f in .well-known/hokorobi.txt .env adminer.php; do
    on_site "test ! -e $webroot/$f && test ! -L $webroot/$f" || die "$webroot/$f exists, or $webroot cannot be reached"
done
on_site "test -d $webroot" || die "no directory $webroot"
# Not only after ten minutes
for d in "$webroot" "$webroot/.well-known"; do
    on_site "test ! -e $d || test -w $d" || die "you may not write to $d on the site's machine.  Give yourself leave there,
    sudo setfacl -m u:\$USER:rwx $d
or use --sudo"
done

# 1
version=$(basename "$zip" .zip); version=${version#hokorobi-}
said=$("$bin" --version 2>/dev/null)
case $said in
    "hokorobi $version, Orchid "*) pass " 1 --version: $said" ;;
    *) fail " 1 --version says \"$said\", and the zip is $version" ;;
esac

# 8, before Tor's state is there
mkdir "$work/www"; echo '<title>live test</title>' > "$work/www/index.html"
python3 -u -m http.server --bind 127.0.0.1 --directory "$work/www" 0 > "$work/www.log" 2>&1 &
server_pid=$!
port=
for _ in 1 2 3 4 5 6 7 8 9 10; do
    port=$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$work/www.log" | head -1)
    [ -z "$port" ] || break
    sleep 1
done
"$bin" scan --data-dir "$work/data" "http://127.0.0.1:$port" > "$work/local.out" 2> "$work/err"; got=$?
if [ $got -eq 0 ] && grep -q '^pages read: 1' "$work/local.out" && [ ! -e "$work/data/tor" ]; then
    pass " 8 a server on this machine is scanned without Tor"
else
    fail " 8 a server on this machine: exit status $got"
fi
kill $server_pid 2>/dev/null; server_pid=

# 12: on the machine of the site
java=$(on_site "java -version 2>&1" | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -1)
if [ "${java:-0}" -lt 17 ]; then
    skip "12 the audit: no Java 17 or later on the site's machine"
else
    # Named here: what the server prints may begin with a greeting, and this is deleted later
    dir=/tmp/hokorobi-audit.$(openssl rand -hex 8)
    case ${dir#/tmp/hokorobi-audit.} in *[!0-9a-f]*|'') die "no name for a directory" ;; esac
    on_site "umask 077; mkdir $dir" || die "no directory for the audit on the site's machine"
    audit_dir=$dir
    (cd "$work/zip" && tar cf - .) | on_site "tar xf - -C $audit_dir" || die "cannot copy the zip's contents to the site's machine"
    on_site "$audit_dir/hokorobi-*/bin/hokorobi audit" > "$work/audit.out" 2> "$work/err"; got=$?
    if [ $got -ne 2 ] && grep -q '^onion services: ' "$work/audit.out"; then
        pass "12 the audit of the site's machine: exit status $got"
        echo "      See whether you expect this:"
        grep '^\[' "$work/audit.out" | mask
        reasons audit
    else
        fail "12 the audit of the site's machine: exit status $got"
    fi
    remove_audit || fail "   the copy for the audit could not be deleted"
fi

# 2
[ -z "$access_log" ] || before=$(on_site "wc -l < $access_log" | tail -1 | tr -cd 0-9)
scan no-token
if [ $got -eq 2 ] && [ ! -s "$work/no-token.out" ] && grep -q 'no valid token' "$work/err"; then
    pass " 2 no scan without the token"
else
    fail " 2 a scan without the token: exit status $got"
fi
if [ -n "$access_log" ]; then
    on_site "tail -n +$((${before:-0} + 1)) $access_log" | grep 'site-check/' > "$work/log"
    : > "$work/err"
    if [ ! -s "$work/log" ]; then
        fail " 2 the log shows no request of Hokorobi: is it the right one, with the user agent?"
        # shellcheck disable=SC2016
        on_site "grep -ls well-known/hokorobi.txt $(dirname "$access_log")/*.log" 2>/dev/null \
            | sed 's/^/        there are requests for a token in /'
    elif grep -qv '"GET \(/\|/\.well-known/hokorobi\.txt\) HTTP' "$work/log"; then
        fail " 2 the log shows other requests than for / and the token"
    else
        pass " 2 only / and the token were asked for"
    fi
else
    skip " 2 what was asked for: no --access-log"
fi

# 3 and 9
if ! on_site "test -d $webroot/.well-known"; then
    on_site "umask 022; mkdir $webroot/.well-known" || die "cannot write to $webroot (--sudo?)"
    made_dir=1
fi
"$bin" token --data-dir "$work/data" --address-file "$address_file" > "$work/token" 2> "$work/err" || die "no token: $(cat "$work/err")"
put .well-known/hokorobi.txt "$work/token" || die "cannot put the token on the site"
scan full --baseline "$work/last.json" --save "$work/last.json"
case $got in
    0|1) pass " 3 a full scan with the token: exit status $got" ;;
    *) fail " 3 a full scan with the token: exit status $got"; reasons full ;;
esac
if [ $got -eq 2 ]; then
    # The rest would fail in the same way
    grep -q 'no valid token' "$work/err" && die "the service does not show the token: is $webroot what it serves as /?"
    die "the service cannot be scanned"
fi
if [ -s "$work/full.out" ]; then
    echo "      See whether you expect this:"
    grep '^\[' "$work/full.out" | mask
    # Limits and the like; what failed is above
    [ $got -eq 3 ] || reasons full
fi
if [ -s "$work/last.json" ]; then
    scan again --baseline "$work/last.json"
    if [ $got -eq 0 ] && ! grep -q '^\[' "$work/again.out"; then
        pass " 9 a second scan finds nothing new"
    elif [ $got -eq 3 ]; then
        fail " 9 a second scan is not complete (exit status 3):"
        reasons again
    else
        fail " 9 a second scan: exit status $got (does the site change by itself?)"
        grep '^\[' "$work/again.out" | sed 's/^/        /'
    fi
else
    fail " 9 there is no report to compare with"
fi

# 13, with a server on this machine, and with a clearnet site if there is one
compare() {
    name=$1; shift
    echo "      ... $name, since $(date +%H:%M:%S)"
    # shellcheck disable=SC2086
    "$bin" compare --data-dir "$work/data" --address-file "$address_file" $short "$@" > "$work/$name.out" 2> "$work/err"
    got=$?
    cp "$work/err" "$work/$name.err"
    case $got in
        0|1|3) pass "13 a comparison ($name): exit status $got"
            echo "      See whether you expect this:"
            grep '^\[' "$work/$name.out" | mask
            reasons "$name" ;;
        *) fail "13 a comparison ($name): exit status $got" ;;
    esac
}
python3 -u -m http.server --bind 127.0.0.1 --directory "$work/www" 0 > "$work/www.log" 2>&1 &
server_pid=$!
sleep 3
port=$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$work/www.log" | head -1)
short='--max-pages 5 --max-files 2'
compare compare-local "http://127.0.0.1:$port"
kill $server_pid 2>/dev/null; server_pid=
if [ -n "$clearnet" ]; then
    "$bin" token --data-dir "$work/data" "$clearnet" > "$work/token2" 2> "$work/err" || die "no token for $clearnet: $(cat "$work/err")"
    # A name of random digits, made for this run: no other file has it
    path=$("$bin" token --path --data-dir "$work/data" "$clearnet" 2>/dev/null)
    case ${path#/} in *[!0-9a-f.tx]*|'') die "no place for the token of the clearnet site" ;; esac
    clearnet_token=$path
    if on_clearnet "set -C; umask 022; cat > $clearnet_dir$path" < "$work/token2"; then
        compare compare-clearnet "$clearnet"
    else
        fail "13 cannot put the token on the clearnet site"
    fi
    remove_clearnet || fail "   the token could not be removed from the clearnet site"
else
    skip "13 with a clearnet site: no --clearnet"
fi
short='--max-pages 5 --max-files 2 --ports none'

# 6
# shellcheck disable=SC2086
scan json --format json $short
if [ $got -ne 2 ] && python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["format"] != 1)' < "$work/json.out" 2>/dev/null; then
    pass " 6 --format json is JSON"
else
    fail " 6 --format json: exit status $got"
fi

# 10, with a state of its own: nothing is known but the bridge
if [ -n "$bridges" ]; then
    mkdir "$work/data2"; cp "$work/data/token-secret" "$work/data2/"
    # shellcheck disable=SC2086
    scan bridges --data-dir "$work/data2" --bridges-file "$bridges" $short
    case $got in
        0|1) pass "10 a scan through a bridge" ;;
        *) fail "10 a scan through a bridge: exit status $got"; reasons bridges ;;
    esac
else
    skip "10 a scan through a bridge: no --bridges-file"
fi

# 5 and 11.  The mark stands for a secret: yours are not put on the site
mark="hokorobi-live-$(openssl rand -hex 8)"
{ [ -z "$secrets" ] || cat "$secrets"; echo; echo "$mark"; } > "$work/secrets"
echo "TEST_KEY=$mark" > "$work/env"
echo "<title>Adminer</title>$mark" > "$work/adminer"
if put .env "$work/env" && put adminer.php "$work/adminer"; then
    # shellcheck disable=SC2086
    scan mistakes --secrets-file "$work/secrets" $short
    what=$(grep -oE '\((web\.exposed-file|web\.admin-page)\)' "$work/mistakes.out" | sort -u | tr '\n' ' ')
    if [ $got -eq 1 ] && [ -n "$what" ]; then
        pass " 5 finds the mistakes on the site: $what"
        case $what in *exposed*) ;; *) echo "      (.env was not found: the server may refuse such files, which is right)" ;; esac
    else
        fail " 5 the mistakes on the site: exit status $got"
    fi
    grep -v '^[[:space:]]*$' "$work/secrets" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' > "$work/patterns"
    if ! grep -q '(own-secret)' "$work/mistakes.out"; then
        fail "11 a string of --secrets-file was not found"
    elif grep -qiF -f "$work/patterns" "$work/mistakes.out"; then
        fail "11 the report repeats a string of --secrets-file"
    else
        pass "11 finds a string of --secrets-file and does not repeat it"
    fi
    [ -n "$secrets" ] || skip "11 with your own strings: no --secrets-file"
else
    fail " 5 cannot put the mistakes on the site"
fi
remove_all || fail "   not everything could be removed from the site"

# 4
# shellcheck disable=SC2086
scan without-token --without-token $short
if { [ $got -eq 0 ] || [ $got -eq 1 ]; } && grep -q 'scanned without a token' "$work/without-token.out"; then
    pass " 4 --without-token, and the report says so"
else
    fail " 4 --without-token: exit status $got"
    reasons without-token
fi

# 7: a valid address that no one has
openssl genpkey -algorithm ed25519 2>/dev/null | openssl pkey -pubout -outform DER 2>/dev/null | python3 -c '
import base64, hashlib, sys
k = sys.stdin.buffer.read()[-32:]
c = hashlib.sha3_256(b".onion checksum" + k + b"\3").digest()[:2]
print(base64.b32encode(k + c + b"\3").decode().lower() + ".onion")' > "$work/nobody"
address_file=$work/nobody
scan nobody --without-token
if [ $got -eq 2 ] && [ ! -s "$work/nobody.out" ] && grep -q 'published no descriptor' "$work/err"; then
    pass " 7 a service that is not running is explained"
else
    fail " 7 a service that is not running: exit status $got"
fi

# 14: from here on, the site is another one
if [ -n "$i2p" ]; then
    [ -z "${made_dir:-}" ] || on_site "rmdir $webroot/.well-known" 2>/dev/null
    made_dir=
    webroot=$i2p_dir host=$i2p_host
    echo "$i2p" > "$work/i2p"; address_file=$work/i2p
    "$bin" token --data-dir "$work/data" --address-file "$address_file" > "$work/token3" 2> "$work/err" || die "no token for $i2p: $(cat "$work/err")"
    if ! on_site "test ! -e $webroot/.well-known/hokorobi.txt"; then
        fail "14 $webroot/.well-known/hokorobi.txt exists, or $webroot cannot be reached"
    else
        if ! on_site "test -d $webroot/.well-known" && on_site "umask 022; mkdir $webroot/.well-known"; then
            made_dir=1
        fi
        if put .well-known/hokorobi.txt "$work/token3"; then
            scan i2p --sam "$sam" --max-pages 5 --max-files 2
            case $got in
                0|1|3) pass "14 a scan of the I2P site: exit status $got"
                    echo "      See whether you expect this:"
                    grep '^\[' "$work/i2p.out" | mask
                    reasons i2p ;;
                *) fail "14 a scan of the I2P site: exit status $got" ;;
            esac
        else
            fail "14 cannot put the token on the I2P site"
        fi
        remove_all || fail "   the token could not be removed from the I2P site"
    fi
else
    skip "14 an I2P site: no --i2p"
fi

echo
echo "$(date +%F), $said: $passed passed, $failed failed, $left_out left out"
[ $failed -eq 0 ] || exit 1
[ $left_out -eq 0 ] || exit 3
