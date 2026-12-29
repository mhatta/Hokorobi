#!/bin/sh
# Run Hokorobi's integration check against an I2P test network: a few i2pd
# routers on this machine that know only each other.
#
#   tools/i2p/run.sh [/path/to/i2pd]
#
# Needs i2pd (tried with 3.0.0; 2.49, as in Ubuntu 24.04, crashes in a network
# this small), Python 3, ip (iproute2) and unshare (util-linux).
#
# The routers get public addresses, as I2P does not take others, in a network
# namespace of their own: nothing they send leaves it.  Where users may not
# make one, UNSHARE="sudo unshare -n" does it as root.  GRADLE names another
# gradle than ./gradlew.
set -eu

project_dir=$(cd "$(dirname "$0")/../.." && pwd)
routers=8

if [ "${1:-}" != --inside ]; then
    i2pd=$(command -v "${1:-i2pd}") || { echo "$0: no i2pd: ${1:-i2pd}" >&2; exit 2; }
    i2pd=$(cd "$(dirname "$i2pd")" && pwd)/$(basename "$i2pd")
    cd "$project_dir"
    java=$(command -v "${JAVA_HOME:+$JAVA_HOME/bin/}java") || { echo "$0: no java" >&2; exit 2; }
    # Gradle has no part in what happens inside: there is no way to a repository
    # from there, and sudo may leave nothing of the environment
    # shellcheck disable=SC2086
    ${GRADLE:-./gradlew --no-daemon} :hokorobi-tor:i2pClasspath
    # shellcheck disable=SC2086
    exec ${UNSHARE:-unshare -rn} "$project_dir/tools/i2p/run.sh" --inside "$i2pd" "$java"
fi

i2pd=$2
java=$3
dir=$(mktemp -d "${TMPDIR:-/tmp}/hokorobi-i2p.XXXXXX")
echo "the routers are in $dir"

stop() {
    for i in $(seq $routers); do
        [ ! -f "$dir/$i.pid" ] || kill "$(cat "$dir/$i.pid")" 2>/dev/null || true
    done
}
trap stop EXIT

start() {
    "$i2pd" --datadir="$dir/$1" --conf="$dir/$1/i2pd.conf" --tunconf="$dir/$1/tunnels.conf" --tunnelsdir="$dir/$1/tunnels.d" \
        > "$dir/$1/out" 2>&1 &
    echo $! > "$dir/$1.pid"
}

ip link set lo up
for i in $(seq $routers); do
    ip addr add "$((50 + i)).$i.0.1/32" dev lo
    mkdir -p "$dir/$i/netDb"
    : > "$dir/$i/tunnels.conf"
    cat > "$dir/$i/i2pd.conf" <<CONF
netid = 77
host = $((50 + i)).$i.0.1
address4 = $((50 + i)).$i.0.1
port = $((21000 + i))
ipv4 = true
ipv6 = false
nat = false
floodfill = true
bandwidth = X
log = file
logfile = $dir/$i/log
loglevel = warn
[http]
address = 127.0.0.1
port = $((22000 + i))
[httpproxy]
enabled = false
[socksproxy]
enabled = false
[sam]
enabled = true
address = 127.0.0.1
port = $((23000 + i))
[ssu2]
enabled = false
[ntcp2]
enabled = true
published = true
[reseed]
threshold = 0
urls =
yggurls =
CONF
done

# Behind the second router: the ports of I2pCheck.  A tunnel for web sites, and
# a standard one
cat > "$dir/2/tunnels.conf" <<'CONF'
[site]
type = http
host = 127.0.0.1
port = 4757
inport = 80
keys = site.dat
[plain]
type = server
host = 127.0.0.1
port = 4758
inport = 80
keys = plain.dat
CONF

# Once for the routers to make their keys, then with those of the others
for i in $(seq $routers); do start "$i"; done
for i in $(seq $routers); do
    n=0
    until [ -s "$dir/$i/router.info" ]; do
        n=$((n + 1))
        [ $n -lt 60 ] || { echo "$0: router $i does not start" >&2; tail -5 "$dir/$i/log" "$dir/$i/out" >&2; exit 1; }
        sleep 0.5
    done
done
sleep 1
for i in $(seq $routers); do kill -9 "$(cat "$dir/$i.pid")"; done
python3 "$project_dir/tools/i2p/introduce.py" "$dir" $routers
for i in $(seq $routers); do start "$i"; done

# Not with exec: the routers have to be stopped afterwards
"$java" -cp "$(cat "$project_dir/hokorobi-tor/build/i2p-classpath")" org.mhatta.hokorobi.tor.I2pCheck "$dir"
