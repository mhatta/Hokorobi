#!/bin/sh
# Run Hokorobi's integration check against a Tor test network made by
# chutney:
#
#   tools/chutney/run.sh /path/to/chutney
#
# Needs tor and tor-gencert (CHUTNEY_TOR and CHUTNEY_TOR_GENCERT name
# others) and Python 3 with what chutney imports (on Python 3.12 and later:
# pip install --require-hashes -r tools/chutney/requirements.txt).
#
# CHUTNEY_IPV4_ONLY=1 makes the relays listen on 127.0.0.1 only, for
# machines without IPv6.  GRADLE names another gradle than ./gradlew.
set -eu

chutney_dir=$(cd "${1:?usage: $0 /path/to/chutney}" && pwd)
project_dir=$(cd "$(dirname "$0")/../.." && pwd)
network="$project_dir/tools/chutney/hokorobi"

export CHUTNEY_TOR="${CHUTNEY_TOR:-$(command -v tor)}"
export CHUTNEY_TOR_GENCERT="${CHUTNEY_TOR_GENCERT:-$(command -v tor-gencert)}"
# A fresh network takes more than the default minute to publish its directory
export CHUTNEY_START_TIME="${CHUTNEY_START_TIME:-300}"

cd "$chutney_dir"
stop() {
    (cd "$chutney_dir" && ./chutney stop "$network" >/dev/null 2>&1) || true
}
trap stop EXIT

./chutney configure "$network"
if [ "${CHUTNEY_IPV4_ONLY:-0}" = 1 ]; then
    sed -i -E 's/^(OrPort|DirPort) ([0-9]+)$/\1 127.0.0.1:\2/' net/nodes/*/torrc
fi
# The ports of ChutneyCheck: a web site, a mail server, TLS, a port with no
# server behind it, and TLS that never ends.  They follow the service's
# HiddenServiceDir line.  A second service has no web server.
for torrc in net/nodes/*h/torrc; do
    cat >> "$torrc" <<'PORTS'
HiddenServicePort 80 127.0.0.1:4747
HiddenServicePort 25 127.0.0.1:4748
HiddenServicePort 6379 127.0.0.1:4749
HiddenServicePort 443 127.0.0.1:4750
HiddenServicePort 8443 127.0.0.1:4751
PORTS
    cat >> "$torrc" <<SERVICE
HiddenServiceDir $(cd "$(dirname "$torrc")" && pwd)/mail_service
HiddenServicePort 25 127.0.0.1:4748
SERVICE
done
./chutney start "$network"
./chutney wait_for_bootstrap "$network"

cd "$project_dir"
# shellcheck disable=SC2086
${GRADLE:-./gradlew --no-daemon} chutneyCheck -Pchutney.nodes="$chutney_dir/net/nodes"
