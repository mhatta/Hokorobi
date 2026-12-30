#!/bin/sh
# Turns the plugin that "./gradlew :hokorobi-plugin:pluginZip" made into
# hokorobi.su3, the signed file that I2P routers install.
#
#   tools/plugin/sign.sh keygen [KEYDIR]        makes the key, once for all releases
#   tools/plugin/sign.sh sign ZIP SU3 [KEYDIR]  signs, and checks the signature
#   tools/plugin/sign.sh verify SU3 [KEYDIR]
#
# KEYDIR is ~/.i2p-plugin-keys, and holds two files:
#   hokorobi_at_mail.i2p.ks   the secret key.  Keep a copy, and its password:
#                             routers take updates from no other key
#   hokorobi_at_mail.i2p.crt  the certificate, which routers need before they
#                             install the plugin
#
# The key's password is asked for.  The file around it has the password
# "changeit", as SU3File gives it.  i2p.jar is the one that the plugin is
# compiled against, unless $I2PJAR names another.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
type=RSA_SHA512_4096
signer=$(sed -n 's/^signer=//p' "$root/hokorobi-plugin/src/plugin/plugin.config")
name=$(echo "$signer" | sed 's/@/_at_/')

die() {
    echo "sign: $*" >&2
    exit 2
}

keys() {
    dir=${1:-$HOME/.i2p-plugin-keys}
    crt=$dir/$name.crt
    ks=$dir/$name.ks
}

su3() {
    if [ -z "${I2PJAR:-}" ]; then
        I2PJAR=$root/hokorobi-plugin/build/signing/i2p.jar
        [ -f "$I2PJAR" ] || (cd "$root" && ./gradlew -q :hokorobi-plugin:signingLibrary)
    fi
    # Without a directory of its own, I2P leaves its logs where it was started
    java -Di2p.dir.base="$tmp" -Di2p.dir.config="$tmp" -cp "$I2PJAR" net.i2p.crypto.SU3File "$@"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

case ${1:-} in
keygen)
    keys "${2:-}"
    if [ -e "$ks" ] || [ -e "$crt" ]; then
        die "there is a key already in $dir"
    fi
    (umask 077 && mkdir -p "$dir")
    chmod 700 "$dir"
    su3 keygen -t "$type" "$crt" "$ks" "$signer"
    chmod 400 "$ks"
    chmod 444 "$crt"
    echo
    echo "$ks is the secret key: keep a copy of it, and its password, in a safe place."
    echo "$crt goes into the release.  Its fingerprint, for the README:"
    keytool -printcert -file "$crt" | sed -n 's/.*SHA256: */  /p'
    ;;
sign)
    [ $# -ge 3 ] || die "see the beginning of this file"
    zip=$2 out=$3
    keys "${4:-}"
    [ -f "$ks" ] || die "no key in $dir: tools/plugin/sign.sh keygen makes it"
    version=$(unzip -p "$zip" plugin.config | sed -n 's/^version=//p')
    [ "$(unzip -p "$zip" plugin.config | sed -n 's/^signer=//p')" = "$signer" ] || die "$zip names another signer than $signer"
    case $version in
    *-SNAPSHOT | '') die "$zip is no release" ;;
    esac
    su3 sign -c PLUGIN -t "$type" "$zip" "$out" "$ks" "$version" "$signer"
    su3 verifysig -k "$crt" "$out"
    # What is in it is what was built, byte for byte
    su3 extract -k "$crt" "$out" "$tmp/plugin.zip" > /dev/null
    cmp "$zip" "$tmp/plugin.zip"
    echo "$out: Hokorobi $version, signed by $signer"
    ;;
verify)
    [ $# -ge 2 ] || die "see the beginning of this file"
    keys "${3:-}"
    su3 showversion "$2"
    su3 verifysig -k "$crt" "$2"
    ;;
*)
    die "keygen, sign or verify: see the beginning of this file"
    ;;
esac
