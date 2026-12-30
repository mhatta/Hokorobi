# Releasing Hokorobi

A release is a signed tag and, on GitHub, `hokorobi-VERSION.zip`, the plugin
`hokorobi.su3` with its certificate, and `SHA256SUMS` with its signature.  Nothing goes to Maven Central.  The examples
are for 0.6.0.

Make a release only when all three hold:

1. CI passes on the commit to be tagged: the unit tests on JDK 17 and 21, and
   the scans in the test networks (chutney for Tor, i2pd for I2P).
2. The live test below passes with the zip itself.
3. Everything the release needs is published: `orchid` and `orchid-pow`, at
   the version that `build.gradle` names, are on Maven Central.

## Before the tag

1. **Orchid.**  Both files must be there (200, not 404):

   ```sh
   v=$(sed -n "s/.*orchidVersion = '\(.*\)'/\1/p" build.gradle)
   for a in orchid orchid-pow; do
       curl -s -o /dev/null -w "$a $v %{http_code}\n" \
           "https://repo1.maven.org/maven2/org/mhatta/$a/$v/$a-$v.pom"
   done
   ```

   They must be the files that `gradle/verification-metadata.xml` names, or no
   one can build the release.  Each line must end in 1:

   ```sh
   for a in orchid orchid-pow; do
       sum=$(curl -sf "https://repo1.maven.org/maven2/org/mhatta/$a/$v/$a-$v.jar" | sha256sum | cut -d' ' -f1)
       echo "$a $sum $(grep -c "$sum" gradle/verification-metadata.xml)"
   done
   ```

   A copy in `~/.m2` hides a missing one.  Look for it, and move it away if
   there is one:

   ```sh
   ls -d ~/.m2/repository/org/mhatta/orchid*/"$v"
   ```

2. **Version and changelog.**  Set `version` in `build.gradle`, and in
   `CHANGELOG.md` replace `(unreleased)` with the date.  Check that the lists
   of findings and of limits in `README.md`, and `THIRD-PARTY.md`, are still
   true.

   ```sh
   grep -n "version = \|orchidVersion = \|jsoupVersion = " build.gradle
   head -5 CHANGELOG.md
   git commit -am "Release 0.6.0"
   ```

3. **CI.**  It runs on pushes to `master`, not on tags: push first, and tag
   only what has passed.

   ```sh
   git push origin master
   gh run list --branch master --commit "$(git rev-parse HEAD)"
   gh run watch RUN_ID --exit-status
   ```

4. **Build the zip**, from a fresh clone so that nothing local gets in, with
   JDK 17:

   ```sh
   git clone git@github.com:mhatta/hokorobi.git /tmp/hokorobi-release
   cd /tmp/hokorobi-release
   ./gradlew build :hokorobi-tor:distZip
   unzip -l hokorobi-tor/build/distributions/hokorobi-0.6.0.zip
   ```

   It holds `bin/`, seven jars in `lib/` (`hokorobi-core`, `hokorobi-audit`,
   `hokorobi-i2p`, `hokorobi-tor`, `orchid`, `orchid-pow`, `jsoup`), and the README, changelog and licences.

5. **Build and sign the plugin**, in the same clone:

   ```sh
   ./gradlew :hokorobi-plugin:pluginZip
   tools/plugin/sign.sh sign hokorobi-plugin/build/distributions/hokorobi-plugin-0.6.0.zip hokorobi.su3
   ```

   It asks for the password of the plugin's key, which is made once, see
   [below](#the-key-of-the-plugin).

6. **Live test**, below, and that of the plugin.

If anything fails, repair it on `master` and start again from step 3.  No tag
has been made yet, so there is nothing to undo.

## Live test

Over the real Tor network, with an onion service of your own, and with the zip
that will be published.  `tools/live-test.sh` does all of the table below:

```sh
echo youraddress.onion > /tmp/address
tools/live-test.sh --address-file /tmp/address --webroot server:/var/www/site --sudo \
    --access-log /var/log/apache2/access.log --secrets-file secrets --bridges-file bridges \
    --clearnet www.example.org --clearnet-webroot server:/var/www/clearnet \
    --i2p youraddress.b32.i2p --i2p-webroot server:/var/www/i2p \
    hokorobi-tor/build/distributions/hokorobi-0.6.0.zip
```

Without `server:` the site is on this machine.  `--sudo` is needed only if you
may not write to the directory yourself; over ssh, sudo must not ask for a
password.  The script puts the token and two harmless files on the site and
deletes them at the end.  It must end in "0 failed"; what is left out has to be known from
elsewhere, such as the test network for a server that keeps no log.  Read what it
prints under "See whether you expect this".  `tools/live-test.sh --help` tells
the rest.

By hand, it is this:

```sh
unzip -d /tmp/hokorobi-live hokorobi-tor/build/distributions/hokorobi-0.6.0.zip
cd /tmp/hokorobi-live/hokorobi-0.6.0
bin/hokorobi --version
```

| | Do | Expect |
|---|---|---|
| 1 | `bin/hokorobi --version` | the versions of Hokorobi and Orchid that are being released |
| 2 | `scan` the service without its token | refused, exit status 2, and only the token's path (and `/`) in the server's log |
| 3 | put the output of `token` on the site, and `scan` | a report; "Not checked" has nothing unexpected |
| 4 | `scan --without-token` after removing the token | a report that says there was no token |
| 5 | put a harmless copy of a mistake on the site, such as a file `.env` with `TEST_KEY=x`, and `scan` | `web.exposed-file`, exit status 1.  Remove the file |
| 6 | `scan --format json` | JSON that `python3 -m json.tool` accepts |
| 7 | `scan` an onion address of a service that is stopped | an explanation, exit status 2 |
| 8 | `scan http://127.0.0.1:PORT` on the server | a report without Tor being started |
| 9 | `scan --baseline t.json --save t.json` twice | the second report says that nothing new was found, exit status 0 |
| 10 | `scan --bridges-file FILE` with a bridge of your own or from bridges.torproject.org | a report |
| 11 | `scan --secrets-file FILE` with the server's IP address and host name in it | a report in which neither can be found |
| 12 | on the server: `sudo bin/hokorobi audit` | a report; what it finds is true.  "Not checked" names nothing that could not be read |
| 13 | `compare` the service with a clearnet site of yours, both with their token | a report; what it finds is true |
| 14 | with an I2P router that has its SAM bridge running: `scan` an I2P site of yours, with its token | a report; "Not checked" has nothing unexpected |

### The plugin

With a Java I2P router that has a site of yours, and `hokorobi.su3` as it will be
published:

| | Do | Expect |
|---|---|---|
| 1 | install it without its certificate | refused |
| 2 | put `hokorobi_at_mail.i2p.crt` in place and install it | "installed and started", and a page at `/hokorobi/` that lists your sites |
| 3 | "Check all sites" | a report for each; what it finds is true |
| 4 | "Check all sites" again | what was there before is marked "found before" |
| 5 | "Stop" while it checks | the check ends within seconds |
| 6 | "Check the settings of this router" | a report; what it finds is true |
| 7 | with the release before installed: install this one, and start the router again | the console shows the new version, and the reports are still there |

Note the date, the tor version of the service and anything odd in the notes
of the release.

## The tag and the release

```sh
cd /tmp/hokorobi-release
test "$(git rev-parse HEAD)" = "$(git ls-remote origin refs/heads/master | cut -f1)" && echo same
git tag -s v0.6.0 -m "Hokorobi 0.6.0"
git tag -v v0.6.0
git push origin v0.6.0

mkdir /tmp/hokorobi-files
cp hokorobi-tor/build/distributions/hokorobi-0.6.0.zip hokorobi.su3 ~/.i2p-plugin-keys/hokorobi_at_mail.i2p.crt /tmp/hokorobi-files
cd /tmp/hokorobi-files
sha256sum hokorobi-0.6.0.zip hokorobi.su3 hokorobi_at_mail.i2p.crt > SHA256SUMS
gpg --local-user 643CD2E8DDCB00F8F158121BDDAE12626E141035 --armor --detach-sign SHA256SUMS
```

`same` must be printed: otherwise `master` has moved since the zip was
tested.  The key is the one whose fingerprint is in the README; if it ever
changes, change it there too, in a commit that the old key signs.  The clone does not have the settings of your working copy: if git
asks who you are, set `user.name`, `user.email` and `user.signingkey` in it.  Then write the notes from the changelog and publish:

```sh
gh release create v0.6.0 --repo mhatta/hokorobi --verify-tag \
    --title "Hokorobi 0.6.0" --notes-file NOTES.md \
    hokorobi-0.6.0.zip hokorobi.su3 hokorobi_at_mail.i2p.crt SHA256SUMS SHA256SUMS.asc
```

Routers look for updates of the plugin at the address in
`hokorobi-plugin/src/plugin/plugin.config` (`updateURL.su3`): copy `hokorobi.su3` there
as well.

Add `--prerelease` as long as Hokorobi is experimental, if it should not be
shown as the latest stable release.

## After the release

1. Download the zip from the release page and check it as a user would:

   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
   ```

2. On `master`, set `version` in `build.gradle` to the next one and open a new
   section `(unreleased)` in `CHANGELOG.md`.
3. Delete `/tmp/hokorobi-release`, `/tmp/hokorobi-live` and `/tmp/hokorobi-files`, and the token from
   the site.

## The key of the plugin

Routers know the plugin by its signer, `hokorobi@mail.i2p`, and take updates
from no other key.  It is for this plugin only, and is made once, on a machine
of yours:

```sh
tools/plugin/sign.sh keygen
```

This writes two files to `~/.i2p-plugin-keys`: `hokorobi_at_mail.i2p.ks`, the
secret key, and `hokorobi_at_mail.i2p.crt`, the certificate.  Keep a copy of the
first, and its password, away from the machine: without them, everyone who
has the plugin must delete it and trust a new certificate.  Neither belongs
into the repository.

It prints the fingerprint of the certificate.  Put that into the README beside
that of the OpenPGP key, and on <https://www.mhatta.org/>: whoever could replace the files of
a release could replace its certificate too.

## If a release is bad

Never move or reuse a published tag.  Say what is wrong at the top of the
release's notes, mark the release as a pre-release, and publish the next patch
version (0.6.1).

## Reproducible builds

The same tag gives the same zip, byte for byte, when it is built with the same
JDK version (17):

```sh
git clone https://github.com/mhatta/hokorobi && cd hokorobi
git checkout v0.6.0
./gradlew :hokorobi-tor:distZip
sha256sum hokorobi-tor/build/distributions/hokorobi-0.6.0.zip
```

The same goes for `./gradlew :hokorobi-plugin:pluginZip`, and what is signed
is that file as it is:

```sh
i2p=hokorobi-plugin/build/signing/i2p.jar
./gradlew :hokorobi-plugin:signingLibrary
java -cp $i2p net.i2p.crypto.SU3File extract -k hokorobi_at_mail.i2p.crt hokorobi.su3 signed.zip
cmp signed.zip hokorobi-plugin/build/distributions/hokorobi-plugin-0.6.0.zip
```

This does not hold for 0.1.0, whose archives were compressed: the result
depended on the zlib of the machine.  Unpacked, the contents are the same.

## Libraries

`gradle/verification-metadata.xml` holds the SHA-256 of every library, and the
build stops at any other file.  For a new version of one:

1. Change the version in `build.gradle`.
2. `./gradlew --write-verification-metadata sha256 build` adds the new hashes.
   It writes down whatever it was given: compare them with the publisher's
   (Maven Central has a `.sha256` or `.sha1` beside each file), and make sure
   that no copy in `~/.m2` was used.
3. Remove the old entries.

Those of I2P and the servlet API are only compiled against: every router has
its own.  `i2pVersion` is the oldest that the plugin runs in.

To try an Orchid that is not published, use `-PorchidDir=../Orchid`, which
needs no hash.
