# Releasing Hokorobi

A release is a signed tag and, on GitHub, `hokorobi-VERSION.zip` with
`SHA256SUMS` and its signature.  Nothing goes to Maven Central.  The examples
are for 0.5.0.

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
   git commit -am "Release 0.5.0"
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
   unzip -l hokorobi-tor/build/distributions/hokorobi-0.5.0.zip
   ```

   It holds `bin/`, seven jars in `lib/` (`hokorobi-core`, `hokorobi-audit`,
   `hokorobi-i2p`, `hokorobi-tor`, `orchid`, `orchid-pow`, `jsoup`), and the README, changelog and licences.

5. **Live test**, below.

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
    hokorobi-tor/build/distributions/hokorobi-0.5.0.zip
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
unzip -d /tmp/hokorobi-live hokorobi-tor/build/distributions/hokorobi-0.5.0.zip
cd /tmp/hokorobi-live/hokorobi-0.5.0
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

Note the date, the tor version of the service and anything odd in the notes
of the release.

## The tag and the release

```sh
cd /tmp/hokorobi-release
test "$(git rev-parse HEAD)" = "$(git ls-remote origin refs/heads/master | cut -f1)" && echo same
git tag -s v0.5.0 -m "Hokorobi 0.5.0"
git tag -v v0.5.0
git push origin v0.5.0

cd hokorobi-tor/build/distributions
sha256sum hokorobi-0.5.0.zip > SHA256SUMS
gpg --local-user 643CD2E8DDCB00F8F158121BDDAE12626E141035 --armor --detach-sign SHA256SUMS
```

`same` must be printed: otherwise `master` has moved since the zip was
tested.  The key is the one whose fingerprint is in the README; if it ever
changes, change it there too, in a commit that the old key signs.  The clone does not have the settings of your working copy: if git
asks who you are, set `user.name`, `user.email` and `user.signingkey` in it.  Then write the notes from the changelog and publish:

```sh
gh release create v0.5.0 --repo mhatta/hokorobi --verify-tag \
    --title "Hokorobi 0.5.0" --notes-file NOTES.md \
    hokorobi-0.5.0.zip SHA256SUMS SHA256SUMS.asc
```

Add `--prerelease` as long as Hokorobi is experimental, if it should not be
shown as the latest stable release.

## After the release

1. Download the zip from the release page and check it as a user would:

   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
   ```

2. On `master`, set `version` in `build.gradle` to the next one and open a new
   section `(unreleased)` in `CHANGELOG.md`.
3. Delete `/tmp/hokorobi-release` and `/tmp/hokorobi-live`, and the token from
   the site.

## If a release is bad

Never move or reuse a published tag.  Say what is wrong at the top of the
release's notes, mark the release as a pre-release, and publish the next patch
version (0.4.1).

## Reproducible builds

The same tag gives the same zip, byte for byte, when it is built with the same
JDK version (17):

```sh
git clone https://github.com/mhatta/hokorobi && cd hokorobi
git checkout v0.5.0
./gradlew :hokorobi-tor:distZip
sha256sum hokorobi-tor/build/distributions/hokorobi-0.5.0.zip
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

To try an Orchid that is not published, use `-PorchidDir=../Orchid`, which
needs no hash.
