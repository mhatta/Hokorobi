# Changelog

## 0.6.0 (unreleased)

Checks I2P sites as well, also from the console of an I2P router, and looks for
more of the known leaks.  There was no release 0.5.0.

New for I2P:

- `hokorobi scan` and `hokorobi token` take the address of an I2P site
  (`example.i2p` or `....b32.i2p`).  The site is reached through an I2P router
  that is running, Java I2P or i2pd, over its SAM bridge (`--sam`); nothing is
  added to the libraries of the release.
- A scan tells whether the tunnel before the site is one for web sites
  (`i2p.plain-tunnel`), and whether a visitor can choose the I2P address that
  the site takes them for (`i2p.forged-destination`).
- `hokorobi audit` reads the settings of Java I2P and i2pd: where tunnels
  lead (`i2p.tunnel-target`), their type (`i2p.tunnel-type`), who can read or
  has a copy of a site's key (`i2p.key-permissions`, `key.copy`), and who gets to the
  router console and other interfaces of the router (`i2p.console`,
  `i2p.interface`).  What it knows of web servers, ports and ways past the
  network it applies to the servers behind the tunnels too.  `--i2p-dir` names
  settings in another place.
- A scan over I2P asks many times over one connection: a tunnel of Java I2P
  takes 80 connections an hour from one visitor.
- A plugin for Java I2P (`hokorobi.su3`).  Its page lists the tunnels of the
  router that lead to a site, checks one or all of them, and marks what the check before
  found too.  It goes through the router itself, without the SAM bridge, and needs no
  token.  The public addresses of the machine and the router are looked for on
  each site.
- The page also audits the settings of the router and of the servers behind
  its tunnels, except on Windows.

New:

- A scan reads the scripts of a site for clearnet addresses: those that they go
  to or are set to (`web.clearnet-script`), STUN and TURN servers
  (`web.webrtc-server`) and, for information, others (`web.script-address`).
- `hokorobi compare` checks where the `Onion-Location` of the clearnet site
  leads: to this onion service, to another one, or to no onion address at all.
- The report has the number of introduction points, the lifetime of the
  descriptor and the effort of the proof of work, and says if the service has
  few or many introduction points or asks for proof of work at the moment.

Changed:

- The audit no longer reports the copies that Java I2P keeps of its keys in
  `i2ptunnel-keyBackup`, unless other users can read them (`key.copy`).
- A site whose front page sends visitors to another onion or I2P address is no
  longer reported as complete: the report names the address, which was not
  read, and the exit status is 3.

Fixed:

- An IPv4 address in `--secrets-file` is no longer found within a longer one:
  192.0.2.1 is not in 192.0.2.10.

Also:

- Uses Orchid 3.6.1.  `hokorobi compare` no longer waits for the whole timeout
  where the clearnet site has a closed port, and a machine that was asleep or
  offline for some hours gets on with the network state that it has.

## 0.4.0 (2026-12-29)

Tells what ties an onion service to another site of the same operator, and
looks for more of the known leaks.

New:

- `hokorobi compare ADDRESS.onion www.example.org` reads two sites that both
  have their token and tells what they have in common: certificates, SSH host
  keys, icons, files and their times, passages, titles, contacts, IDs, unusual
  headers, clocks that are wrong by the same time, and whether the server of the
  one shows the other.  The clearnet site is reached over Tor, and its token
  (`token --path` tells where it goes) does not show what it is for.
- A scan finds
  - the name that a server puts into redirects when it is asked without a Host
    header, and its port;
  - clearnet addresses in `canonical` links, `robots.txt`, `sitemap.xml` and
    other places that no page links to;
  - WordPress's users, XML-RPC interface, address and time zone, and the last two
    of MediaWiki;
  - copies of settings and scripts, database dumps, archives, editors' settings,
    logs and SSH keys that were left on the site;
  - source maps, and paths that name a user;
  - a wrong clock and the time zone, also in the header of gzip data;
  - addresses in the cookies of BIG-IP load balancers;
  - more pages for administrators;
  - metadata in MP4, QuickTime, WebM, HEIC, AVIF, SVG, Office and OpenDocument
    files;
  - for information: mail addresses, PGP keys and addresses for payments;
  - a certificate that the machine made with its own name.
- The audit finds a control port of tor that asks for no password.

Changed:

- `outbound.connection` lists users, not every port that they are connected to:
  a server with many connections had a report that was new every time.
- A scan asks for some 60 more paths of each web server, and takes longer.

Repaired:

- A check that fails no longer ends the scan: the report says so, has what the
  others found, and counts as not complete.
- The audit reads the settings that a distribution puts before `torrc`
  (`--defaults-torrc`).
- A cookie domain of more than 253 characters was cut, and could show a part of
  a string of `--secrets-file`.

## 0.3.0 (2026-12-28)

Looks at the server from the inside as well.

New:

- `hokorobi audit`, to be run on the server: reads the settings of tor and of
  the servers behind the service, and finds what no visitor can see.  It
  connects to nothing, runs no program and changes nothing.
  - tor: single onion services, a relay on the same machine, who can read the
    key, where `HiddenServicePort` leads.
  - Whether the server behind the service answers on other addresses too.
  - Apache, nginx, HAProxy: rules for local clients, which let in everyone who
    comes over Tor; clearnet sites at the same port; paths served on all sites.
    The rules are worked out, and the tests compare the result with what the
    real Apache and nginx do (`tools/access-rules.sh`).
  - PHP-FPM's status page, Grafana's `auth.proxy`.
  - SSH: a host key that the machine also shows elsewhere.
  - Ways out past Tor: open connections, proxies to other hosts, mail, OCSP
    stapling, and whether a firewall is in the way.
  - Copies of the service's key on the site, in backups and in git repositories.
- `tools/live-test.sh` runs the audit on the site's machine if that has Java.

Changed:

- Uses Orchid 3.6.0.  Where a service does not answer in time, the report says
  what was being waited for: its descriptor, its introduction points, the
  service itself or the server behind it.
- `tor.no-pow` no longer advises to turn proof of work on without telling the
  other side: how hard the puzzle is can be watched by everyone, and could help
  to find the server during an attack.

## 0.2.0 (2026-12-25)

Repairs what a security audit of 0.1.0 found, and compares a scan with the one
before.

Changes to mind when you upgrade:

- **New exit status 3**: nothing was found, but something that should have been
  checked could not be, or there were too many findings to list.  0.1.0
  answered 0.  `--allow-incomplete` brings that back.
- Port 443 is scanned besides port 80, even if port 80 only redirects there, so
  a scan may find more and take longer.
- `--max-images` is now `--max-files` and counts PDF files as well.  The old
  name still works.

Repaired:

- Pages that a server sends compressed although it was told not to were not
  read, and nothing said so.  gzip and deflate are now unpacked, and anything
  else is reported.
- Pages of more than 512 KB, links that were left alone, and links that are too
  long were left out without a word.  They are now under "Not checked", and
  `/css/reset.css` is read.
- Links that browsers understand and Java does not were passed over: those with
  Japanese or other letters written as they are, or with characters such as
  `|`.  So were the links of pages without a Content-Type, and `/a//b` was read
  as `/a/b`.
- The strings of `--secrets-file` are found in pages in Shift_JIS, EUC-JP and
  other encodings, as HTML entities, and percent-encoded in links.  An entry may
  be as short as two kanji.
- Strings of `--secrets-file` appeared in the report when another check found
  them, and so did values in URLs (`?session=...`, `;jsessionid=...`).  They are
  blanked.
- A server that sent its TLS handshake very slowly could hold a scan for ever.
  Each answer now has a limit as a whole, and so has the scan (`--max-minutes`,
  60).
- Huge pages could fill the memory; Hokorobi then ended with exit status 1 and
  no report.  Links, findings and what is kept in memory have limits, and an
  unexpected failure gives exit status 2.
- Of files that should not be there (keys, `.env`), no more is read than it
  takes to recognize them.
- Links to host names with an underscore were overlooked.

- A request that failed made the whole scan incomplete.  It is now made a second
  time, up to a limit: over Tor a circuit breaks now and then.

New:

- `--baseline` and `--save`: tell what is new since an earlier report.
  `--accept-file`: findings to leave alone.
- `web.admin-page`: Munin, AWStats, Webalizer, HAProxy's statistics, SmokePing,
  phpMyAdmin, phpPgAdmin, Adminer and PHP-FPM's status.
- `web.clearnet-header`: clearnet hosts in Content-Security-Policy,
  Access-Control-Allow-Origin, Link and other headers.  `web.clearnet-redirect`
  also sees the Refresh header and `<meta http-equiv="refresh">`.
- `web.document-metadata`: author, program and time zone of PDF files.
  Metadata of WebP images, and XMP in images.
- IPv6 addresses in headers and pages, and in `--secrets-file` in any spelling.
- Services without a web server can be scanned, with `--key-dir` on their
  server in place of the token.
- `--bridges-file`: connect through bridges.
- `--address-file`: keep the address off the command line.
- JSON reports have `status`, `complete` and `gone`, and up to 100 places of a
  finding instead of 5.  The format is still 1, and reports of 0.1.0 can be
  used with `--baseline`.

The release:

- The jars and the zip are not compressed any more, so that they do not depend
  on the zlib of the machine that builds them.
- The build checks the SHA-256 of every library
  (`gradle/verification-metadata.xml`).
- The fingerprint of the signing key is in the README.

## 0.1.0 (2026-12-24)

First version, experimental.

- Checks a version 3 onion service: its web site, descriptor, certificate and
  other ports.  Checks a web server on this machine without Tor.
- A scan needs a token on the site; `--without-token` is for services you run,
  or whose operator agreed, where no file can be put.
- A site whose port 80 only redirects to HTTPS is scanned at port 443.
- Uses Orchid 3.5.0.
