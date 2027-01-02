# Hokorobi

[![CI](https://github.com/mhatta/hokorobi/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mhatta/hokorobi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mhatta/hokorobi?include_prereleases)](https://github.com/mhatta/hokorobi/releases)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)
![Java 17+](https://img.shields.io/badge/Java-17%2B-blue)

Hokorobi (綻び, "a seam coming undone") looks for the mistakes that give away
who or where an onion service or an I2P site is, so that its operator can mend
them before someone else pulls the thread.  It follows the idea of
[OnionScan](https://github.com/s-rah/onionscan), whose last version predates
version 3 onion services, and shares no code with it.

Hokorobi is written in Java and reaches the Tor network through
[Orchid](https://github.com/mhatta/Orchid): there is no `tor` to install.  For
I2P sites it uses an I2P router that is running.

**Status: experimental (0.6.0).**  Expect false alarms and gaps.

## It is for the services you run

- Before a scan, Hokorobi looks for a token on the site, which only your copy
  of Hokorobi can make.  By default there is no scan without it.
  Where you cannot put a file on the site, `--without-token` scans all the
  same.  Use it only for a service you run or whose operator agreed; the
  report notes it.
- It only reads: GET requests, the greetings of other ports, and for a
  comparison the host key of an SSH server, as `ssh-keyscan` does.  It tries no
  login and exploits nothing.  Links that look as if they changed something
  (`/logout`, `?action=delete`, ...) are left alone, and the report says so.
- It connects to the service and nowhere else, whatever the pages link to.  The
  way there leads over Tor, and over your bridge if you name one; for an I2P
  site, over your I2P router.
- The audit runs on your own server, reads files, and connects to nothing.
- It compares two sites only if both have the token, and has no option to do
  without.  What it reads for that stays in memory.
- The tokens keep honest people honest.  They cannot stop someone who sends
  another's site through a port of this machine, or changes the program.
- Reports say where a key, a position or a name is shown, but do not repeat it.
  The strings of `--secrets-file` and the values in the query of a URL
  (`?session=...`, `;jsessionid=...`) are blanked in every line.
- A report says what could not be checked, and the exit status tells a scan
  that is not complete from a clean one.

## Use

Java 17 or later is needed.  Unpack `hokorobi-VERSION.zip` from the
[releases](https://github.com/mhatta/hokorobi/releases) (see
[below](#checking-a-release) how to check it) and run `bin/hokorobi`, or build
it:

```
./gradlew installDist
export PATH="$PWD/hokorobi-tor/build/install/hokorobi/bin:$PATH"
```

A server on this machine, before it is published (without Tor, no token):

```
hokorobi scan http://127.0.0.1:8080
hokorobi scan --host youraddress.onion http://127.0.0.1:8080
```

An onion service:

```
hokorobi token youraddress.onion > /var/www/site/.well-known/hokorobi.txt
hokorobi scan youraddress.onion
rm /var/www/site/.well-known/hokorobi.txt
```

The most useful option is `--secrets-file`: a file with strings that must not
show up anywhere, one a line, such as the server's IP address, its host name
and your name.  Hokorobi looks for them in every page, header, image and
greeting.  They are not sent anywhere, and the report names them by their
number in the list.  Text inside PDF files is not searched.

`hokorobi --help` lists the options.  `--format json` is for programs.

An address given on the command line stays in the shell's history, and other
users of the machine may see it while Hokorobi runs.  `--address-file FILE`
reads it from a file, and `--address-file -` from standard input.

`--bridges-file FILE` connects to Tor through bridges, one a line as
[bridges.torproject.org](https://bridges.torproject.org/) gives them.  Plain,
obfs4 and WebTunnel bridges work; Snowflake and meek do not.  For a
WebTunnel bridge, unless its line has an IP address in `addr=`, this machine
asks its DNS server for the name of the bridge's web site.  The network can see
that, though not what you scan.

### An I2P site

```
hokorobi token youraddress.b32.i2p > /var/www/i2p/.well-known/hokorobi.txt
hokorobi scan youraddress.b32.i2p
```

A name such as `example.i2p` works too, if your router's address book has it.
The token is for the address as you give it: use the same for both commands.
Give the one that the site uses itself: if it sends visitors on from one to the
other, the scan does not follow, and its exit status is 3.

This needs an I2P router that is running, Java I2P or i2pd, with its SAM bridge.
i2pd has that on by default; in Java I2P, start "SAM application bridge" among the
clients in the router console's settings.  Hokorobi looks for it at 127.0.0.1:7656, and
`--sam ADDRESS:PORT` names another.  Nothing encrypts the way to a bridge on another machine.
The router may be the one that serves the site.  The site sees a visitor with an address that was
made for this scan.

- Java I2P's tunnels take 30 connections a minute, 80 an hour and 200 a day from
  one visitor, unless you set other limits.  Hokorobi asks many times over one
  connection, so that a scan needs few.  Where the server or an older router
  closes each, a scan may reach the limit, and says that it is not complete.  Wait an hour, or raise the
  limits for the time of the scan.
- i2pd's SAM bridge does not pass on which port is asked for.  Through i2pd, HTTPS at port 443
  is not looked at, and the report says so.
- Other ports are not tried: most tunnels answer at all of them with the site itself.
- `compare` does not take I2P sites yet.

### In the router console

Java I2P can have Hokorobi as a plugin: a page in its console lists the
router's own sites, and a button checks all of them.  It needs no token, as the
keys of the sites are there, and no SAM bridge.

The plugin needs I2P 2.11.0 or later, run by Java 17 or later, and is not for i2pd.
A router installs only what someone it knows has signed, so first:

1. Download `hokorobi_at_mail.i2p.crt` and `hokorobi.su3` from the
   [release](https://github.com/mhatta/hokorobi/releases), and
   [check](#checking-a-release) them.
2. Put the certificate into `certificates/plugin/` in the router's directory; make the
   directories if they are missing.

   | | |
   |---|---|
   | Linux | `~/.i2p` |
   | Debian and Ubuntu, as a service | `/var/lib/i2p/i2p-config` |
   | Windows | `%LOCALAPPDATA%\I2P` |
   | macOS | `~/Library/Application Support/i2p` |

3. In the console, install `hokorobi.su3` from the file, under "Plugins" in the
   settings.  The page is then at <http://127.0.0.1:7657/hokorobi/>.

- Each site is visited through tunnels and under an address of its own, so
  that the servers cannot tell that one visitor came to all of them.  The limits of
  the tunnel count, as [above](#an-i2p-site).
- The public addresses of this machine, and those that the router knows of itself at the
  time of the check, are looked for in every page as if they were in `--secrets-file`.
  A router that has just been installed may not know its own yet: the report then says so.
- A site is asked for by the name in its tunnel's settings ("Website name"), or else
  by its `.b32.i2p` address.  If it sends visitors to its name, give the tunnel that name: what
  is at another address is not read, and the report says so.
- "Check the settings of this router" is `hokorobi audit`, as the user that the
  router runs as.  That cannot read all; the page says what.  There is none
  on Windows.
- The last report of each site is in `plugins/hokorobi/reports/`, and what is
  found again is marked.  Whoever may open the console can read them, and
  start a check: give the console a password if others use the machine.
- An update takes effect when the router is started again; the console says
  so, after "Install failed".

### From cron

```
hokorobi scan --address-file address --baseline last.json --save last.json
```

compares each scan with the one before: what is new is reported in full, the
rest in one line each.  The first run has nothing to compare with.  When a
scan is not complete, what it missed counts as new when it is seen again.

Findings that are to stay as they are go into a file for `--accept-file`: the
name of the finding, and if only one place is meant, the place as the report
shows it.  A `*` at its end stands for any rest.

```
# I know, and it is meant
tor.no-pow
port.open port 22
web.image-metadata http://youraddress.onion/gallery/*
```

| Exit status | |
|---|---|
| 0 | nothing new from `--fail-on` (medium) on |
| 1 | something new was found |
| 2 | no scan: the service could not be reached, there is no token, ... |
| 3 | nothing new was found, but something that should have been checked could not be, or there were too many findings of a kind to list them all (0 with `--allow-incomplete`) |

What is left out because of a limit (`--max-pages`, `--max-files`, 512 KB of a
page) is listed under "Not checked" and does not count as a failure.

### A service without a web server

There is nowhere to put the token.  On the server itself, `--key-dir` takes its
place, and the report notes it: whoever can read the directory of the service
may scan it.  Only the file `hostname` in it is read, never the key.  As the
user that tor runs as, on Debian for example:

```
sudo -H -u debian-tor hokorobi scan --key-dir /var/lib/tor/myservice
```

### Together with a clearnet site of yours

If you run a site under your name as well, a mistake is not needed to tie the
two together: the same icon, SSH host key or sentence is enough for a search
engine.

```
hokorobi token www.example.org > "/var/www/clearnet$(hokorobi token --path www.example.org)"
hokorobi compare youraddress.onion www.example.org
```

Both sites need their token, each its own.  That of the clearnet site is a file
with a name of random digits: whoever sees it does not learn that its operator
has to do with onion services.  Delete it afterwards.  If the site has HTTPS,
the token is asked for over that only.

**The report names both sites, and so ties them together itself.**  Treat it, what
`--save` writes and an `--address-file` with both as you would a secret.

The sites are read one after the other,
over circuits of their own, and put side by side on this machine.  The
clearnet site is reached through an exit relay; if it refuses visitors from
Tor, it cannot be compared, and what could not be reached is under "Not checked".  The onion address is never sent to it, nor named to
the exit: whether the clearnet server shows the onion site to those who ask for
it is for the audit to find (`listen.public`).

A server on this machine can take the place of either site.  If everyone may
know that the two belong together, there is nothing here to repair.

### On the server itself

```
sudo bin/hokorobi audit
```

A scan sees what a visitor sees.  The audit reads the settings of tor, the I2P
router, the web server and others on the server, and finds what is behind a mistake, or what is
one only from inside.  It follows the way from `HiddenServicePort` or an I2P tunnel to the web
server and what is behind it, and leaves out sites that visitors of the
service cannot get to.

It only reads, runs no other program and opens no connection.  The service's own
secret key is never opened.  As another user than root it cannot see all, says
so, and the exit status is 3 rather than 0.

- If tor or the I2P router runs on another machine, name the ports of this one that the service
  leads to: `--service-ports 8080`.
- Programs that are running tell where their settings are, if root started them:
  anyone else can call a program `tor`.  Name yours with `--torrc`.
- `--torrc FILE` if tor's settings are not in the usual place, `--i2p-dir DIR` for
  those of an I2P router (the directory with `i2ptunnel.config.d` or `tunnels.conf`), `--search DIR` to
  look for copies of the key there too.
- `--root DIR` audits a copy of a server's files, such as the image of a
  container.
- The options for the report are those of a scan: `--baseline` and `--save` work
  from cron here too.

The report names files, users and directories of the server.  It does not name
the onion address, but treat it as something to keep to yourself.

## What it looks for

### Scan

| Finding | |
|---|---|
| `tor.single-onion` | the service is not anonymous (single onion service) |
| `tor.client-auth`, `tor.no-pow` | for information |
| `tor.few-introduction-points`, `tor.many-introduction-points`, `tor.pow-active` | for information: what else the descriptor tells everyone who has the address |
| `own-secret` | something from `--secrets-file` |
| `web.service-key` | the service's secret key can be downloaded |
| `web.private-key` | PEM, OpenSSH, PGP and Bitcoin (WIF) private keys on pages |
| `web.exposed-file`, `web.phpinfo` | `.git`, `.svn`, `.hg`, `.env`, `.htpasswd`, `.DS_Store`, copies of settings and scripts, dumps of databases, archives, editors' settings, logs, SSH keys, `phpinfo()` |
| `web.source-map`, `web.local-path` | sources of scripts, and paths with a user name such as `/home/NAME/` |
| `web.mod-status`, `web.nginx-status` | status pages, which take every visitor for a local one |
| `web.admin-page` | Munin, AWStats, Webalizer, HAProxy, SmokePing, phpMyAdmin, phpPgAdmin, Adminer, PHP-FPM, Netdata, Prometheus, Spring Boot, Rails, Symfony, Go, lighttpd, Cacti: often open to "local" clients only |
| `web.other-site` | another site of the server answers to an unknown Host header |
| `web.redirect-name`, `web.redirect-port` | the server's own name or port in redirects, also when it is asked without a Host header |
| `web.user-names`, `web.xmlrpc` | WordPress: the names of its users, and pingbacks, which make the server connect to any address |
| `web.server-signature`, `web.stack-trace` | what error pages tell |
| `web.directory-listing` | listed directories |
| `web.clearnet-redirect`, `web.clearnet-resource`, `web.clearnet-header`, `web.cookie-domain`, `web.analytics-id` | ties to the clearnet: where pages lead by themselves, what they load, hosts in headers such as Content-Security-Policy |
| `web.clearnet-script` | clearnet addresses that scripts go to (`fetch`, `WebSocket`, ...) or are set to (`apiUrl: "..."`) |
| `web.script-address` | for information: other clearnet addresses in scripts, but for those that many libraries have |
| `web.webrtc-server` | STUN and TURN servers in scripts: a browser that is not Tor Browser may go there past Tor |
| `web.clearnet-name` | clearnet addresses that the site gives as its own: `canonical`, `og:url`, `robots.txt`, `sitemap.xml`, `security.txt`, Matrix, the Fediverse, WordPress and MediaWiki |
| `web.ip-address`, `web.private-address`, `web.encoded-address` | IPv4 and IPv6 addresses in headers and pages, and in the cookies of a load balancer |
| `web.clock`, `web.time-zone` | a clock that is wrong by more than 10 seconds; the time zone in pages, feeds, settings and compressed answers |
| `web.mail-address`, `web.pgp-key`, `web.payment-address` | for information: what may be found elsewhere too |
| `web.image-metadata` | Exif and XMP in JPEG, PNG, WebP, HEIC and AVIF: position, serial numbers, names; paths and authors in SVG |
| `web.video-metadata` | position, device, author and time in MP4, QuickTime and WebM |
| `web.document-metadata` | author, program and time zone in PDF, Word, Excel, PowerPoint and OpenDocument, and the images in the latter |
| `web.software` | versions in headers |
| `tls.certificate-names` | clearnet names, or the name of the machine, in the certificate of port 443 |
| `port.open`, `port.server-down`, `port.banner-host-name` | other ports of the service |
| `i2p.plain-tunnel` | the tunnel is not one for web sites: the server's version and clock get out |
| `i2p.forged-destination` | a visitor can write the `X-I2P-Dest` headers, which name the visitor to the site, themselves |

### Comparison

| Finding | |
|---|---|
| `same.certificate`, `same.ssh-host-key` | the same certificate or key: servers are indexed by them |
| `same.analytics-id`, `same.contact` | the same ID, mail address, PGP key or address for payments |
| `same.favicon`, `same.file`, `same.file-time` | the same icon or file, and the same file with the same time |
| `same.text`, `same.title`, `same.header` | the same passages, titles, or unusual headers |
| `same.clock` | clocks that are wrong by the same time |
| `same.host` | the server of the onion service shows the other site if asked for its name |
| `same.link` | one site names the other |
| `onion-location.other`, `onion-location.invalid` | the clearnet site's `Onion-Location` leads to another onion address, or to none |
| `onion-location.no-https` | it was seen without HTTPS only, where Tor Browser passes over it |
| `onion-location.announced` | for information: the clearnet site announces the onion service |

### Audit

| Finding | |
|---|---|
| `torrc.single-onion` | the service is not anonymous |
| `torrc.relay` | a relay, whose address is public, on the same machine |
| `torrc.control-port` | tor's control port asks for no password |
| `torrc.key-permissions` | other users can read the service's key |
| `torrc.port-target` | the way from tor to the server leaves the machine |
| `torrc.no-vanguards` | for information |
| `i2p.tunnel-target` | the way from the I2P router to the server leaves the machine |
| `i2p.tunnel-type` | a web site behind a tunnel that is not one for web sites |
| `i2p.key-permissions` | other users can read the key of an I2P site |
| `i2p.console` | visitors of the site, or other machines, can reach the router console |
| `i2p.interface` | the same for the SAM bridge, I2CP, proxies and other interfaces of the router |
| `listen.public` | the server behind the service answers on other addresses too |
| `apache.local-access`, `nginx.local-access`, `haproxy.local-access` | rules such as `Require local` or `allow 127.0.0.1`, which let every visitor in |
| `apache.shared-port`, `nginx.shared-port` | clearnet sites that visitors of the service can ask for |
| `apache.global-alias` | paths that are served on all sites |
| `haproxy.stats`, `php.status-path`, `grafana.auth-proxy`, `grafana.anonymous` | pages of these programs |
| `ssh.shared-host-key` | SSH over the service shows the host key that the machine shows elsewhere |
| `key.copy` | copies of a service's key on the site, in backups, in git repositories |
| `outbound.connection` | users whose programs have connections past Tor at the moment |
| `outbound.proxy`, `outbound.stapling`, `outbound.mail` | settings that make the server connect past Tor |
| `outbound.no-firewall` | nothing keeps programs from connecting past Tor |

## What it does not do

- **It cannot show that a service is anonymous.**  It looks for known
  mistakes.  Attacks on the network itself (traffic confirmation, guard
  discovery) are out of its reach.
- Pages behind a login, forms, and pages that JavaScript makes are not read.
- Scripts are read, not run: an address that a script puts together from parts
  is not found.  Known libraries, such as jQuery, are left out.
- Metadata in audio files, Matroska tags of other kinds and the old formats of
  Microsoft Office (`.doc`, `.xls`) is not looked at.
- A scan reads only the version of an SSH server; its host key is read for a
  comparison.
- A comparison finds what is the same, not what is alike: images that were
  scaled, texts that were changed, and the way someone writes are out of its
  reach.  It does not check the certificate of the clearnet site, so an exit
  relay could show it another one.
- A server's clock is measured against that of this machine.
- Web servers are looked for at ports 80 and 443 only.
- The audit knows tor, Java I2P, i2pd, Apache, nginx, HAProxy, PHP-FPM, Grafana, OpenSSH,
  Postfix, Exim and msmtp, in the places where Debian and most others keep
  their settings.  It does not know Arti, Caddy, lighttpd, or your own
  application, which may also take visitors for local ones; "Not checked" names
  the ports with such a server.  It cannot see into containers: run it inside.
- Rules that go by the client's address are worked out for a visitor who comes
  from the machine itself and for one who does not.  Where that fails, the
  report says that there is a rule to look at.  Modules such as `mod_remoteip`
  and `realip`, which change the address, are not taken into account.
- Files that many sites have are not compared: known libraries, and those that
  come with WordPress and Apache.  The report tells how many.
- The audit sees the connections of one moment, not DNS, and firewall rules only
  in the usual files, not whether they are in force.
- The search for copies of keys stops at 500,000 files in each place.  The
  report then says so, and the exit status is 3 rather than 0.
- For I2P, tunnels for UDP, options that i2pd was given on its command line (but for the places of
  its files), and the web server that comes with Java I2P (Jetty) are not looked at.
- The plugin lists the tunnels of Java I2P that lead to web sites ("HTTP server", "Standard server" and
  bidirectional ones), not those for IRC and UDP.

## Modules

- `hokorobi-core`: the checks.  Knows nothing of Tor and I2P; a `Transport` is the way
  to one target.
- `hokorobi-audit`: the look at a server from the inside.  No network.
- `hokorobi-i2p`: the way to I2P sites, over the SAM bridge of a router.
- `hokorobi-plugin`: the page in the router console, and the way from inside of the router.
- `hokorobi-tor`: the way to onion services, and the command.

## Tests

`./gradlew build` runs the unit tests, which stay on this machine.
`tools/chutney/run.sh` scans an onion service with every mistake, served by
real tor in a private test network made by
[chutney](https://github.com/torproject/chutney).  `tools/i2p/run.sh` does the same with two I2P sites
and a few [i2pd](https://github.com/PurpleI2P/i2pd) routers that know only each other.

To build against an Orchid checkout: `./gradlew build -PorchidDir=../Orchid`.
`-Pjdk=21` uses another JDK than 17.

How to make a release: [doc/RELEASING.md](doc/RELEASING.md).

## Checking a release

`SHA256SUMS` is signed with the key

```
643C D2E8 DDCB 00F8 F158  121B DDAE 1262 6E14 1035
```

which also signs the tags of Hokorobi and Orchid.

```
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
```

The plugin for Java I2P is signed by `hokorobi@mail.i2p`, with a key of its own.  Before
you put its certificate into the router, compare the SHA-256 fingerprint:

```
openssl x509 -in hokorobi_at_mail.i2p.crt -noout -fingerprint -sha256
```

```
17:5C:80:0F:00:07:AC:18:EF:BD:AF:C5:E3:F7:E2:AB:A7:0F:27:83:BE:54:38:D5:8C:F0:ED:E7:B2:8E:94:C2
```

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).  The libraries in the release are listed
in [THIRD-PARTY.md](THIRD-PARTY.md).
