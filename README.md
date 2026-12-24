# Hokorobi

Hokorobi (綻び, "a seam coming undone") looks for the mistakes that give away
who or where an onion service is, so that its operator can mend them before
someone else pulls the thread.  It follows the idea of
[OnionScan](https://github.com/s-rah/onionscan), whose last version predates
version 3 onion services, and shares no code with it.

Hokorobi is written in Java and reaches the Tor network through
[Orchid](https://github.com/mhatta/Orchid): there is no `tor` to install.

**Status: experimental (0.1.0).**  Expect false alarms and gaps.

## It is for the services you run

- Before a scan, Hokorobi looks for a token on the site, which only your copy
  of Hokorobi can make.  By default there is no scan without it.
  Where you cannot put a file on the site, `--without-token` scans all the
  same.  Use it only for a service you run or whose operator agreed; the
  report notes it.
- It only reads: GET requests, and the greetings of other ports.  It tries no
  login and exploits nothing.  Links that look as if they changed something
  (`logout`, `delete`, ...) are left alone.
- It connects to the service and nowhere else, whatever the pages link to.
- It does not compare sites with each other or keep what it finds.
- Reports say where a key, a position or a name is shown, but do not repeat it.

## Use

Java 17 or later is needed.  Unpack `hokorobi-VERSION.zip` from the
[releases](https://github.com/mhatta/hokorobi/releases) and run
`bin/hokorobi`, or build it:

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
line number.

`hokorobi --help` lists the options.  The exit status is 0 if nothing was
found from `--fail-on` (medium) on, 1 if something was, and 2 if there was no
scan, so that it can be run from cron or a CI job.  `--format json` is for
programs.

## What it looks for

| Finding | |
|---|---|
| `tor.single-onion` | the service is not anonymous (single onion service) |
| `tor.client-auth`, `tor.no-pow` | for information |
| `own-secret` | something from `--secrets-file` |
| `web.service-key` | the service's secret key can be downloaded |
| `web.private-key` | PEM, OpenSSH, PGP and Bitcoin (WIF) private keys on pages |
| `web.exposed-file`, `web.phpinfo` | `.git`, `.svn`, `.env`, `.htpasswd`, `.DS_Store`, `phpinfo()` |
| `web.mod-status`, `web.nginx-status` | status pages, which take every visitor for a local one |
| `web.other-site` | another site of the server answers to an unknown Host header |
| `web.server-signature`, `web.stack-trace` | what error pages tell |
| `web.directory-listing` | listed directories |
| `web.clearnet-redirect`, `web.cookie-domain`, `web.clearnet-resource`, `web.analytics-id` | ties to the clearnet |
| `web.ip-address`, `web.private-address` | IPv4 addresses in headers and pages |
| `web.image-metadata` | Exif in JPEG and PNG: position, serial numbers, names |
| `web.software` | versions in headers |
| `tls.certificate-names` | clearnet names in the certificate of port 443 |
| `port.open`, `port.server-down`, `port.banner-host-name` | other ports of the service |

## What it does not do

- **It cannot show that a service is anonymous.**  It looks for known
  mistakes.  Attacks on the network itself (traffic confirmation, guard
  discovery) are out of its reach.
- Pages behind a login, forms, and pages that JavaScript makes are not read.
- IPv6 addresses, and metadata in WebP, PDF and video files, are not looked at.
- SSH host keys are not read, only the version.
- Only one web server is scanned: port 80, or 443 if there is no 80 or it only
  redirects to 443.
- A service without a web server cannot be scanned: there is nowhere to put
  the token.
- There is no option for bridges yet.
- I2P is planned (a transport of its own, and a router plugin that also
  checks the settings of the tunnels), and not there yet.

## Modules

- `hokorobi-core`: the checks.  Knows nothing of Tor; a `Transport` is the way
  to one target.
- `hokorobi-tor`: the way to onion services, and the command.

## Tests

`./gradlew build` runs the unit tests, which stay on this machine.
`tools/chutney/run.sh` scans an onion service with every mistake, served by
real tor in a private test network made by
[chutney](https://github.com/torproject/chutney).

To build against an Orchid checkout: `./gradlew build -PorchidDir=../Orchid`.
`-Pjdk=21` uses another JDK than 17.

How to make a release: [doc/RELEASING.md](doc/RELEASING.md).

## Licence

BSD-3-Clause, see [LICENSE](LICENSE).  The libraries in the release are listed
in [THIRD-PARTY.md](THIRD-PARTY.md).
