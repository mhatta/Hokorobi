# Changelog

## 0.1.0 (2026-12-24)

First version, experimental.

- Checks a version 3 onion service: its web site, descriptor, certificate and
  other ports.  Checks a web server on this machine without Tor.
- A scan needs a token on the site; `--without-token` is for services you run,
  or whose operator agreed, where no file can be put.
- A site whose port 80 only redirects to HTTPS is scanned at port 443.
- Uses Orchid 3.5.0.
