# Libraries in the release

The plugin for I2P routers has jsoup only.

Each is an unchanged jar in `lib/`, with its licence in its `META-INF`.

| Library | Licence | Source |
|---|---|---|
| jsoup | MIT | <https://github.com/jhy/jsoup> |
| Orchid (`orchid`) | BSD-3-Clause | <https://github.com/mhatta/Orchid> |
| Orchid's proof of work solver (`orchid-pow`) | LGPL-3.0 | <https://github.com/mhatta/Orchid>, directory `pow` |

`orchid-pow` solves the puzzle of onion services that are under a denial of
service attack.  It is loaded only if it is there: it can be replaced by a
changed version, or deleted.
