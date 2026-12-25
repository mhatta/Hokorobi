// Writes the table that LinksTest compares Hokorobi with: how Node.js, which
// follows the URL standard as browsers do, reads references put together at
// random.
//
//   node tools/links.js > hokorobi-core/src/test/resources/org/mhatta/hokorobi/links.tsv
//
// The base, the reference and the address, separated by tabs; what is not
// printable ASCII is written as \uXXXX.
'use strict';

let seed = 2026;
const random = (n) => {
  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
  return (seed >>> 8) % n;
};
const parts = ['a', 'b.html', '..', '.', '%2e', '/', '//', '/', '?', '#', 'x=1', '&', '%', '%41', '%zz', '日記', 'é', '|', '{', '}', '[', ']',
  '^', '`', '"', "'", '<', '\\', ' ', '\t', '\n', ':', ';', '@', 'http:', 'https:', 'http://x.onion', 'https://example.com',
  '//my_cdn.example.com', 'http://日本.jp', 'http://[::1]', ':80', ':8080', 'mailto:', 'javascript:', '😀', '~', '+', '*', '!', '$', '(', '=', '。'];
const bases = ['http://x.onion/', 'http://x.onion/a/b?c', 'https://x.onion/a/', 'http://x.onion:8080/d//e/f'];
const escape = (s) => s.replace(/[^\x20-\x7e]|\\/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));

const lines = new Set();
while (lines.size < 1500) {
  const base = bases[random(bases.length)];
  let ref = '';
  for (let i = random(5); i >= 0; i--) {
    ref += parts[random(parts.length)];
  }
  let url;
  try {
    url = new URL(ref, base);
  } catch (e) {
    continue;
  }
  // Host names that cannot exist are of no interest
  if (/^https?:$/.test(url.protocol) && /^([a-z0-9_-]+(\.[a-z0-9_-]+)*|\[::1\])$/.test(url.hostname)) {
    url.hash = '';
    lines.add([base, ref, url.href].map(escape).join('\t'));
  }
}
process.stdout.write([...lines].join('\n') + '\n');
