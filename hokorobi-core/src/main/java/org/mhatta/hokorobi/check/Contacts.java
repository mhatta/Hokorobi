package org.mhatta.hokorobi.check;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * What belongs to one person and may be somewhere else too: mail addresses,
 * PGP keys, addresses for payments.  They are mostly there on purpose, so
 * this is for information.
 */
public final class Contacts implements Check {
    private static final Pattern MAIL = Pattern.compile("(?<![\\w.+%-])[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\\.){1,8}[A-Za-z]{2,24})(?![\\w@-]|\\.\\w)");
    private static final Pattern NO_MAIL = Pattern.compile("(?i)example(?:\\.\\w+)?|.*\\.(?:png|jpe?g|gif|svg|webp|avif|js|css|html?|php|json|service|local|test)|noreply\\.github\\.com");
    private static final Pattern PGP = Pattern.compile("-----BEGIN PGP PUBLIC KEY BLOCK-----([^-]{100,200000})-----END PGP PUBLIC KEY BLOCK-----");
    private static final Pattern COIN = Pattern.compile("(?<![A-Za-z0-9/=+])(?:([13][1-9A-HJ-NP-Za-km-z]{25,34})|(bc1[02-9ac-hj-np-z]{11,71})|(0x[0-9a-fA-F]{40})"
            + "|([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}))(?![A-Za-z0-9/=+])");
    private static final int MAX = 200;

    /** A kind of thing that is one person's, and which one. */
    public record Item(String kind, String value) {}

    /** What a page has of these. */
    public static Set<Item> of(Response r) {
        final Set<Item> out = new LinkedHashSet<>();
        if (!r.isText() || r.mediaType().endsWith("javascript") || r.mediaType().equals("text/css")) {
            return out;
        }
        final StringBuilder b = new StringBuilder(r.isHtml() ? Paths.content(r) : r.words());
        if (r.isHtml()) {
            for (Element e : Jsoup.parse(r.words()).select("a[href^=mailto:], a[href^=bitcoin:], a[href^=monero:], a[href^=ethereum:]")) {
                final String h = e.attr("href").replace("%40", "@");
                final int q = h.indexOf('?');
                b.append('\n').append(h.substring(h.indexOf(':') + 1, q < 0 ? h.length() : q));
            }
        }
        final Matcher mail = MAIL.matcher(b);
        while (out.size() < MAX && mail.find()) {
            if (Site.isClearnetHost(mail.group(1)) && !NO_MAIL.matcher(mail.group(1)).matches()) {
                out.add(new Item("mail", Text.lower(mail.group())));
            }
        }
        final Matcher pgp = PGP.matcher(b);
        while (out.size() < MAX && pgp.find()) {
            final Key k = key(pgp.group(1));
            if (k != null) {
                out.add(new Item("pgp", k.fingerprint()));
            }
        }
        final Matcher coin = COIN.matcher(b);
        while (out.size() < MAX && coin.find()) {
            if (coin.group(1) != null ? isBase58Check(coin.group(1)) : coin.group(2) == null || isBech32(coin.group(2))) {
                out.add(new Item(coin.group(1) != null || coin.group(2) != null ? "Bitcoin" : coin.group(3) != null ? "Ethereum" : "Monero",
                        coin.group(3) != null ? Text.lower(coin.group()) : coin.group()));
            }
        }
        return out;
    }

    /** @param domains of the mail addresses in it */
    record Key(String fingerprint, Set<String> domains) {}

    /** Of a key in ASCII armor, without the lines around it; null if it is none, or of a version not known. */
    static Key key(String armored) {
        final String[] lines = armored.strip().replace("\r", "").split("\n");
        final StringBuilder b64 = new StringBuilder();
        boolean headers = true;
        for (String l : lines) {
            final String s = l.strip();
            if (headers && (s.isEmpty() || s.contains(": "))) {
                continue;
            }
            headers = false;
            if (s.startsWith("=")) {
                break; // the checksum
            }
            b64.append(s);
        }
        try {
            return packets(Base64.getDecoder().decode(b64.toString()));
        } catch (IllegalArgumentException | ArrayIndexOutOfBoundsException e) {
            return null;
        }
    }

    /* RFC 4880, as far as it takes to find the first key and the user IDs */
    private static Key packets(byte[] b) {
        String fingerprint = null;
        final Set<String> domains = new LinkedHashSet<>();
        int at = 0;
        while (at < b.length && (b[at] & 0x80) != 0) {
            final int head = b[at++] & 0xFF;
            final int tag;
            int length;
            if ((head & 0x40) != 0) {
                tag = head & 0x3F;
                final int l = b[at++] & 0xFF;
                if (l < 192) {
                    length = l;
                } else if (l < 224) {
                    length = (l - 192 << 8) + (b[at++] & 0xFF) + 192;
                } else if (l == 255) {
                    length = number(b, at, 4);
                    at += 4;
                } else {
                    break; // in parts: no key is
                }
            } else {
                tag = head >> 2 & 0xF;
                final int size = 1 << (head & 3);
                if (size > 4) {
                    break;
                }
                length = number(b, at, size);
                at += size;
            }
            if (length < 0 || length > b.length - at) {
                break;
            }
            if (tag == 6 && fingerprint == null && length > 6 && length < 65536 && b[at] == 4) {
                final ByteArrayOutputStream o = new ByteArrayOutputStream();
                o.write(0x99);
                o.write(length >> 8);
                o.write(length);
                o.write(b, at, length);
                fingerprint = HexFormat.of().formatHex(digest("SHA-1", o.toByteArray()));
            } else if (tag == 13) {
                final Matcher m = MAIL.matcher(new String(b, at, length, java.nio.charset.StandardCharsets.UTF_8));
                while (m.find()) {
                    if (Site.isClearnetHost(m.group(1))) {
                        domains.add(Text.lower(m.group(1)));
                    }
                }
            }
            at += length;
        }
        return fingerprint == null ? null : new Key(fingerprint, domains);
    }

    private static int number(byte[] b, int at, int size) {
        int n = 0;
        for (int i = 0; i < size; i++) {
            n = n << 8 | b[at + i] & 0xFF;
        }
        return n;
    }

    private static byte[] digest(String name, byte[] b) {
        try {
            return MessageDigest.getInstance(name).digest(b);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Whether it is a Bitcoin address, by its checksum. */
    static boolean isBase58Check(String s) {
        final String alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        BigInteger n = BigInteger.ZERO;
        for (char c : s.toCharArray()) {
            n = n.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(alphabet.indexOf(c)));
        }
        final byte[] raw = n.toByteArray();
        final byte[] b = new byte[25];
        final int from = Math.max(0, raw.length - 25);
        if (raw.length > 26 || from == 1 && raw[0] != 0) {
            return false;
        }
        System.arraycopy(raw, from, b, 25 - (raw.length - from), raw.length - from);
        final byte[] h = digest("SHA-256", digest("SHA-256", Arrays.copyOf(b, 21)));
        return Arrays.equals(Arrays.copyOf(h, 4), Arrays.copyOfRange(b, 21, 25));
    }

    /** As {@link #isBase58Check}, for those that begin with bc1. */
    static boolean isBech32(String s) {
        final String alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        final int[] generator = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
        final List<Integer> values = new ArrayList<>(List.of(3, 3, 0, 2, 3)); // "bc"
        s.substring(3).chars().forEach(c -> values.add(alphabet.indexOf(c)));
        int check = 1;
        for (int v : values) {
            final int top = check >>> 25;
            check = (check & 0x1FFFFFF) << 5 ^ v;
            for (int i = 0; i < 5; i++) {
                check ^= (top >> i & 1) == 1 ? generator[i] : 0;
            }
        }
        return check == 1 || check == 0x2bc830a3;
    }

    @Override
    public void run(Context c) {
        for (Response r : c.pages()) {
            for (Item i : of(r)) {
                switch (i.kind()) {
                    case "mail" -> c.find("web.mail-address", Severity.INFO, "A mail address outside Tor is on the site", r.url(),
                            "at " + i.value().substring(i.value().indexOf('@') + 1),
                            "Fine if it is for this site alone.  Whoever finds it elsewhere knows who runs both, and so does its provider.");
                    case "pgp" -> { }
                    default -> c.find("web.payment-address", Severity.INFO, "An address for payments is on the site", r.url(), i.kind(),
                            (i.kind().equals("Monero") ? "" : "Everyone can see its payments and follow them.  ")
                                    + "Use one that is for this site alone, and never the same on a site with your name.");
                }
            }
            if (!r.isText()) {
                continue;
            }
            final Matcher m = PGP.matcher(r.isHtml() ? Paths.content(r) : r.words());
            for (int i = 0; i < 20 && m.find(); i++) {
                final Key k = key(m.group(1));
                if (k != null) {
                    final boolean named = !k.domains().isEmpty();
                    c.find("web.pgp-key", named ? Severity.LOW : Severity.INFO, named ? "A PGP key on the site names a mail address outside Tor"
                            : "A PGP key is on the site", r.url(), named ? "at " + String.join(", ", k.domains()) : "",
                            "Use a key that is for this site alone.  Key servers list the names in a key, and who signed it.");
                }
            }
        }
    }
}
