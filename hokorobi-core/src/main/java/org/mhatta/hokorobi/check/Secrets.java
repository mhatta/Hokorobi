package org.mhatta.hokorobi.check;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.jsoup.parser.Parser;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Masker;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * Private keys, and the strings the operator said must not appear
 * ({@link org.mhatta.hokorobi.Options#secrets()}).  Neither is repeated in
 * the report.
 */
public final class Secrets implements Check {
    private static final Pattern PEM = Pattern.compile("-----BEGIN ((?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?)-----");
    private static final Pattern WIF = Pattern.compile("(?<![A-Za-z0-9])(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![A-Za-z0-9])");
    private static final String BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            final String body = Text.latin1(r.body());
            final Matcher pem = PEM.matcher(body);
            while (pem.find()) {
                c.find("web.private-key", Severity.HIGH, "A private key is on the site", r.url(), pem.group(1),
                        "Remove it and replace the key everywhere it is used.");
            }
            final Matcher wif = WIF.matcher(body);
            while (wif.find()) {
                if (isWif(wif.group())) {
                    c.find("web.private-key", Severity.HIGH, "A private key is on the site", r.url(), "Bitcoin (WIF)",
                            "Move the funds to a new key and remove this one from the site.");
                }
            }
            final StringBuilder headers = new StringBuilder();
            for (Map.Entry<String, String> h : r.headers()) {
                headers.append(h.getKey()).append(": ").append(h.getValue()).append('\n');
            }
            own(c, headers.toString(), r.url().toString(), "in the headers");
            own(c, r.isText() ? body + "\n" + readable(r) : body, r.url().toString(), "in the content");
        }
    }

    /* As a reader sees it: in the page's own encoding, and with &#23665; for what it stands for */
    private static String readable(Response r) {
        final String t = r.text();
        return t.contains("&") ? Parser.unescapeEntities(t, false) : t;
    }

    /** Looks for the operator's own strings; the report names them by their line. */
    static void own(Context c, String content, String where, String place) {
        final List<String> secrets = c.options().secrets();
        if (secrets.isEmpty()) {
            return;
        }
        for (int i = 0; i < secrets.size(); i++) {
            if (Masker.patternAlone(secrets.get(i)).matcher(content).find()
                    || hasAddress(content, Hosts.ipv6(secrets.get(i)))) {
                c.report().add(new org.mhatta.hokorobi.Finding("own-secret", Severity.HIGH,
                        "Something you listed as secret is shown", where, "entry " + (i + 1) + " of your list, " + place,
                        "Find what writes it there and remove it."));
            }
        }
    }

    /* An IPv6 address has many spellings */
    private static boolean hasAddress(String text, String address) {
        return address != null && Hosts.IPV6_IN_TEXT.matcher(text).results().anyMatch(m -> address.equals(Hosts.ipv6(m.group())));
    }

    /** Whether the checksum of a Bitcoin private key in wallet import format is right. */
    static boolean isWif(String s) {
        BigInteger n = BigInteger.ZERO;
        for (int i = 0; i < s.length(); i++) {
            final int d = BASE58.indexOf(s.charAt(i));
            if (d < 0) {
                return false;
            }
            n = n.multiply(BigInteger.valueOf(58)).add(BigInteger.valueOf(d));
        }
        final byte[] raw = n.toByteArray();
        // toByteArray() puts a sign byte before 0x80
        final byte[] b = raw[0] == 0 ? Arrays.copyOfRange(raw, 1, raw.length) : raw;
        if (b.length != (s.charAt(0) == '5' ? 37 : 38) || (b[0] & 0xFF) != 0x80) {
            return false;
        }
        try {
            final MessageDigest sha = MessageDigest.getInstance("SHA-256");
            final byte[] h = sha.digest(sha.digest(Arrays.copyOf(b, b.length - 4)));
            return Arrays.equals(Arrays.copyOf(h, 4), Arrays.copyOfRange(b, b.length - 4, b.length));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
