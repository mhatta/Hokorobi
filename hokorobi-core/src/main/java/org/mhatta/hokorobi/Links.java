package org.mhatta.hokorobi;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.http.Response;

/** Reads references as browsers do, which take far more than {@link URI} does. */
public final class Links {
    private static final Pattern PARTS = Pattern.compile("([A-Za-z][A-Za-z0-9+.-]*:)?(//[^/?]*)?(.*)", Pattern.DOTALL);

    private Links() {}

    /**
     * The address that a reference on a page means, without its fragment;
     * null if it names none, or only a place on the page itself.
     *
     * @throws URISyntaxException if it cannot be understood
     */
    public static URI resolve(URI base, String ref) throws URISyntaxException {
        String s = ref.strip().replaceAll("[\t\r\n]", "");
        final int hash = s.indexOf('#');
        s = hash < 0 ? s : s.substring(0, hash);
        if (s.isEmpty()) {
            return null;
        }
        Matcher m = PARTS.matcher(s);
        m.matches();
        final boolean web = m.group(1) == null || Text.lower(m.group(1)).matches("https?:");
        if (web && s.indexOf('\\') >= 0) {
            m = PARTS.matcher(s.replace('\\', '/'));
            m.matches();
        }
        final String scheme = m.group(1) == null ? "" : m.group(1);
        final String authority = m.group(2) == null ? "" : "//" + ascii(m.group(2).substring(2));
        String rest = encode(m.group(3));
        if (scheme.isEmpty() && authority.isEmpty() && rest.startsWith("?")) {
            rest = base.getRawPath() + rest; // URI.resolve() would drop the file's name
        }
        if (!authority.isEmpty() && !rest.startsWith("/")) {
            rest = "/" + rest;
        }
        try {
            final URI u = base.resolve(new URI(scheme + authority + rest)).normalize();
            final String p = u.getRawPath();
            if (p == null || !p.startsWith("/..")) {
                return u;
            }
            // Above the root there is only the root
            final String path = p.replaceFirst("^(?:/\\.\\.)+(?=/|$)", "");
            return new URI(u.getScheme() + "://" + u.getRawAuthority() + (path.startsWith("/") ? path : "/" + path)
                    + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery()));
        } catch (IllegalArgumentException e) {
            throw new URISyntaxException(ref, "not an address");
        }
    }

    /** Where an answer sends the visitor, or null if that is no address. */
    public static URI location(Response r) {
        if (!r.isRedirect()) {
            return null;
        }
        try {
            return resolve(r.url(), header(r.header("Location")));
        } catch (URISyntaxException e) {
            return null;
        }
    }

    /* The bytes of a header are kept as Latin-1; those of an address are UTF-8 */
    static String header(String s) {
        return new String(s.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
    }

    private static String ascii(String authority) throws URISyntaxException {
        if (authority.chars().allMatch(c -> c < 0x80)) {
            return authority;
        }
        try {
            return IDN.toASCII(authority, IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            throw new URISyntaxException(authority, "not a host name");
        }
    }

    /** What may not stand in an address, percent-encoded; what is encoded already stays. */
    private static String encode(String s) {
        final StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            final int c = s.codePointAt(i);
            if (c == '%' && (i + 2 >= s.length() || Character.digit(s.charAt(i + 1), 16) < 0 || Character.digit(s.charAt(i + 2), 16) < 0)) {
                b.append("%25");
            } else if (c > ' ' && c < 0x7F && "\"<>\\^`{|}[]".indexOf(c) < 0) {
                b.append((char) c);
            } else {
                for (byte x : new String(Character.toChars(c)).getBytes(StandardCharsets.UTF_8)) {
                    b.append(String.format("%%%02X", x & 0xFF));
                }
            }
            i += Character.charCount(c);
        }
        return b.toString();
    }
}
