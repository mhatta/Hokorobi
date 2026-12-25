package org.mhatta.hokorobi;

import java.net.IDN;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.mhatta.hokorobi.http.Response;

/** Reads references as browsers do, which take far more than {@link URI} does. */
public final class Links {
    private static final Pattern SCHEME = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*:");
    private static final Pattern REFRESH = Pattern.compile("\\s*[\\d.]*\\s*[;,]?\\s*(?:url\\s*=\\s*)?(['\"]?)(.*)", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    private Links() {}

    /**
     * The address that a reference on a page means, without its fragment;
     * null if it names none, or only a place on the page itself.  As the URL
     * standard has it (url.spec.whatwg.org); {@link URI#resolve} would take
     * "a//b" for "a/b", among others.
     *
     * @param base an http or https address
     * @throws URISyntaxException if it cannot be understood
     */
    public static URI resolve(URI base, String ref) throws URISyntaxException {
        String s = ref.strip().replaceAll("[\t\r\n]", "");
        final int hash = s.indexOf('#');
        s = hash < 0 ? s : s.substring(0, hash);
        if (s.isEmpty()) {
            return null;
        }
        String scheme = Text.lower(base.getScheme()) + ":";
        final Matcher m = SCHEME.matcher(s);
        final boolean named = m.lookingAt();
        if (named) {
            final String other = Text.lower(m.group());
            s = s.substring(m.end());
            if (!other.equals("http:") && !other.equals("https:")) {
                return new URI(other + encode(s));
            }
            // "http:a" on an http page is "a", and on an https page "http://a"
            if (!other.equals(scheme)) {
                s = "//" + s;
            }
            scheme = other;
        }
        final int question = s.indexOf('?');
        String path = (question < 0 ? s : s.substring(0, question)).replace('\\', '/');
        String query = question < 0 ? "" : s.substring(question);
        String authority = base.getRawAuthority();
        if (path.startsWith("//")) {
            path = path.replaceFirst("^/+", "");
            final int slash = path.indexOf('/');
            authority = ascii(slash < 0 ? path : path.substring(0, slash));
            path = slash < 0 ? "/" : path.substring(slash);
        } else if (path.isEmpty()) {
            path = base.getRawPath();
            query = question < 0 && base.getRawQuery() != null ? "?" + base.getRawQuery() : query;
        } else if (!path.startsWith("/")) {
            path = base.getRawPath().substring(0, base.getRawPath().lastIndexOf('/') + 1) + path;
        }
        // A colon without a port
        authority = authority.endsWith(":") ? authority.substring(0, authority.length() - 1) : authority;
        if (authority.isEmpty()) {
            throw new URISyntaxException(ref, "no host");
        }
        return new URI(scheme + "//" + authority + withoutDots(encode(path)) + encode(query));
    }

    /* "." and ".." only, also as %2e: two slashes in a row are not one */
    private static String withoutDots(String path) {
        final String[] parts = path.split("/", -1);
        final Deque<String> kept = new ArrayDeque<>();
        for (int i = path.startsWith("/") ? 1 : 0; i < parts.length; i++) {
            final String p = Text.lower(parts[i]).replace("%2e", ".");
            final boolean last = i == parts.length - 1;
            if (p.equals("..")) {
                kept.pollLast();
            }
            if (!p.equals(".") && !p.equals("..")) {
                kept.addLast(parts[i]);
            } else if (last) {
                kept.addLast("");
            }
        }
        return "/" + String.join("/", kept);
    }

    /** Where a page sends the visitor after some time, by a header or a meta element. */
    public static List<URI> refreshes(Response r) {
        final List<String> all = new ArrayList<>();
        r.headers("Refresh").forEach(h -> all.add(header(h)));
        if (r.isHtml()) {
            final String t = r.text();
            if (Text.lower(t).contains("refresh")) {
                Jsoup.parse(t).select("meta[http-equiv~=(?i)^refresh$][content]").forEach(e -> all.add(e.attr("content")));
            }
        }
        final List<URI> to = new ArrayList<>();
        for (String s : all) {
            final Matcher m = REFRESH.matcher(s);
            if (m.matches()) {
                final int end = m.group(1).isEmpty() ? -1 : m.group(2).indexOf(m.group(1));
                try {
                    final URI u = resolve(r.url(), end < 0 ? m.group(2) : m.group(2).substring(0, end));
                    if (u != null) {
                        to.add(u);
                    }
                } catch (URISyntaxException e) {
                    // it leads nowhere
                }
            }
        }
        return to;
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
        final int at = authority.lastIndexOf('@');
        if (at >= 0) {
            return encode(authority.substring(0, at)) + "@" + ascii(authority.substring(at + 1));
        }
        final int colon = authority.lastIndexOf(':');
        final boolean port = colon >= 0 && authority.substring(colon + 1).chars().allMatch(c -> c >= '0' && c <= '9');
        try {
            return IDN.toASCII(port ? authority.substring(0, colon) : authority, IDN.ALLOW_UNASSIGNED)
                    + (port ? authority.substring(colon) : "");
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
