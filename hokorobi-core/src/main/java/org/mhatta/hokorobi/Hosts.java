package org.mhatta.hokorobi;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/** Host names and addresses, read without ever looking one up. */
public final class Hosts {
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9._-]{1,253}");
    /** What may be an IPv6 address in a text; {@link #ipv6} tells. */
    public static final Pattern IPV6_IN_TEXT =
            Pattern.compile("(?<![\\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\\w:])");
    private static final Pattern IPV6 = Pattern.compile("[0-9A-Fa-f:]{2,39}");

    private Hosts() {}

    /**
     * The host of an address, or null.  {@link URI#getHost()} gives none for
     * a name with an underscore, which browsers take.
     */
    public static String of(URI u) {
        if (u.getHost() != null) {
            return u.getHost();
        }
        String a = u.getRawAuthority();
        if (a == null) {
            return null;
        }
        a = a.substring(a.lastIndexOf('@') + 1);
        final int colon = a.indexOf(':');
        a = colon < 0 ? a : a.substring(0, colon);
        return NAME.matcher(a).matches() ? a : null;
    }

    /** An IPv6 address in one spelling, or null if {@code s} is none. */
    public static String ipv6(String s) {
        if (!IPV6.matcher(s).matches() || s.indexOf(':') == s.lastIndexOf(':')) {
            return null;
        }
        try {
            // In brackets it is an address or an error, never a name
            final InetAddress a = InetAddress.getByName("[" + s + "]");
            return a instanceof Inet6Address ? a.getHostAddress() : null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** Whether the name or address literal is this machine itself, for whoever reads it. */
    public static boolean isLoopback(String host) {
        final String h = Text.lower(host);
        return h.equals("localhost") || h.endsWith(".localhost") || h.matches("127(\\.\\d{1,3}){3}") || h.equals("[::1]");
    }
}
