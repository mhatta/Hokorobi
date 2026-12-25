package org.mhatta.hokorobi.audit;

import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Text;

/** An address in a setting, read without looking up any name. */
record Address(String host, int port) {
    enum Range { ALL, LOOPBACK, PRIVATE, PUBLIC, NAME }

    /**
     * Reads {@code HOST:PORT}, {@code [V6]:PORT}, {@code PORT} or {@code HOST}.
     *
     * @param port for an address without one
     * @return null if it is no such thing
     */
    static Address parse(String s, int port) {
        String host = s;
        String p = null;
        if (s.matches("\\d{1,5}")) {
            host = "*";
            p = s;
        } else if (s.startsWith("[")) {
            final int end = s.indexOf(']');
            if (end < 0) {
                return null;
            }
            host = s.substring(1, end);
            if (s.length() > end + 1) {
                if (s.charAt(end + 1) != ':') {
                    return null;
                }
                p = s.substring(end + 2);
            }
        } else if (s.indexOf(':') >= 0 && s.indexOf(':') == s.lastIndexOf(':')) {
            host = s.substring(0, s.indexOf(':'));
            p = s.substring(s.indexOf(':') + 1);
        }
        if (host.isEmpty()) {
            host = "*";
        }
        if (p == null || p.equals("*")) {
            return new Address(Text.lower(host), port);
        }
        if (!p.matches("\\d{1,5}") || Integer.parseInt(p) > 65535) {
            return null;
        }
        return new Address(Text.lower(host), Integer.parseInt(p));
    }

    Range range() {
        return range(host);
    }

    /** What an address, or a network as {@code ADDRESS/BITS}, stands for. */
    static Range range(String address) {
        final int slash = address.indexOf('/');
        final String h = Text.lower(slash < 0 ? address : address.substring(0, slash));
        if (h.equals("*") || h.equals("0.0.0.0") || h.equals("::") || h.equals("_default_") || h.equals("all")) {
            return Range.ALL;
        }
        if (h.equals("localhost") || h.endsWith(".localhost") || h.equals("ip6-localhost")) {
            return Range.LOOPBACK;
        }
        // Apache also takes the first numbers only
        if (h.matches("\\d{1,3}(\\.\\d{1,3}){0,3}\\.?")) {
            return ipv4(h);
        }
        final String six = Hosts.ipv6(h);
        if (six != null) {
            return ipv6(six);
        }
        return h.startsWith("::ffff:") ? range(h.substring(7)) : Range.NAME;
    }

    private static Range ipv4(String h) {
        final String[] p = h.split("\\.");
        final int a = Integer.parseInt(p[0]);
        final int b = p.length > 1 ? Integer.parseInt(p[1]) : -1;
        if (a == 127) {
            return Range.LOOPBACK;
        }
        return a == 10 || a == 172 && b >= 16 && b < 32 || a == 192 && b == 168 || a == 169 && b == 254
                || a == 100 && b >= 64 && b < 128 ? Range.PRIVATE : Range.PUBLIC;
    }

    /* As Java writes it: eight numbers, none left out */
    private static Range ipv6(String h) {
        if (h.equals("0:0:0:0:0:0:0:1")) {
            return Range.LOOPBACK;
        }
        if (h.equals("0:0:0:0:0:0:0:0")) {
            return Range.ALL;
        }
        return h.matches("f[cd][0-9a-f]{2}:.*|fe[89ab][0-9a-f]:.*") ? Range.PRIVATE : Range.PUBLIC;
    }
}
