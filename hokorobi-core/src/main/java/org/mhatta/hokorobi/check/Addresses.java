package org.mhatta.hokorobi.check;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** IPv4 and IPv6 addresses in headers and pages. */
public final class Addresses implements Check {
    private static final Pattern IPV4 = Pattern.compile("(?<![\\w.-])(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?![\\w-]|\\.\\d)");
    /* "version 1.2.3.4", "v 1.2.3.4": not an address */
    private static final Pattern VERSION_BEFORE = Pattern.compile("(?i)(version|ver|release|v)[\\s:=\"']{0,3}$");

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            for (Map.Entry<String, String> h : r.headers()) {
                look(c, r, h.getValue(), "in the header " + h.getKey(), true, false);
            }
            // Scripts are full of numbers that look like addresses
            if (r.isText() && !r.mediaType().endsWith("javascript")) {
                look(c, r, r.text(), "in the page", false, r.truncated() || r.broken());
            }
        }
    }

    /* Where a text was cut, its last address may be the beginning of another: of the operator's own, maybe */
    private static void look(Context c, Response r, String s, String place, boolean header, boolean cut) {
        final Matcher m = IPV4.matcher(s);
        while (m.find()) {
            final int[] a = new int[4];
            boolean valid = true;
            for (int i = 0; i < 4; i++) {
                a[i] = Integer.parseInt(m.group(i + 1));
                valid &= a[i] <= 255;
            }
            if (!valid || cut && m.end() == s.length() || VERSION_BEFORE.matcher(s.substring(Math.max(0, m.start() - 12), m.start())).find()) {
                continue;
            }
            report(c, r, kind(a), m.group(), place, header);
        }
        final Matcher six = Hosts.IPV6_IN_TEXT.matcher(s);
        while (six.find()) {
            final String a = Hosts.ipv6(six.group());
            if (a != null && !(cut && six.end() == s.length())) {
                report(c, r, kind6(a), six.group(), place, header);
            }
        }
    }

    private static void report(Context c, Response r, Kind kind, String address, String place, boolean header) {
        switch (kind) {
            case PUBLIC -> c.find("web.ip-address", header ? Severity.HIGH : Severity.MEDIUM, "A public IP address is shown",
                    r.url(), address + " " + place,
                    "If it is this server's or yours, find what writes it (a proxy header, an error page, a template)"
                            + " and remove it: it gives the location away.");
            case PRIVATE -> c.find("web.private-address", Severity.LOW, "A private IP address is shown", r.url(),
                    address + " " + place, "Remove it: it tells how the network behind the service is laid out.");
            default -> { }
        }
    }

    /** Of an address as {@link Hosts#ipv6} spells it. */
    static Kind kind6(String a) {
        final String[] g = a.split(":");
        final int first = Integer.parseInt(g[0], 16);
        if ((first & 0xFE00) == 0xFC00 || (first & 0xFFC0) == 0xFE80) {
            return Kind.PRIVATE;
        }
        final int second = Integer.parseInt(g[1], 16);
        final boolean documentation = first == 0x2001 && second == 0xDB8 || first == 0x3FFF && second < 0x1000;
        return (first & 0xE000) == 0x2000 && !documentation ? Kind.PUBLIC : Kind.NEITHER;
    }

    enum Kind { PUBLIC, PRIVATE, NEITHER }

    static Kind kind(int[] a) {
        if (a[0] == 10 || a[0] == 172 && a[1] >= 16 && a[1] < 32 || a[0] == 192 && a[1] == 168
                || a[0] == 169 && a[1] == 254 || a[0] == 100 && a[1] >= 64 && a[1] < 128) {
            return Kind.PRIVATE;
        }
        final boolean documentation = a[0] == 192 && a[1] == 0 && (a[2] == 2 || a[2] == 0)
                || a[0] == 198 && a[1] == 51 && a[2] == 100 || a[0] == 203 && a[1] == 0 && a[2] == 113
                || a[0] == 198 && (a[1] == 18 || a[1] == 19);
        // 1.2.3.4 and small numbers are far more often versions or examples
        final boolean unlikely = a[0] < 10 && a[1] < 10 && a[2] < 10;
        return a[0] == 0 || a[0] == 127 || a[0] >= 224 || documentation || unlikely ? Kind.NEITHER : Kind.PUBLIC;
    }
}
