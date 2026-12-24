package org.mhatta.hokorobi.check;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** IP addresses in headers and pages. */
public final class Addresses implements Check {
    private static final Pattern IPV4 = Pattern.compile("(?<![\\w.-])(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?![\\w-]|\\.\\d)");
    /* "version 1.2.3.4", "v 1.2.3.4": not an address */
    private static final Pattern VERSION_BEFORE = Pattern.compile("(?i)(version|ver|release|v)[\\s:=\"']{0,3}$");

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            for (Map.Entry<String, String> h : r.headers()) {
                look(c, r, h.getValue(), "in the header " + h.getKey(), true);
            }
            // Scripts are full of numbers that look like addresses
            if (r.isText() && !r.mediaType().endsWith("javascript")) {
                look(c, r, r.text(), "in the page", false);
            }
        }
    }

    private static void look(Context c, Response r, String s, String place, boolean header) {
        final Matcher m = IPV4.matcher(s);
        while (m.find()) {
            final int[] a = new int[4];
            boolean valid = true;
            for (int i = 0; i < 4; i++) {
                a[i] = Integer.parseInt(m.group(i + 1));
                valid &= a[i] <= 255;
            }
            if (!valid || VERSION_BEFORE.matcher(s.substring(Math.max(0, m.start() - 12), m.start())).find()) {
                continue;
            }
            switch (kind(a)) {
                case PUBLIC -> c.find("web.ip-address", header ? Severity.HIGH : Severity.MEDIUM, "A public IP address is shown",
                        r.url(), m.group() + " " + place,
                        "If it is this server's or yours, find what writes it (a proxy header, an error page, a template)"
                                + " and remove it: it gives the location away.");
                case PRIVATE -> c.find("web.private-address", Severity.LOW, "A private IP address is shown", r.url(),
                        m.group() + " " + place, "Remove it: it tells how the network behind the service is laid out.");
                default -> { }
            }
        }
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
