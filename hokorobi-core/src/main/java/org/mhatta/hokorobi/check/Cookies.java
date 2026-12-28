package org.mhatta.hokorobi.check;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** The address of a server behind a load balancer (F5 BIG-IP), which its cookie holds as a number. */
public final class Cookies implements Check {
    private static final Pattern BIG_IP = Pattern.compile("(?:^|;)\\s*[^=;]{1,200}=\"?(\\d{8,10})\\.(\\d{1,5})\\.0000\\b");

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            for (String cookie : r.headers("Set-Cookie")) {
                final Matcher m = BIG_IP.matcher(cookie);
                if (!m.find()) {
                    continue;
                }
                final long n = Long.parseLong(m.group(1));
                final int[] a = {(int) (n & 0xFF), (int) (n >> 8 & 0xFF), (int) (n >> 16 & 0xFF), (int) (n >> 24 & 0xFF)};
                final Addresses.Kind kind = Addresses.kind(a);
                if (n > 0xFFFFFFFFL || kind == Addresses.Kind.NEITHER) {
                    continue;
                }
                c.find("web.encoded-address", kind == Addresses.Kind.PUBLIC ? Severity.HIGH : Severity.LOW,
                        "A cookie holds the address of a server", r.url(), a[0] + "." + a[1] + "." + a[2] + "." + a[3],
                        "Have the load balancer encrypt its cookie, or do without it.");
            }
        }
    }
}
