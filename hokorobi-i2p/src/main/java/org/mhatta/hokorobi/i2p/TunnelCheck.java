package org.mhatta.hokorobi.i2p;

import java.io.IOException;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.Map;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/**
 * What the tunnel before the site does with headers.  One for web sites tells
 * the server who the visitor is, in X-I2P-DestHash, -DestB64 and -DestB32,
 * and removes what the visitor wrote there; and it takes the server's Date and
 * Server away.  A standard tunnel passes everything on, both ways.
 */
public final class TunnelCheck {
    private static final int MAX_BODY = 512 * 1024;

    private TunnelCheck() {}

    public static void check(HttpClient http, Report report) {
        final String forged = new BigInteger(200, new SecureRandom()).setBit(199).toString(32).replace('0', 'w').replace('1', 'x')
                .replace('8', 'y').replace('9', 'z');
        final Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-I2P-DestHash", forged);
        headers.put("X-I2P-DestB64", forged);
        headers.put("X-I2P-DestB32", forged + ".b32.i2p");
        boolean plain = false;
        boolean shown = false;
        String where = "";
        // Error pages too: they often repeat the request
        for (String path : new String[] {"/", "/hokorobi-" + forged.substring(0, 8)}) {
            final Response r;
            try {
                r = http.get(path, MAX_BODY, headers);
            } catch (IOException e) {
                report.failed("what the tunnel does with X-I2P-Dest headers: " + e.getMessage());
                continue;
            }
            // As servers write them; the tunnels look for these names
            plain |= r.headers().stream().anyMatch(h -> h.getKey().equals("Date") || h.getKey().equals("Server"));
            if (!shown && (r.text().contains(forged) || r.headers().stream().anyMatch(h -> h.getValue().contains(forged)))) {
                shown = true;
                where = path.equals("/") ? r.url().toString() : http.base() + " (a page that does not exist)";
            }
        }
        if (shown) {
            report.add(new Finding("i2p.forged-destination", Severity.MEDIUM, "Visitors can choose the I2P address that the site takes them for",
                    where, "a made-up X-I2P-DestB32 reached the site, which shows it", "Use a tunnel for web sites (Java I2P: \"HTTP server\"; i2pd: type = http),"
                            + " which replaces these headers.  Until then, let nothing depend on them: a login, a ban, a vote.  Nor should"
                            + " the site show all headers of a request."));
        }
        if (plain) {
            report.add(new Finding("i2p.plain-tunnel", Severity.LOW, "The tunnel is not one for web sites", http.base().toString(),
                    "the server's Date or Server header came through", "Use Java I2P's \"HTTP server\" tunnel, or \"type = http\" in i2pd.  A standard tunnel lets the"
                            + " server's version and clock out, and lets visitors write the X-I2P-Dest headers themselves."));
        }
    }
}
