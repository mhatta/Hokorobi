package org.mhatta.hokorobi.check;

import java.io.EOFException;
import java.io.IOException;
import java.net.URI;
import java.util.Arrays;

import org.jsoup.Jsoup;
import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Links;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * Another site on the same server.  A visitor may send any Host header
 * through an onion service; the server's default site then answers, which
 * may be the operator's clearnet one.
 */
public final class OtherSites implements Check {
    static final String UNKNOWN_HOST = "hokorobi.invalid";

    @Override
    public void run(Context c) {
        final Response own = c.site().responses().stream()
                .filter(r -> r.url().getRawPath().equals("/")).findFirst().orElse(null);
        final Response other;
        try {
            other = c.site().http().get("/", 64 * 1024, UNKNOWN_HOST);
        } catch (EOFException e) {
            return; // the server hung up, as nginx does with "return 444": as it should be
        } catch (IOException e) {
            c.report().failed("other sites of the server: " + e.getMessage());
            return;
        }
        if (own == null) {
            return;
        }
        if (own.unreadable() != null || other.unreadable() != null) {
            c.report().failed("other sites of the server: the answer was compressed and could not be read");
            return;
        }
        final String advice = "Make the server's default site an empty one that answers every unknown name with an error"
                + " (nginx: return 444 in a default_server), and do not host clearnet sites beside an onion service.";
        if (other.isRedirect()) {
            final URI u = Links.location(other);
            if (u != null && !UNKNOWN_HOST.equalsIgnoreCase(Hosts.of(u)) && c.site().isClearnet(u)) {
                c.find("web.other-site", Severity.HIGH, "An unknown Host header leads to a clearnet site", other.url(),
                        "redirects to " + Hosts.of(u), advice);
            }
            return;
        }
        // The title: the rest of a page may change from one request to the next
        if (other.status() == 200 && own.status() == 200 && other.isHtml()
                && !Arrays.equals(own.body(), other.body())
                // Half a title may hold half a name that the report should blank
                && !(other.truncated() && !Text.lower(other.text()).contains("</title"))) {
            final String a = Jsoup.parse(own.text()).title();
            final String b = Jsoup.parse(other.text()).title();
            if (!a.equals(b)) {
                c.find("web.other-site", Severity.MEDIUM, "An unknown Host header shows another site of this server",
                        other.url(), "its title: " + b, advice);
            }
        }
    }
}
