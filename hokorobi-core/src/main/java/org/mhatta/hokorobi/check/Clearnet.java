package org.mhatta.hokorobi.check;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.http.Response;

/** Ties to the clearnet: what pages load from it, redirects, cookies, analytics. */
public final class Clearnet implements Check {
    private static final Pattern COOKIE_DOMAIN = Pattern.compile("(?i);\\s*domain=\\.?([^;\\s]{1,253})");
    private static final Pattern ANALYTICS = Pattern.compile(
            "\\b(UA-\\d{4,10}-\\d{1,4}|GTM-[A-Z0-9]{5,9}|(?:ca-)?pub-\\d{16})\\b|[?&]id=(G-[A-Z0-9]{8,12})\\b");

    @Override
    public void run(Context c) {
        final Site site = c.site();
        for (Link l : site.links()) {
            if (l.loaded() && site.isClearnet(l.to())) {
                c.find("web.clearnet-resource", Severity.MEDIUM, "A page loads something from the clearnet", l.from(),
                        Hosts.of(l.to()),
                        "Serve it from the onion service itself.  That host sees each visit, and who else loads the"
                                + " same thing; if it is your own, it ties the two sites together.");
            }
        }
        for (Response r : site.responses()) {
            if (r.isRedirect()) {
                try {
                    final java.net.URI to = r.url().resolve(r.header("Location"));
                    if (site.isClearnet(to)) {
                        c.find("web.clearnet-redirect", Severity.MEDIUM, "The site redirects to the clearnet", r.url(),
                                Hosts.of(to), "Unless this is meant, give the application the onion address as its base"
                                        + " URL.  A redirect to a clearnet name is how many sites give their server away.");
                    }
                } catch (IllegalArgumentException e) {
                    // not an address
                }
            }
            for (String cookie : r.headers("Set-Cookie")) {
                final Matcher m = COOKIE_DOMAIN.matcher(cookie);
                if (m.find() && !site.isOwnHost(m.group(1)) && Site.isClearnetHost(m.group(1))) {
                    c.find("web.cookie-domain", Severity.HIGH, "A cookie is set for a clearnet domain", r.url(),
                            m.group(1), "Set the cookie domain of the application to the onion address, or to none.");
                }
            }
            if (r.isText()) {
                final Matcher m = ANALYTICS.matcher(r.text());
                while (m.find()) {
                    c.find("web.analytics-id", Severity.HIGH, "A page carries an analytics or advertising ID", r.url(),
                            m.group(1) != null ? m.group(1) : m.group(2),
                            "Remove it.  The ID belongs to one account, and search engines for such IDs list every"
                                    + " site that uses it.");
                }
            }
        }
    }
}
