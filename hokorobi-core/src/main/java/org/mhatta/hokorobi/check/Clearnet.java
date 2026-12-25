package org.mhatta.hokorobi.check;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Links;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.http.Response;

/** Ties to the clearnet: what pages load from it, redirects, cookies, analytics. */
public final class Clearnet implements Check {
    private static final Pattern COOKIE_DOMAIN = Pattern.compile("(?i);\\s*domain=\\.?([^;\\s]{1,253})");
    private static final Pattern ANALYTICS = Pattern.compile(
            "\\b(UA-\\d{4,10}-\\d{1,4}|GTM-[A-Z0-9]{5,9}|(?:ca-)?pub-\\d{16})\\b|[?&]id=(G-[A-Z0-9]{8,12})\\b");

    /* Headers that hold addresses, or lists of hosts */
    private static final List<String> HEADERS = List.of("Content-Security-Policy", "Content-Security-Policy-Report-Only",
            "Access-Control-Allow-Origin", "Link", "Alt-Svc", "Content-Location", "X-Frame-Options", "Report-To",
            "Reporting-Endpoints", "SourceMap");
    private static final Pattern HOST = Pattern.compile("(?i)(?:[a-z][a-z0-9+.-]*:)?(?://)?(?:\\*\\.)?"
            + "((?:[a-z0-9_-]{1,63}\\.){1,20}[a-z][a-z0-9-]{1,62})\\.?(?::[\\d*]{1,5})?(?:[/?#].*)?", Pattern.DOTALL);
    private static final int MAX_WORDS = 1000;

    private static void headers(Context c, Response r) {
        for (String name : HEADERS) {
            for (String value : r.headers(name)) {
                // Of a Link, the address alone: its other parts name standards
                final String v = name.equals("Link") ? value.replaceAll(">[^<]*", " ")
                        : value.replaceAll("(?i)'(?:sha\\d{3}|nonce)-[^']*'", " ");
                final String[] words = v.split(name.equals("Alt-Svc") ? "[\\s;,\"'<>()=]+" : "[\\s;,\"'<>()]+", MAX_WORDS);
                for (String w : words) {
                    final Matcher m = HOST.matcher(w);
                    if (w.length() < 2000 && m.matches() && !c.site().isOwnHost(m.group(1)) && Site.isClearnetHost(m.group(1))) {
                        c.find("web.clearnet-header", Severity.MEDIUM, "A header names a clearnet host", r.url(),
                                name + ": " + m.group(1),
                                "Take it out of the header on the onion service.  If the host is yours, it ties the two"
                                        + " sites together.");
                    }
                }
            }
        }
    }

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
            final List<URI> next = new ArrayList<>(Links.refreshes(r));
            if (Links.location(r) != null) {
                next.add(Links.location(r));
            }
            for (URI to : next) {
                if (site.isClearnet(to)) {
                    c.find("web.clearnet-redirect", Severity.MEDIUM, "The site redirects to the clearnet", r.url(),
                            Hosts.of(to), "Unless this is meant, give the application the onion address as its base"
                                    + " URL.  A redirect to a clearnet name is how many sites give their server away.");
                }
            }
            headers(c, r);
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
