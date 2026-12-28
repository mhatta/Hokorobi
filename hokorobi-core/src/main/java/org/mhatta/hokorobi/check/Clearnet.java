package org.mhatta.hokorobi.check;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Links;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/** Ties to the clearnet: what pages load from it, redirects, cookies, analytics. */
public final class Clearnet implements Check {
    private static final Pattern COOKIE_DOMAIN = Pattern.compile("(?i);\\s*domain=\\.?([^;\\s]{1,253})(?=[;\\s]|$)");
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

    /** The analytics and advertising IDs in a text. */
    public static List<String> analytics(Response r) {
        return ANALYTICS.matcher(r.words()).results().map(m -> m.group(1) != null ? m.group(1) : m.group(2)).distinct().toList();
    }

    static void name(Context c, URI where, String host, String evidence) {
        if (host != null && !c.site().isOwnHost(host) && Site.isClearnetHost(host)) {
            c.find("web.clearnet-name", Severity.MEDIUM, "The site gives a clearnet address as its own", where, evidence + ": " + host,
                    "Give the application the onion address as its base URL, or leave this out on the onion service.  Whoever"
                            + " runs that name runs this site too, as every visitor can see.");
        }
    }

    /** The host of an address that stands somewhere in a file, or null. */
    static String host(URI base, String ref) {
        try {
            final URI u = ref == null || ref.length() > 2000 ? null : Links.resolve(base, ref);
            return u == null ? null : Hosts.of(u);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    /* What a page says of itself: a link to another site is something else */
    private static void self(Context c, Response r) {
        if (!r.isHtml()) {
            return;
        }
        final Document d = Jsoup.parse(r.words());
        for (Element e : d.select("link[rel~=(?i)^(canonical|shortlink|pingback|edituri|alternate|search)$][href], base[href]")) {
            final String rel = Text.lower(e.attr("rel"));
            // Other languages and formats of the page: of a feed, the address is the site's
            name(c, r.url(), host(r.url(), e.attr("href")), rel.isEmpty() ? "base" : "link " + rel);
        }
        for (Element e : d.select("meta[property~=(?i)^og:url$][content], meta[name~=(?i)^(og:url|twitter:url|twitter:domain|identifier-url)$][content]")) {
            final String v = e.attr("content");
            name(c, r.url(), host(r.url(), v.contains("/") ? v : "//" + v), "meta " + Text.lower(e.attr("property") + e.attr("name")));
        }
    }

    @Override
    public void run(Context c) {
        final Site site = c.site();
        c.pages().forEach(r -> self(c, r));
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
                for (String id : analytics(r)) {
                    c.find("web.analytics-id", Severity.HIGH, "A page carries an analytics or advertising ID", r.url(),
                            id,
                            "Remove it.  The ID belongs to one account, and search engines for such IDs list every"
                                    + " site that uses it.");
                }
            }
        }
    }
}
