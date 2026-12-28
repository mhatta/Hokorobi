package org.mhatta.hokorobi.check;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** What WordPress and MediaWiki tell every visitor who knows where to ask. */
public final class Applications implements Check {
    private static final int MAX_PLACES = 2;
    private static final Pattern WORDPRESS = Pattern.compile("^(/.{0,200}?)?/wp-(?:content|includes|json)/");
    private static final Pattern MEDIAWIKI = Pattern.compile("^(/.{0,200}?)?/load\\.php$");
    /* Only the beginning is read, which has these */
    private static final Pattern REST = Pattern.compile("^\\s*\\{\"name\":.{0,20000}?\"namespaces\"\\s*:", Pattern.DOTALL);
    private static final Pattern ADDRESS = Pattern.compile("\"(?:url|home)\"\\s*:\\s*\"([^\"]{1,2000})\"");
    private static final Pattern ZONE = Pattern.compile("\"gmt_offset\"\\s*:\\s*\"?-?(?!0\\b(?!\\.[1-9]))[\\d.]+|\"timezone_string\"\\s*:\\s*\"(?!UTC\"|\")[^\"]+");
    private static final Pattern USER = Pattern.compile("\"slug\"\\s*:\\s*\"[^\"]+\"");
    private static final Pattern WIKI_ADDRESS = Pattern.compile("\"(?:base|server|servername)\"\\s*:\\s*\"([^\"]{1,2000})\"");
    private static final Pattern WIKI_ZONE = Pattern.compile("\"timeoffset\"\\s*:\\s*-?[1-9]");

    static void zone(Context c, java.net.URI where, String evidence) {
        c.find("web.time-zone", Severity.LOW, "The site shows a time zone", where, evidence,
                "Set the server and the application to UTC.  The time zone narrows down where you or the server are.");
    }

    private static void users(Context c, Response r, String how) {
        c.find("web.user-names", Severity.MEDIUM, "WordPress tells the names that people log in with", r.url(), how,
                "Forbid it to visitors who are not logged in (a plugin for security does), and use no name that you use elsewhere.");
    }

    @Override
    public void run(Context c) {
        final Set<String> wordpress = new LinkedHashSet<>();
        final Set<String> wikis = new LinkedHashSet<>();
        for (Link l : c.site().links()) {
            if (l.to().getRawPath() == null || !l.to().getAuthority().equalsIgnoreCase(c.site().http().base().getAuthority())) {
                continue;
            }
            place(WORDPRESS, l.to().getRawPath(), wordpress);
            place(MEDIAWIKI, l.to().getRawPath(), wikis);
        }
        final boolean seen = !wordpress.isEmpty();
        // Its REST interface may be there though nothing on the pages tells
        wordpress.add("");
        wordpress.stream().limit(MAX_PLACES).forEach(p -> wordpress(c, p, seen));
        wikis.stream().limit(MAX_PLACES).forEach(p -> wiki(c, p));
    }

    private static void place(Pattern p, String path, Set<String> to) {
        final Matcher m = p.matcher(path);
        if (m.find()) {
            to.add(m.group(1) == null ? "" : m.group(1));
        }
    }

    private static void wordpress(Context c, String at, boolean seen) {
        Response root = c.probe(at + "/wp-json/");
        String users = at + "/wp-json/wp/v2/users";
        if (seen && !isRest(root)) {
            root = c.probe(at + "/?rest_route=/"); // without "pretty" addresses
            users = at + "/?rest_route=/wp/v2/users";
        }
        final boolean rest = isRest(root);
        if (!rest && !seen) {
            return;
        }
        if (rest) {
            final Matcher m = ADDRESS.matcher(root.words());
            while (m.find()) {
                Clearnet.name(c, root.url(), Clearnet.host(root.url(), m.group(1).replace("\\/", "/")), "WordPress's settings");
            }
            if (ZONE.matcher(root.words()).find()) {
                zone(c, root.url(), "in WordPress's settings");
            }
            final Response r = c.probe(users);
            if (r != null && r.status() == 200 && r.words().strip().startsWith("[") && USER.matcher(r.words()).find()) {
                users(c, r, "the REST interface lists them");
            }
        }
        final Response author = c.probe(at + "/?author=1");
        if (author != null && author.isRedirect() && author.header("Location").matches(".*/author/[^/?]+/?")) {
            users(c, author, "/?author=1 leads to one");
        }
        final Response rpc = c.probe(at + "/xmlrpc.php");
        if (rpc != null && (rpc.status() == 405 || rpc.status() == 200) && rpc.text().contains("XML-RPC server accepts POST requests only")) {
            c.find("web.xmlrpc", Severity.MEDIUM, "WordPress's XML-RPC interface is open", rpc.url(), "",
                    "Block xmlrpc.php in the web server.  A \"pingback\" sent there makes the server connect to any address that the"
                            + " visitor names: if nothing keeps it from connecting past Tor, that shows the server's address.");
        }
    }

    private static boolean isRest(Response r) {
        return r != null && r.status() == 200 && REST.matcher(r.words()).find();
    }

    private static void wiki(Context c, String at) {
        final Response r = c.probe(at + "/api.php?action=query&meta=siteinfo&format=json");
        if (r == null || r.status() != 200 || !r.words().contains("\"generator\":\"MediaWiki")) {
            return;
        }
        final Matcher m = WIKI_ADDRESS.matcher(r.words());
        while (m.find()) {
            final String a = m.group(1).replace("\\/", "/");
            Clearnet.name(c, r.url(), Clearnet.host(r.url(), a.contains("//") ? a : "//" + a), "MediaWiki's settings");
        }
        if (WIKI_ZONE.matcher(r.words()).find()) {
            zone(c, r.url(), "in MediaWiki's settings");
        }
    }
}
