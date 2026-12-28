package org.mhatta.hokorobi.check;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Comment;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * Names of users in the paths of their files, and source maps, which hold the
 * sources of a site's scripts and often such paths.
 */
public final class Paths implements Check {
    private static final int MAX_MAPS = 5;
    private static final Pattern HOME = Pattern.compile("(?:(?<![\\w.~/-])|(?<=file://))/(?:home|Users)/([A-Za-z][\\w.-]{0,31})/[\\w.@-]"
            + "|\\b[A-Za-z]:(?:\\\\{1,2}|/)Users(?:\\\\{1,2}|/)([^\\\\/:\\s\"'<>]{1,40})(?:\\\\|/)");
    /* Examples, and accounts that say nothing of anyone */
    private static final Set<String> NO_ONE = Set.of("user", "username", "users", "you", "yourname", "your-name", "youruser", "name", "example", "foo", "bar",
            "me", "myuser", "public", "shared", "default", "admin", "debian", "ubuntu", "ec2-user", "centos", "fedora", "pi", "vagrant", "runner",
            "runneradmin", "node", "app", "git", "www", "www-data", "circleci", "travis", "jenkins", "builder", "build", "docker", "code", "coder");
    private static final Pattern MAP = Pattern.compile("[#@]\\s?sourceMappingURL=([^\\s'\"*]{1,500})");
    private static final Pattern SOURCES = Pattern.compile("\"sources\"\\s*:\\s*\\[\\s*\"");
    /** Files that thousands of sites have. */
    public static final Pattern LIBRARY = Pattern.compile("(?i)jquery|bootstrap|font-?awesome|fontello|glyphicons|modernizr|normalize|popper|lodash|underscore|backbone|angular"
            + "|react(?:-dom)?[.-]|vue[.-]|d3[.-]|three[.-]|swiper|slick|lightbox|highlight|prism|mathjax|katex|leaflet|moment|hammer|polyfill|html5shiv|respond"
            + "|/wp-includes/|/wp-content/(?:plugins|themes)/|/icons/|/sites/all/|/core/(?:misc|assets)/|/resources/lib/");

    @Override
    public void run(Context c) {
        final Map<String, String> maps = new LinkedHashMap<>();
        for (Response r : c.pages()) {
            final boolean script = r.mediaType().endsWith("javascript") || r.mediaType().equals("text/css");
            if (script && !LIBRARY.matcher(r.url().getRawPath()).find()) {
                final String header = r.header("SourceMap");
                final Matcher m = MAP.matcher(r.text());
                String to = header;
                while (m.find()) {
                    to = m.group(1); // the last one counts
                }
                final java.net.URI u = to == null || to.startsWith("data:") ? null : resolve(r, to);
                if (u != null && u.getRawAuthority().equalsIgnoreCase(c.site().http().base().getRawAuthority())) {
                    maps.put(u.getRawQuery() == null ? u.getRawPath() : u.getRawPath() + "?" + u.getRawQuery(), "");
                }
            }
        }
        for (String p : maps.keySet().stream().limit(MAX_MAPS).toList()) {
            final Response r = Context.mayChangeSomething(p) ? null : c.page(p);
            if (r != null && r.status() == 200 && !r.isHtml() && SOURCES.matcher(r.text()).find()) {
                c.find("web.source-map", Severity.LOW, "The sources of the site's scripts can be read", r.url(), "",
                        "Do not publish source maps (.map): they hold the original files with their names and comments.");
            }
        }
        for (Response r : c.pages()) {
            if (r.isText() && names(r.isHtml() ? content(r) : r.text())) {
                c.find("web.local-path", r.isHtml() ? Severity.LOW : Severity.MEDIUM, "A path on someone's computer shows a user name", r.url(), "",
                        "Remove it, or build the site under a path that names no one.");
            }
        }
    }

    private static java.net.URI resolve(Response r, String to) {
        try {
            return org.mhatta.hokorobi.Links.resolve(r.url(), to);
        } catch (java.net.URISyntaxException e) {
            return null;
        }
    }

    static boolean names(String s) {
        final Matcher m = HOME.matcher(s);
        while (m.find()) {
            if (!NO_ONE.contains(Text.lower(m.group(1) != null ? m.group(1) : m.group(2)))) {
                return true;
            }
        }
        return false;
    }

    /** What a page says, without its links: "/home/news/" may be an address of the site. */
    static String content(Response r) {
        final Document d = Jsoup.parse(r.text());
        final StringBuilder b = new StringBuilder(d.wholeText());
        for (Element e : d.select("script, style")) {
            b.append('\n').append(e.data());
        }
        d.traverse((n, depth) -> {
            if (n instanceof Comment comment) {
                b.append('\n').append(comment.getData());
            }
        });
        return b.toString();
    }
}
