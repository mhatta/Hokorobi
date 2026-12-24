package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.http.Response;

/** Reads a site from its root, breadth first, and never leaves it. */
final class Crawler {
    static final int MAX_TEXT = 512 * 1024;
    /* Metadata is at the start of an image */
    static final int MAX_IMAGE = 256 * 1024;

    /*
     * A GET should change nothing, but some sites have links that do.  The
     * scan has no session, which stops most of them; these are left alone.
     */
    private static final Pattern MAY_CHANGE_SOMETHING =
            Pattern.compile("(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|purge|reset|shutdown");
    private static final Pattern CSS_URL =
            Pattern.compile("url\\(\\s*[\"']?([^\"')\\s]{1,2000})|@import\\s+[\"']([^\"']{1,2000})");
    private static final Pattern IMAGE = Pattern.compile("(?i)\\.(jpe?g|png)$");

    private final Site site;
    private final Options options;
    private final Report report;

    Crawler(Site site, Options options, Report report) {
        this.site = site;
        this.options = options;
        this.report = report;
    }

    /**
     * @throws IOException if not even the root could be read
     */
    void crawl() throws IOException {
        final Deque<String> pages = new ArrayDeque<>();
        final Deque<String> images = new ArrayDeque<>();
        final Set<String> seen = new HashSet<>();
        pages.add("/");
        seen.add("/");
        int read = 0;
        int imagesRead = 0;
        while (!pages.isEmpty() && read < options.maxPages()) {
            final String path = pages.poll();
            final Response r = read == 0 ? root() : get(path, MAX_TEXT);
            read++;
            if (r == null) {
                continue;
            }
            if (read == 1 && r.isRedirect()) {
                noteMove(r);
            }
            for (Link l : linksOf(r)) {
                site.add(l);
                final String next = pathIfOwn(l.to());
                if (next == null || MAY_CHANGE_SOMETHING.matcher(next).find() || !seen.add(next)) {
                    continue;
                }
                (IMAGE.matcher(l.to().getPath()).find() ? images : pages).add(next);
            }
        }
        while (!images.isEmpty() && imagesRead < options.maxImages()) {
            get(images.poll(), MAX_IMAGE);
            imagesRead++;
        }
        report.count("pages read", read);
        report.count("images read", imagesRead);
        if (!pages.isEmpty()) {
            report.notChecked(pages.size() + " more page(s): the limit is " + options.maxPages());
        }
        if (!images.isEmpty()) {
            report.notChecked(images.size() + " more image(s): the limit is " + options.maxImages());
        }
    }

    private Response root() throws IOException {
        try {
            final Response r = site.http().get("/", MAX_TEXT);
            site.add(r);
            return r;
        } catch (IOException e) {
            throw new IOException("the site could not be read: " + e.getMessage(), e);
        }
    }

    /* To another of the target's own addresses: the crawl does not follow, and the report must not look complete */
    private void noteMove(Response r) {
        final URI to = resolve(r.url(), r.header("Location"));
        if (to != null && site.isOwnHost(to.getHost()) && pathIfOwn(to) == null) {
            report.notChecked("the site itself: it redirects to " + to + "; scan that address");
        }
    }

    private Response get(String path, int max) {
        try {
            final Response r = site.http().get(path, max);
            site.add(r);
            return r;
        } catch (IOException e) {
            report.notChecked(path + ": " + e.getMessage());
            return null;
        }
    }

    /* The path and query of an address of this very site, or null */
    private String pathIfOwn(URI u) {
        final URI base = site.http().base();
        if (!base.getScheme().equalsIgnoreCase(u.getScheme()) || !base.getAuthority().equalsIgnoreCase(u.getAuthority())) {
            return null;
        }
        final String p = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
        final String all = u.getRawQuery() == null ? p : p + "?" + u.getRawQuery();
        return isAscii(all) ? all : null;
    }

    private static boolean isAscii(String s) {
        return s.chars().allMatch(c -> c > ' ' && c < 0x7F);
    }

    static List<Link> linksOf(Response r) {
        final List<Link> out = new ArrayList<>();
        if (r.isRedirect()) {
            add(out, r.url(), r.url(), r.header("Location"), false);
        }
        if (r.isHtml()) {
            final Document d = Jsoup.parse(r.text());
            URI base = r.url();
            final Element b = d.selectFirst("base[href]");
            if (b != null) {
                final URI u = resolve(r.url(), b.attr("href"));
                base = u != null ? u : base;
            }
            for (Element e : d.select("a[href], area[href]")) {
                add(out, r.url(), base, e.attr("href"), false);
            }
            for (Element e : d.select("form[action]")) {
                add(out, r.url(), base, e.attr("action"), false);
            }
            for (Element e : d.select("link[href]")) {
                final String rel = Text.lower(e.attr("rel"));
                add(out, r.url(), base, e.attr("href"),
                        rel.contains("stylesheet") || rel.contains("icon") || rel.contains("pre") || rel.contains("manifest"));
            }
            for (Element e : d.select("script[src], img[src], iframe[src], frame[src], embed[src], audio[src], video[src], source[src], track[src], input[src]")) {
                add(out, r.url(), base, e.attr("src"), true);
            }
            for (Element e : d.select("object[data]")) {
                add(out, r.url(), base, e.attr("data"), true);
            }
            for (Element e : d.select("video[poster]")) {
                add(out, r.url(), base, e.attr("poster"), true);
            }
            for (Element e : d.select("[srcset]")) {
                for (String candidate : e.attr("srcset").split(",\\s")) {
                    add(out, r.url(), base, candidate.strip().split("\\s", 2)[0], true);
                }
            }
            for (Element e : d.select("style")) {
                css(out, r.url(), base, e.data());
            }
            for (Element e : d.select("[style]")) {
                css(out, r.url(), base, e.attr("style"));
            }
        } else if (r.mediaType().equals("text/css")) {
            css(out, r.url(), r.url(), r.text());
        }
        return out;
    }

    private static void css(List<Link> out, URI from, URI base, String css) {
        final Matcher m = CSS_URL.matcher(css);
        while (m.find()) {
            add(out, from, base, m.group(1) != null ? m.group(1) : m.group(2), true);
        }
    }

    private static void add(List<Link> out, URI from, URI base, String ref, boolean loaded) {
        final URI u = resolve(base, ref);
        if (u != null && u.getHost() != null) {
            out.add(new Link(from, u, loaded));
        }
    }

    static URI resolve(URI base, String ref) {
        final String s = ref.strip();
        if (s.isEmpty() || s.length() > 4000) {
            return null;
        }
        try {
            final URI u = base.resolve(new URI(s.replace(" ", "%20"))).normalize();
            // normalize() leaves "/../x" as it is, which browsers do not
            final String p = u.getRawPath();
            if (p != null && p.startsWith("/..")) {
                return null;
            }
            return u;
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }
}
