package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.http.Response;

/** Reads a site from its root, breadth first, and never leaves it. */
final class Crawler {
    static final int MAX_TEXT = 512 * 1024;
    /* Metadata is at the start of a JPEG or PNG image, and anywhere in WebP and PDF */
    static final int MAX_IMAGE = 256 * 1024;
    static final int MAX_DOCUMENT = 2 * 1024 * 1024;
    private static final int MAX_URL = 2000;
    private static final int MAX_LINKS_OF_PAGE = 20_000;
    private static final int MAX_LINK_CHARS_OF_PAGE = 2_000_000;
    private static final int MAX_EXAMPLES = 5;

    /*
     * A GET should change nothing, but some sites have links that do.  The
     * scan has no session, which stops most of them; these are left alone.
     */
    private static final String VERBS = "log-?_?out|log-?_?off|sign-?_?out|delete|remove|destroy|unsubscribe|purge|shutdown";
    /* A part of a path or query: "delete", "delete-post", "deleteUser"; "user-delete", "userDelete"; not "removed" */
    private static final Pattern MAY_CHANGE_SOMETHING = Pattern.compile("(?i:" + VERBS + "|reset)(?:[-_.A-Z0-9].*)?"
            + "|.*(?:[-_.](?i:" + VERBS + ")|[a-z](?:Log[Oo]ut|Sign[Oo]ut|Delete|Remove|Destroy|Unsubscribe|Purge|Shutdown))(?:\\.\\w{1,5})?",
            Pattern.DOTALL);
    private static final Pattern STATIC_FILE = Pattern.compile("(?i).*\\.(?:css|m?js|map|jpe?g|png|gif|svg|webp|ico|pdf|woff2?|ttf)");
    private static final Pattern CSS_URL =
            Pattern.compile("url\\(\\s*[\"']?([^\"')\\s]{1,2000})|@import\\s+[\"']([^\"']{1,2000})");
    private static final Pattern IMAGE = Pattern.compile("(?i)\\.(jpe?g|png)$");
    private static final Pattern DOCUMENT = Pattern.compile("(?i)\\.(webp|pdf)$");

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
        final Deque<String> files = new ArrayDeque<>();
        final Set<String> seen = new HashSet<>();
        final Set<String> avoided = new LinkedHashSet<>();
        pages.add("/");
        seen.add("/");
        int read = 0;
        int filesRead = 0;
        while (!pages.isEmpty() && read < options.maxPages() && !site.isFull()) {
            final String path = pages.poll();
            final Response r = read == 0 ? root() : site.read(path, MAX_TEXT, false, report);
            read++;
            if (r == null) {
                continue;
            }
            if (read == 1 && r.isRedirect()) {
                noteMove(r);
            }
            final Links links = linksOf(r);
            boolean all = !links.full;
            for (Link l : links.list) {
                if (!site.add(l)) {
                    all = false;
                    break;
                }
                final String next = pathIfOwn(l.to());
                if (next == null || !seen.add(next)) {
                    continue;
                }
                if (mayChangeSomething(next)) {
                    avoided.add(next);
                    continue;
                }
                final String p = l.to().getPath();
                (IMAGE.matcher(p).find() || DOCUMENT.matcher(p).find() ? files : pages).add(next);
            }
            if (links.tooLong > 0) {
                report.notChecked(r.url() + ": " + links.tooLong + " link(s) longer than " + MAX_URL + " characters");
            }
            if (!all) {
                report.notChecked(r.url() + ": more links than Hokorobi follows up");
            }
        }
        while (!files.isEmpty() && filesRead < options.maxFiles() && !site.isFull()) {
            final String path = files.poll();
            final boolean image = IMAGE.matcher(path.split("\\?", 2)[0]).find();
            site.read(path, image ? MAX_IMAGE : MAX_DOCUMENT, image, report);
            filesRead++;
        }
        report.count("pages read", read);
        report.count("files read", filesRead);
        final String limit = site.isFull() ? "enough was read" : null;
        if (!pages.isEmpty()) {
            report.notChecked(pages.size() + " more page(s): " + (limit != null ? limit : "the limit is " + options.maxPages()));
        }
        if (!files.isEmpty()) {
            report.notChecked(files.size() + " more image(s) and document(s): "
                    + (limit != null ? limit : "the limit is " + options.maxFiles()));
        }
        if (!avoided.isEmpty()) {
            report.notChecked(avoided.size() + " link(s) that may change something: "
                    + avoided.stream().limit(MAX_EXAMPLES).map(a -> Text.clean(a, 50)).collect(Collectors.joining(", "))
                    + (avoided.size() > MAX_EXAMPLES ? ", ..." : ""));
        }
    }

    static boolean mayChangeSomething(String pathAndQuery) {
        final String[] s = pathAndQuery.split("\\?", 2);
        for (String part : s[0].split("/")) {
            if (MAY_CHANGE_SOMETHING.matcher(part).matches() && !STATIC_FILE.matcher(part).matches()) {
                return true;
            }
        }
        if (s.length > 1) {
            for (String part : s[1].split("[&=;]")) {
                if (MAY_CHANGE_SOMETHING.matcher(part).matches()) {
                    return true;
                }
            }
        }
        return false;
    }

    private Response root() throws IOException {
        try {
            return site.keep(site.http().get("/", MAX_TEXT), MAX_TEXT, false, report);
        } catch (IOException e) {
            throw new IOException("the site could not be read: " + e.getMessage(), e);
        }
    }

    /* To another of the target's own addresses: the crawl does not follow, and the report must not look complete */
    private void noteMove(Response r) {
        final URI to = resolve(r.url(), r.header("Location"));
        if (to != null && site.isOwnHost(Hosts.of(to)) && pathIfOwn(to) == null) {
            report.failed("the site itself: it redirects to " + to + "; scan that address");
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

    /** The links of one page: a page can hold more than the memory should. */
    static final class Links {
        final List<Link> list = new ArrayList<>();
        private int chars;
        boolean full;
        int tooLong;

        void add(Link l) {
            chars += l.to().toString().length();
            if (chars > MAX_LINK_CHARS_OF_PAGE || list.size() >= MAX_LINKS_OF_PAGE) {
                full = true;
            } else {
                list.add(l);
            }
        }
    }

    static Links linksOf(Response r) {
        final Links out = new Links();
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

    private static void css(Links out, URI from, URI base, String css) {
        final Matcher m = CSS_URL.matcher(css);
        while (m.find()) {
            add(out, from, base, m.group(1) != null ? m.group(1) : m.group(2), true);
        }
    }

    private static void add(Links out, URI from, URI base, String ref, boolean loaded) {
        if (ref != null && ref.length() > MAX_URL) {
            // An image written into the page itself is no link
            out.tooLong += ref.strip().regionMatches(true, 0, "data:", 0, 5) ? 0 : 1;
            return;
        }
        final URI u = out.full ? null : resolve(base, ref);
        if (u != null && Hosts.of(u) != null) {
            out.add(new Link(from, u, loaded));
        }
    }

    static URI resolve(URI base, String ref) {
        final String s = ref.strip();
        if (s.isEmpty() || s.length() > MAX_URL) {
            return null;
        }
        try {
            final URI u = base.resolve(new URI(s.replace(" ", "%20"))).normalize();
            // normalize() leaves "/../x" as it is, which browsers do not
            final String p = u.getRawPath();
            if (p != null && p.startsWith("/..") || u.toString().length() > MAX_URL) {
                return null;
            }
            return u;
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }
}
