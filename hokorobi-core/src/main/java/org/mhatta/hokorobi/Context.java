package org.mhatta.hokorobi;

import java.net.URI;
import java.util.List;

import org.mhatta.hokorobi.http.Response;

/** What a check works with. */
public record Context(Transport transport, Site site, Options options, Report report) {

    /* Enough to recognize any page by its beginning */
    private static final int MAX_PROBE = 64 * 1024;

    /** Asks for a path that need not exist, and reads the beginning; null if there was no answer. */
    public Response probe(String path) {
        return probe(path, MAX_PROBE);
    }

    /** As {@link #probe(String)}, for what the first {@code max} bytes tell: a file that gives away a secret is read no further. */
    public Response probe(String path, int max) {
        return site.read(path, max, true, report);
    }

    /** Asks for a path that need not exist, and reads the page as one of the site's. */
    public Response page(String path) {
        return site.read(path, Crawler.MAX_TEXT, false, report);
    }

    /** Keeps an answer that a check asked for in its own way, for the others to look at. */
    public Response keep(Response r) {
        return site.keep(r, MAX_PROBE, true, report);
    }

    /** The answers that are no error. */
    public List<Response> pages() {
        return site.responses().stream().filter(r -> r.status() == 200).toList();
    }

    /** Whether a path is better left alone: asking for it might change the site. */
    public static boolean mayChangeSomething(String path) {
        return Crawler.mayChangeSomething(path);
    }

    public void find(String id, Severity severity, String title, URI where, String evidence, String advice) {
        report.add(new Finding(id, severity, title, where.toString(), evidence, advice));
    }
}
