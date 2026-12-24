package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;

import org.mhatta.hokorobi.http.Response;

/** What a check works with. */
public record Context(Transport transport, Site site, Options options, Report report) {

    /** Asks for a path that need not exist; null if there was no answer. */
    public Response probe(String path) {
        try {
            final Response r = site.http().get(path, Crawler.MAX_TEXT);
            site.add(r);
            return r;
        } catch (IOException e) {
            report.notChecked(path + ": " + e.getMessage());
            return null;
        }
    }

    public void find(String id, Severity severity, String title, URI where, String evidence, String advice) {
        report.add(new Finding(id, severity, title, where.toString(), evidence, advice));
    }
}
