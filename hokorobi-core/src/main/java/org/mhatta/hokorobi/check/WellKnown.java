package org.mhatta.hokorobi.check;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.http.Response;

/**
 * Files at places that everyone knows, for robots and other programs.  No
 * page links to them, so a clearnet address in them is easily overlooked.
 */
public final class WellKnown implements Check {

    private record File(String path, Pattern address) {}

    private static final List<File> FILES = List.of(
            new File("/robots.txt", Pattern.compile("(?im)^\\s{0,20}(?:sitemap|host)\\s{0,20}:\\s{0,20}(\\S{4,2000})")),
            new File("/sitemap.xml", Pattern.compile("<loc>\\s{0,100}(https?://[^<\\s]{1,2000})")),
            new File("/.well-known/security.txt", Pattern.compile("(?im)^(?:canonical|policy|hiring|acknowledgments)\\s{0,20}:\\s{0,20}(https?://\\S{1,2000})")),
            new File("/humans.txt", Pattern.compile("(?im)^\\s{0,20}(?:site|url|website)\\s{0,20}:\\s{0,20}(\\S{4,2000})")),
            new File("/.well-known/matrix/server", Pattern.compile("\"m\\.server\"\\s*:\\s*\"([^\"]{1,300})\"")),
            new File("/.well-known/nodeinfo", Pattern.compile("\"href\"\\s*:\\s*\"([^\"]{1,2000})\"")));

    @Override
    public void run(Context c) {
        for (File f : FILES) {
            final Response r = c.probe(f.path());
            if (r == null || r.status() != 200 || r.isHtml()) {
                continue;
            }
            final Matcher m = f.address().matcher(r.words());
            for (int i = 0; i < 100 && m.find(); i++) {
                final String a = m.group(1).replace("\\/", "/");
                Clearnet.name(c, r.url(), Clearnet.host(r.url(), a.contains("//") ? a : "//" + a), "an address in it");
            }
        }
    }
}
