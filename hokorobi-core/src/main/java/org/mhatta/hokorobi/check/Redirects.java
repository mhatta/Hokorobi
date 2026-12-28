package org.mhatta.hokorobi.check;

import java.io.EOFException;
import java.io.IOException;
import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Links;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * The name and port that a server puts into redirects by itself.  Asked for
 * a directory without the slash at its end, and without a Host header as in
 * HTTP/1.0, it has to use its own.
 */
public final class Redirects implements Check {

    @Override
    public void run(Context c) {
        final Set<String> paths = new LinkedHashSet<>(List.of("/"));
        for (Link l : c.site().links()) {
            final String p = l.to().getRawPath();
            if (p != null && l.to().getAuthority().equalsIgnoreCase(c.site().http().base().getAuthority()) && p.lastIndexOf('/') > 0
                    && !Context.mayChangeSomething(p)) {
                paths.add(p.substring(0, p.lastIndexOf('/')));
                break;
            }
        }
        paths.add("/icons"); // Apache's own, on most systems
        for (String p : paths) {
            final Response r;
            try {
                r = c.site().http().getWithoutHost(p, 16 * 1024);
            } catch (EOFException e) {
                continue; // it hung up, which is fine
            } catch (IOException e) {
                c.report().failed("redirects without a Host header: " + e.getMessage());
                return;
            }
            final URI to = Links.location(r);
            final String host = to == null ? null : Hosts.of(to);
            if (!r.isRedirect()) {
                c.keep(r); // an error page may have the server's name too
            }
            if (host == null || c.site().isOwnHost(host) || !Site.isClearnetHost(host)) {
                continue;
            }
            final boolean full = host.contains(".");
            c.find("web.redirect-name", full ? Severity.HIGH : Severity.MEDIUM, "The server puts its own name into a redirect", r.url(),
                    host + ", if there is no Host header",
                    "Set the server's name to the onion address (Apache: ServerName in every site, the default one too; nginx: server_name,"
                            + " and server_name_in_redirect off).");
        }
        for (Response r : c.site().responses()) {
            final URI to = Links.location(r);
            if (to == null || to.getPort() < 0 || !c.site().isOwnHost(Hosts.of(to)) || to.getPort() == c.site().http().base().getPort()
                    || to.getPort() == (Text.lower(to.getScheme()).equals("https") ? 443 : 80)) {
                continue;
            }
            c.find("web.redirect-port", Severity.LOW, "A redirect names the port of the server behind Tor", r.url(), String.valueOf(to.getPort()),
                    "Visitors cannot follow it, and it tells how the server is set up.  nginx: port_in_redirect off, or absolute_redirect"
                            + " off; Apache: UseCanonicalPhysicalPort Off, and a ServerName without the port.");
        }
    }
}
