package org.mhatta.hokorobi.check;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/**
 * Status pages of the web server.  Apache serves /server-status to "local"
 * clients, and to Apache every visitor of an onion service is local.
 */
public final class ServerStatus implements Check {
    private static final Pattern VERSION = Pattern.compile("Server Version: ([^<\\n]{1,1000})");
    private static final Pattern NGINX = Pattern.compile("^Active connections: \\d+");

    private static final String APACHE_ADVICE = "Turn the module off (a2dismod status info).  \"Require local\" does not"
            + " protect it: Tor connects from this machine, so every visitor counts as local.";

    @Override
    public void run(Context c) {
        final Response status = c.probe("/server-status");
        if (status != null && status.status() == 200 && status.text().contains("Apache Server Status")) {
            final Matcher m = VERSION.matcher(status.text());
            c.find("web.mod-status", Severity.HIGH, "Apache's status page is open to everyone", status.url(),
                    m.find() ? m.group(1) : "", APACHE_ADVICE + "  It lists the requests, client addresses and host"
                            + " names of every site on the server.");
        }
        final Response info = c.probe("/server-info");
        if (info != null && info.status() == 200 && info.text().contains("Apache Server Information")) {
            c.find("web.mod-status", Severity.HIGH, "Apache's configuration page is open to everyone", info.url(), "",
                    APACHE_ADVICE);
        }
        for (String p : List.of("/nginx_status", "/stub_status")) {
            final Response r = c.probe(p);
            if (r != null && r.status() == 200 && NGINX.matcher(r.text()).find()) {
                c.find("web.nginx-status", Severity.MEDIUM, "nginx's status page is open to everyone", r.url(), "",
                        "Serve it on another port than the onion service's.  \"allow 127.0.0.1\" does not protect it:"
                                + " Tor connects from this machine.  Its counters tell how busy the whole server is.");
            }
        }
    }
}
