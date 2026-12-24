package org.mhatta.hokorobi;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/** A web site as far as it has been read. */
public final class Site {
    private final HttpClient http;
    private final Set<String> ownHosts;
    private final List<Response> responses = new ArrayList<>();
    private final List<Link> links = new ArrayList<>();

    public Site(HttpClient http, Set<String> ownHosts) {
        this.http = http;
        this.ownHosts = Set.copyOf(ownHosts);
    }

    public HttpClient http() {
        return http;
    }

    /** Every answer so far, those to probes included. */
    public List<Response> responses() {
        return Collections.unmodifiableList(responses);
    }

    public List<Link> links() {
        return Collections.unmodifiableList(links);
    }

    public void add(Response r) {
        responses.add(r);
    }

    public void add(Link l) {
        links.add(l);
    }

    /** Whether the name is the target's own. */
    public boolean isOwnHost(String host) {
        if (host == null) {
            return false;
        }
        final String h = Text.lower(host);
        for (String own : ownHosts) {
            if (h.equals(own) || h.endsWith("." + own)) {
                return true;
            }
        }
        return false;
    }

    /** Whether the address is on the clearnet: a web address that is neither ours nor in Tor or I2P. */
    public boolean isClearnet(URI u) {
        final String scheme = u.getScheme();
        final String host = u.getHost();
        if (host == null || scheme == null || !(Text.lower(scheme).equals("http") || Text.lower(scheme).equals("https"))) {
            return false;
        }
        return !isOwnHost(host) && isClearnetHost(host);
    }

    public static boolean isClearnetHost(String host) {
        final String h = Text.lower(host);
        return !h.endsWith(".onion") && !h.endsWith(".i2p") && !h.equals("localhost") && !h.endsWith(".localhost")
                && !h.endsWith(".invalid");
    }
}
