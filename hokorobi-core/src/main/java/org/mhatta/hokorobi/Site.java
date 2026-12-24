package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/** A web site as far as it has been read. */
public final class Site {
    private static final long MAX_BYTES = 64L * 1024 * 1024;
    private static final int MAX_LINKS = 50_000;
    private static final long MAX_LINK_CHARS = 8_000_000;

    private final HttpClient http;
    private final Set<String> ownHosts;
    private final List<Response> responses = new ArrayList<>();
    private final List<Link> links = new ArrayList<>();
    private long bytes;
    private long linkChars;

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

    /**
     * Reads a path and keeps the answer; null if there was none.  What could
     * not be read, and unless {@code beginning} what was cut, is reported.
     *
     * @param beginning whether the first {@code max} bytes are all that is wanted
     */
    public Response read(String path, int max, boolean beginning, Report report) {
        try {
            return keep(http.get(path, max), max, beginning, report);
        } catch (IOException e) {
            report.failed(http.base().resolve(path) + ": " + e.getMessage());
            return null;
        }
    }

    Response keep(Response r, int max, boolean beginning, Report report) {
        if (r.unreadable() != null) {
            report.failed(r.url() + ": sent compressed (" + r.unreadable() + "), and could not be read");
        } else if (r.broken()) {
            report.failed(r.url() + ": the connection broke; only the beginning was read");
        } else if (r.truncated() && !beginning) {
            report.notChecked(r.url() + ": only the first " + max / 1024 + " KB were read");
        }
        responses.add(r);
        bytes += r.body().length;
        return r;
    }

    /** Whether as much was kept as the memory should hold. */
    boolean isFull() {
        return bytes >= MAX_BYTES;
    }

    /** Returns false if there are too many already. */
    boolean add(Link l) {
        linkChars += l.to().toString().length();
        if (linkChars > MAX_LINK_CHARS || links.size() >= MAX_LINKS) {
            return false;
        }
        links.add(l);
        return true;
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
        final String host = Hosts.of(u);
        if (host == null || scheme == null || !(Text.lower(scheme).equals("http") || Text.lower(scheme).equals("https"))) {
            return false;
        }
        return !isOwnHost(host) && isClearnetHost(host);
    }

    public static boolean isClearnetHost(String host) {
        final String h = Text.lower(host);
        return !h.endsWith(".onion") && !h.endsWith(".i2p") && !Hosts.isLoopback(h)
                && !h.endsWith(".invalid");
    }
}
