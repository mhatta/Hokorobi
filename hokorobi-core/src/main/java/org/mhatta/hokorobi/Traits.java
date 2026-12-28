package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.check.Certificate;
import org.mhatta.hokorobi.check.Clearnet;
import org.mhatta.hokorobi.check.Clock;
import org.mhatta.hokorobi.check.Contacts;
import org.mhatta.hokorobi.check.Paths;
import org.mhatta.hokorobi.check.SshHostKey;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;
import org.mhatta.hokorobi.http.Watchdog;

/**
 * What one site shows that another one may show too.  {@link Comparison}
 * puts two of these side by side; they are kept in memory only.
 */
public final class Traits {
    enum Kind { CERTIFICATE, CERTIFICATE_KEY, SSH_KEY, FAVICON, FILE, FILE_WITH_TIME, TEXT, TITLE, CONTACT, ANALYTICS, HEADER }

    /** Where each value was seen first.  The values are not for the report. */
    private final Map<Kind, Map<String, String>> values = new LinkedHashMap<>();
    /** The front page of each web server. */
    final Map<HttpClient, Response> fronts = new LinkedHashMap<>();
    /** Errors and redirects too. */
    final List<Response> answers = new ArrayList<>();
    final Transport transport;
    Clock.Offset offset;

    private static final int MIN_FILE = 64;
    private static final int MAX_TEXTS = 20_000;
    /* Latin letters, or half as many kanji */
    private static final int MIN_TEXT = 60;
    private static final Pattern USUAL_TITLE = Pattern.compile("(?i)|index of .*|\\d{3}\\b.*|home|welcome.*|untitled.*|document|error.*|(?:page )?not found.*|just a moment.*"
            + "|(?:apache2? .*|debian |ubuntu )default page.*|test page.*|login|sign in|ホーム|トップページ");
    /* Everyone sends these */
    private static final Pattern USUAL_HEADER = Pattern.compile("(?i)(?:accept|access-control|cache|content|cross-origin|if|sec|proxy|x-(?:frame|content-type|xss|robots|powered|cache|download|permitted|request|ua|dns|pingback|redirect|runtime|generator|aspnet|varnish))\\b.*"
            + "|age|alt-svc|connection|date|etag|expect-ct|expires|keep-alive|last-modified|link|location|nel|onion-location|origin-agent-cluster|p3p|permissions-policy|feature-policy"
            + "|pragma|referrer-policy|refresh|report-to|reporting-endpoints|retry-after|server|server-timing|set-cookie|strict-transport-security|status|timing-allow-origin"
            + "|trailer|transfer-encoding|upgrade|vary|via|warning|www-authenticate|cf-.*|sourcemap");

    Traits(Transport transport) {
        this.transport = transport;
    }

    String host() {
        return transport.host();
    }

    Map<String, String> of(Kind k) {
        return values.getOrDefault(k, Map.of());
    }

    void add(Kind k, String value, String where) {
        final Map<String, String> m = values.computeIfAbsent(k, x -> new LinkedHashMap<>());
        if (m.size() < MAX_TEXTS) {
            m.putIfAbsent(value, where);
        }
    }

    static String hash(byte[] b) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /* What was read of one web server */
    void web(Context c) {
        final List<Response> all = c.site().responses();
        final Set<String> icons = new HashSet<>();
        for (Response r : c.pages()) {
            if (r.isHtml()) {
                for (Element e : Jsoup.parse(r.text()).select("link[rel~=(?i)icon][href]")) {
                    try {
                        final URI u = Links.resolve(r.url(), e.attr("href"));
                        if (u != null && c.site().isOwnHost(Hosts.of(u))) {
                            icons.add(u.toString());
                        }
                    } catch (java.net.URISyntaxException x) {
                        // no address
                    }
                }
            }
        }
        final URI usual = c.site().http().base().resolve("/favicon.ico");
        if (icons.add(usual.toString()) && all.stream().noneMatch(r -> r.url().equals(usual))) {
            c.probe("/favicon.ico", Crawler.MAX_IMAGE);
        }
        for (Response r : all) {
            if (r.url().getRawPath().equals("/") && r.url().getRawQuery() == null) {
                fronts.putIfAbsent(c.site().http(), r);
            }
            for (Map.Entry<String, String> h : r.headers()) {
                if (!USUAL_HEADER.matcher(h.getKey()).matches()) {
                    add(Kind.HEADER, Text.lower(h.getKey()), r.url().toString());
                }
            }
        }
        int common = 0;
        answers.addAll(all);
        for (Response r : c.pages()) {
            final String where = r.url().toString();
            for (Contacts.Item i : Contacts.of(r)) {
                add(Kind.CONTACT, i.kind() + "\n" + i.value(), where);
            }
            if (r.isText()) {
                Clearnet.analytics(r).forEach(a -> add(Kind.ANALYTICS, a, where));
            }
            if (r.isHtml()) {
                page(r, where);
            } else if (r.body().length >= MIN_FILE) {
                final String h = hash(r.body());
                if (icons.contains(where)) {
                    add(Kind.FAVICON, h, where);
                } else if (Paths.isCommon(r.url().getRawPath())) {
                    common++;
                } else {
                    add(Kind.FILE, h, where);
                    final String time = r.header("Last-Modified");
                    if (time != null || r.header("ETag") != null) {
                        add(Kind.FILE_WITH_TIME, h + "\n" + (time != null ? time : r.header("ETag")), where);
                    }
                }
            }
        }
        if (common > 0) {
            c.report().notChecked(common + " file(s) of " + c.site().http().base() + " that many sites have, such as libraries, are not compared");
        }
        final Clock.Offset o = Clock.offset(all);
        offset = o != null && (offset == null || o.to() - o.from() < offset.to() - offset.from()) ? o : offset;
    }

    private void page(Response r, String where) {
        final Document d = Jsoup.parse(r.text());
        final String title = d.title().strip();
        if (!USUAL_TITLE.matcher(title).matches()) {
            add(Kind.TITLE, title, where);
        }
        final List<Element> blocks = d.select("p, li, td, dd, blockquote, h1, h2, h3, pre");
        // Of a list in a list, the innermost
        final Set<Element> outer = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        for (Element e : blocks) {
            for (Element p = e.parent(); p != null && outer.add(p); p = p.parent()) {
                // up to one whose own parents are known
            }
        }
        for (Element e : blocks) {
            if (outer.contains(e)) {
                continue;
            }
            final String t = e.text().strip();
            if (t.codePoints().map(c -> c > 0x2E80 ? 2 : 1).sum() >= MIN_TEXT) {
                add(Kind.TEXT, hash(t.getBytes(java.nio.charset.StandardCharsets.UTF_8)), where);
            }
        }
    }

    void certificate(Context c, int port) {
        final X509Certificate x = Certificate.read(c, port);
        if (x != null) {
            final String where = host() + " port " + port;
            try {
                add(Kind.CERTIFICATE, hash(x.getEncoded()), where);
            } catch (CertificateEncodingException e) {
                // its key is enough
            }
            add(Kind.CERTIFICATE_KEY, hash(x.getPublicKey().getEncoded()), where);
        }
    }

    /** @return whether something answered at the port */
    @SuppressWarnings("try") // the watchdog only has to be there
    boolean ssh(Context c, int port) {
        final int timeout = c.options().timeoutMillis();
        boolean open = false;
        String failure = null;
        final Set<String> found = new LinkedHashSet<>();
        for (String kind : SshHostKey.KINDS) {
            try (Socket s = transport.connect(port, Transport.Channel.PORTS, timeout); Watchdog ignored = new Watchdog(s, 2L * timeout)) {
                open = true;
                final String k = SshHostKey.read(s, kind, timeout);
                if (k != null) {
                    found.add(k);
                }
            } catch (Transport.ConnectFailure e) {
                if (!open && e.kind() != Transport.ConnectFailure.Kind.UNREACHABLE) {
                    return false;
                }
                failure = e.getMessage();
                if (!open) {
                    open = true; // for all that is known
                    break;
                }
            } catch (IOException e) {
                failure = e.getMessage();
                if (found.isEmpty() && kind.equals(SshHostKey.KINDS.get(0)) && "the server does not speak SSH".equals(failure)) {
                    break;
                }
            }
        }
        found.forEach(k -> add(Kind.SSH_KEY, k, host() + " port " + port));
        if (failure != null) {
            c.report().failed("SSH host keys at port " + port + " of " + host() + ": " + failure);
        }
        return open;
    }
}
