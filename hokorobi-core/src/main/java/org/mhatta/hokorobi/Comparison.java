package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.mhatta.hokorobi.Traits.Kind;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/**
 * What two sites of one operator have in common, and others could find them
 * by.  Both have been read already; only the first is asked once more, for
 * the second under its name.
 */
public final class Comparison {
    private static final long NOT_OFF_MILLIS = 2_000;

    /* Of version 3: the last letter stands for the version */
    private static final Pattern ONION = Pattern.compile("(?:[a-z0-9_-]{1,63}\\.){0,5}[a-z2-7]{55}d\\.onion");

    private final Traits one;
    private final Traits other;
    private final Report report;

    private Comparison(Traits one, Traits other, Report report) {
        this.one = one;
        this.other = other;
        this.report = report;
    }

    public static void run(Traits one, Traits other, Report report) {
        new Comparison(one, other, report).run();
    }

    private void run() {
        same(Kind.CERTIFICATE, "same.certificate", Severity.HIGH, "Both sites show the same certificate",
                "Give the onion service a certificate of its own, with a key of its own.  Search engines for servers list the address of"
                        + " every machine that shows a certificate.");
        if (common(Kind.CERTIFICATE).isEmpty()) {
            same(Kind.CERTIFICATE_KEY, "same.certificate", Severity.HIGH, "The certificates of both sites have the same key",
                    "Make a new key for the onion service: search engines for servers find certificates by their key as well.");
        }
        same(Kind.SSH_KEY, "same.ssh-host-key", Severity.HIGH, "Both sites show the same SSH host key",
                "Take SSH off the onion service, or run a second sshd for it with host keys of its own.  Search engines for servers list the"
                        + " address of every machine that shows a key.");
        same(Kind.ANALYTICS, "same.analytics-id", Severity.HIGH, "Both sites have the same analytics or advertising ID",
                "Remove it from the onion service.");
        same(Kind.FAVICON, "same.favicon", Severity.MEDIUM, "Both sites have the same icon",
                "Use another icon on the onion service, or none.  Search engines for servers find sites by their icon.  If it is the one"
                        + " that comes with the software, many others have it too.");
        contacts();
        same(Kind.FILE_WITH_TIME, "same.file-time", Severity.MEDIUM, "Both sites have the same file with the same time",
                "Set new times when you publish (touch), and turn ETag and Last-Modified off if you can.  Files that thousands of sites"
                        + " have in common tell nothing; the time that yours were made does.");
        final Set<String> withTime = new TreeSet<>();
        common(Kind.FILE_WITH_TIME).forEach(v -> withTime.add(v.split("\n")[0]));
        for (String v : common(Kind.FILE)) {
            if (!withTime.contains(v)) {
                add("same.file", Severity.LOW, "Both sites have the same file", places(Kind.FILE, v), "",
                        "Fine for a file that many sites have, such as a library.  Search engines for images find others by their looks.");
            }
        }
        texts();
        same(Kind.TITLE, "same.title", Severity.LOW, "Pages of both sites have the same title", "Search engines find sites by their titles.  Use others.");
        same(Kind.HEADER, "same.header", Severity.LOW, "Both sites send a header that few others do",
                "Remove it on the onion service (Apache: Header unset; nginx: proxy_hide_header).");
        clock();
        names(one, other);
        names(other, one);
        onionLocation(one, other);
        onionLocation(other, one);
        hosts(one, other);
        hosts(other, one);
    }

    private List<String> common(Kind k) {
        return one.of(k).keySet().stream().filter(other.of(k)::containsKey).toList();
    }

    private String places(Kind k, String value) {
        return one.of(k).get(value) + " and " + other.of(k).get(value);
    }

    private void add(String id, Severity severity, String title, String where, String evidence, String advice) {
        report.add(new Finding(id, severity, title, where, evidence, advice));
    }

    private void same(Kind k, String id, Severity severity, String title, String advice) {
        for (String v : common(k)) {
            // Titles and headers are there for everyone to see, and tell what to change
            final boolean show = k == Kind.TITLE || k == Kind.HEADER || k == Kind.ANALYTICS;
            add(id, severity, title, places(k, v), show ? v : "", advice);
        }
    }

    private void contacts() {
        for (String v : common(Kind.CONTACT)) {
            final String kind = v.substring(0, v.indexOf('\n'));
            add("same.contact", Severity.MEDIUM, "Both sites have the same " + switch (kind) {
                case "mail" -> "mail address";
                case "pgp" -> "PGP key";
                default -> kind + " address";
            }, places(Kind.CONTACT, v), "", "Use one for the onion service alone: whoever searches for it finds both.");
        }
    }

    private void texts() {
        final List<String> l = common(Kind.TEXT);
        if (!l.isEmpty()) {
            add("same.text", Severity.MEDIUM, "Both sites have passages in common, word for word", places(Kind.TEXT, l.get(0)),
                    l.size() == 1 ? "one passage" : l.size() < 10 ? "some passages" : "many passages",
                    "Write them anew: a search engine finds a sentence by its words.  And the way someone writes can be recognized even so.");
        }
    }

    private void clock() {
        if (one.offset == null || other.offset == null) {
            return;
        }
        final boolean off = one.offset.from() > NOT_OFF_MILLIS && other.offset.from() > NOT_OFF_MILLIS
                || one.offset.to() < -NOT_OFF_MILLIS && other.offset.to() < -NOT_OFF_MILLIS;
        if (off && one.offset.from() <= other.offset.to() && other.offset.from() <= one.offset.to()) {
            add("same.clock", Severity.LOW, "The clocks of both servers are wrong by the same time", one.host() + " and " + other.host(), "",
                    "Let the servers set their clocks by themselves (chrony, systemd-timesyncd).  If this machine's own clock is wrong, this"
                            + " says nothing.");
        }
    }

    /* Whether the pages of one site name the other */
    private void names(Traits from, Traits to) {
        final String host = to.host();
        if (Hosts.isLoopback(host)) {
            return;
        }
        // Not as the end of another name, nor as the beginning
        final Pattern name = Pattern.compile("(?i)(?<![\\w-])" + Pattern.quote(host) + "(?![\\w-]|\\.\\w)");
        for (Response r : from.answers) {
            final StringBuilder headers = new StringBuilder();
            r.headers().forEach(h -> headers.append(h.getValue()).append('\n'));
            final boolean header = name.matcher(headers).find();
            if (header || r.isText() && name.matcher(r.text()).find()) {
                add("same.link", Severity.MEDIUM, "One site names the other", r.url().toString(), header ? "in a header" : "in the page",
                        "If everyone may know that the two belong together, this is fine, and so is the rest of this report.  If not, remove it.");
            }
        }
    }

    /*
     * Where a clearnet site sends the visitors of Tor Browser.  That it names
     * the onion service lowers nothing else in the report: on the way through
     * an exit relay, whose answer is not checked, the header may be a forgery.
     */
    private void onionLocation(Traits from, Traits to) {
        final String onion = Text.lower(to.host());
        if (!onion.endsWith(".onion") || Text.lower(from.host()).endsWith(".onion")) {
            return;
        }
        String right = null;
        boolean secure = Hosts.isLoopback(from.host()); // a copy on this machine need not have HTTPS
        for (Response r : from.answers) {
            for (String value : onionLocations(r)) {
                final URI u;
                try {
                    u = Links.resolve(r.url(), value);
                } catch (URISyntaxException e) {
                    notAnOnion(r, value);
                    continue;
                }
                final String host = u == null || Hosts.of(u) == null || !Text.lower(u.getScheme()).startsWith("http") ? "" : Text.lower(Hosts.of(u));
                if (host.equals(onion) || host.endsWith("." + onion) || onion.endsWith("." + host) && ONION.matcher(host).matches()) {
                    right = right == null ? r.url().toString() : right;
                    secure |= "https".equalsIgnoreCase(r.url().getScheme());
                } else if (ONION.matcher(host).matches()) {
                    add("onion-location.other", Severity.MEDIUM, "The clearnet site sends visitors of Tor Browser to another onion address",
                            r.url().toString(), host, "If it is an old address of yours, or a second one, correct the Onion-Location or leave it."
                                    + "  If you do not know it, someone may have changed the site to lead visitors to a copy of yours.");
                } else {
                    notAnOnion(r, value);
                }
            }
        }
        if (right != null) {
            add("onion-location.announced", Severity.INFO, "The clearnet site announces the onion service", right, "",
                    "Nothing, if you mean it: then everyone may know that the two belong together, and what they have in common tells nothing new."
                            + "  Else remove the Onion-Location.");
            if (!secure) {
                add("onion-location.no-https", Severity.LOW, "The Onion-Location was seen without HTTPS only", right, "",
                        "Send it over HTTPS: Tor Browser passes over the others, and on the way someone could write another address into it.");
            }
        }
    }

    private void notAnOnion(Response r, String value) {
        add("onion-location.invalid", Severity.LOW, "The Onion-Location of the clearnet site is not the address of an onion service",
                r.url().toString(), value, "Give the whole address: http://, 56 letters and digits, and .onion.  Those with 16 are of version 2, which is gone.");
    }

    private static List<String> onionLocations(Response r) {
        final List<String> l = new ArrayList<>();
        r.headers("Onion-Location").forEach(v -> l.add(Links.header(v).strip()));
        if (r.isHtml()) {
            Jsoup.parse(r.words()).select("meta[http-equiv~=(?i)^onion-location$][content]").forEach(e -> l.add(e.attr("content").strip()));
        }
        return l;
    }

    /*
     * Whether a site shows the other one when asked for it by name.  Not asked
     * of a clearnet site: the exit relay could read the name.
     */
    private void hosts(Traits asked, Traits wanted) {
        final String host = wanted.host();
        if (Site.isClearnetHost(asked.host()) || Hosts.isLoopback(host)) {
            return;
        }
        for (Map.Entry<HttpClient, Response> e : asked.fronts.entrySet()) {
            final Response r;
            try {
                r = e.getKey().get("/", Crawler.MAX_TEXT, host);
            } catch (java.io.EOFException x) {
                continue; // it hangs up on names that it does not know
            } catch (LimitedTransport.TimeUp x) {
                report.failed("whether one site shows the other: the time was up");
                return;
            } catch (IOException x) {
                report.failed("whether " + e.getKey().base() + " shows the other site: " + x.getMessage());
                continue;
            }
            if (like(r, e.getValue())) {
                continue; // its own page, whatever the name
            }
            final boolean leads = r.isRedirect() && Links.location(r) != null && host.equalsIgnoreCase(Hosts.of(Links.location(r)));
            if (leads || wanted.fronts.values().stream().anyMatch(w -> w.status() == 200 && like(r, w))) {
                add("same.host", Severity.HIGH, "The server of one site shows the other to whoever asks for its name", e.getKey().base().toString(),
                        "with the Host header of the other",
                        "Whoever suspects that the two belong together can make sure.  Let the server behind the onion service serve that site"
                                + " only, best on a machine of its own.");
            }
        }
    }

    private static boolean like(Response a, Response b) {
        if (a.status() != b.status()) {
            return false;
        }
        if (a.isRedirect() || b.isRedirect()) {
            return java.util.Objects.equals(a.header("Location"), b.header("Location"));
        }
        if (java.util.Arrays.equals(a.body(), b.body())) {
            return true;
        }
        final String t = a.isHtml() && b.isHtml() ? Jsoup.parse(a.text()).title() : "";
        return !t.isBlank() && t.equals(Jsoup.parse(b.text()).title());
    }
}
