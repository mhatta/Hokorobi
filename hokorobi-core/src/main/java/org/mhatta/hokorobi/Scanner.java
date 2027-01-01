package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

import org.mhatta.hokorobi.check.Addresses;
import org.mhatta.hokorobi.check.AdminPages;
import org.mhatta.hokorobi.check.Applications;
import org.mhatta.hokorobi.check.Certificate;
import org.mhatta.hokorobi.check.Check;
import org.mhatta.hokorobi.check.Clearnet;
import org.mhatta.hokorobi.check.Clock;
import org.mhatta.hokorobi.check.Contacts;
import org.mhatta.hokorobi.check.Cookies;
import org.mhatta.hokorobi.check.DirectoryListings;
import org.mhatta.hokorobi.check.ErrorPages;
import org.mhatta.hokorobi.check.ExposedFiles;
import org.mhatta.hokorobi.check.Metadata;
import org.mhatta.hokorobi.check.OtherSites;
import org.mhatta.hokorobi.check.Paths;
import org.mhatta.hokorobi.check.Ports;
import org.mhatta.hokorobi.check.Redirects;
import org.mhatta.hokorobi.check.Scripts;
import org.mhatta.hokorobi.check.Secrets;
import org.mhatta.hokorobi.check.ServerStatus;
import org.mhatta.hokorobi.check.Software;
import org.mhatta.hokorobi.check.WellKnown;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;
import org.mhatta.hokorobi.http.Tls;
import org.mhatta.hokorobi.http.Watchdog;

/** Runs the checks on one target. */
public final class Scanner {
    /* Those that ask for something first: the others look at all the answers */
    private static final List<Check> WEB_CHECKS = List.of(new ExposedFiles(), new ServerStatus(), new AdminPages(),
            new WellKnown(), new Applications(), new OtherSites(),
            new DirectoryListings(), new ErrorPages(), new Paths(), new Redirects(), new Clearnet(), new Scripts(), new Cookies(), new Addresses(),
            new Software(), new Contacts(), new Secrets(), new Metadata(), new Clock());

    private final Transport transport;
    private final Options options;
    private final Consumer<String> progress;
    /* Port 80, if all that its root does is to send visitors to 443 */
    private HttpClient forwarding;

    /** The time that the scan may take starts here. */
    public Scanner(Transport transport, Options options, Consumer<String> progress) {
        this(transport, options, progress, options.maxMinutes() * 60_000L);
    }

    Scanner(Transport transport, Options options, Consumer<String> progress, long maxMillis) {
        this.transport = new LimitedTransport(transport, maxMillis);
        this.options = options;
        this.progress = progress;
    }

    /**
     * A web server of the target.
     *
     * @param host the name for the Host header, or null for the target's own
     */
    public HttpClient web(int port, boolean tls, String host) {
        return new HttpClient(transport, port, tls, host, options.timeoutMillis());
    }

    /**
     * The target's web servers: ports 80 and 443.  Empty if there is none.
     *
     * @throws IOException if the target could not be reached
     */
    public List<HttpClient> findWebs(Report report) throws IOException {
        final List<HttpClient> webs = new ArrayList<>();
        final HttpClient https = web(443, true, null);
        final boolean open = isOpen(80, report);
        boolean secure;
        try {
            secure = transport.answersAtEveryPort() ? isHttps(report) : isOpen(443, report);
        } catch (IOException e) {
            if (!open) {
                throw e;
            }
            report.failed("port 443: " + e.getMessage());
            secure = false;
        }
        if (open) {
            final HttpClient http = web(80, false, null);
            webs.add(http);
            // It may still show a status page, or another site to another Host header
            forwarding = secure && sendsToHttps(http) ? http : null;
        }
        if (secure) {
            webs.add(https);
        }
        return webs;
    }

    /* Where every port may answer, only an answer in TLS tells.  Asked once: a web server without TLS may well wait for more */
    @SuppressWarnings("try") // the watchdog only has to be there
    private boolean isHttps(Report report) throws IOException {
        final int timeout = options.timeoutMillis();
        try (Socket raw = transport.connect(443, Transport.Channel.WEB, timeout); Watchdog ignored = new Watchdog(raw, timeout);
                Socket s = Tls.wrap(raw, transport.host(), 443, timeout)) {
            return true;
        } catch (LimitedTransport.TimeUp e) {
            throw new IOException(tooLong(), e);
        } catch (IOException e) {
            if (e instanceof Transport.ConnectFailure f && f.kind() == Transport.ConnectFailure.Kind.UNREACHABLE) {
                throw e; // nothing is known of the port
            }
            report.notChecked("port 443: no HTTPS server answers there, which is usual");
            return false;
        }
    }

    private boolean isOpen(int port, Report report) throws IOException {
        try {
            transport.connect(port, Transport.Channel.WEB, options.timeoutMillis()).close();
            return true;
        } catch (Transport.ConnectFailure e) {
            switch (e.kind()) {
                case CLOSED -> { }
                case SERVER_DOWN -> Ports.serverDown(report, port);
                default -> throw e;
            }
            return false;
        } catch (LimitedTransport.TimeUp e) {
            throw new IOException(tooLong(), e);
        }
    }

    private String tooLong() {
        return "the scan took longer than " + options.maxMinutes() + " minute(s)";
    }

    /**
     * Whether one of the web servers has the token.
     *
     * @throws IOException if none could be asked
     */
    public boolean isProven(List<HttpClient> webs, Ownership ownership) throws IOException {
        IOException last = null;
        // On the way to a clearnet site, others can read what is not encrypted
        final boolean secureOnly = Site.isClearnetHost(transport.host()) && webs.stream().anyMatch(HttpClient::isTls);
        for (HttpClient http : webs) {
            if (secureOnly && !http.isTls()) {
                continue;
            }
            try {
                if (ownership.isProven(http, transport.host())) {
                    return true;
                }
            } catch (LimitedTransport.TimeUp e) {
                throw new IOException(tooLong(), e);
            } catch (IOException e) {
                last = e;
            }
        }
        if (last != null) {
            throw new IOException("the token could not be read: " + last.getMessage(), last);
        }
        return false;
    }

    private boolean sendsToHttps(HttpClient http) {
        try {
            final Response r = http.get("/", 1024);
            if (!r.isRedirect()) {
                return false;
            }
            final URI to = Links.location(r);
            return to != null && "https".equalsIgnoreCase(to.getScheme()) && transport.host().equalsIgnoreCase(to.getHost())
                    && (to.getPort() == -1 || to.getPort() == 443);
        } catch (IOException e) {
            return false; // the scan of port 80 will tell
        }
    }

    /**
     * @param webs the web servers to scan; may be empty if the target has other ports
     * @throws IOException if none of them could be read at all: that is no clean bill
     */
    public void scan(List<HttpClient> webs, Report report) throws IOException {
        boolean read = false;
        try {
            IOException last = null;
            for (HttpClient http : webs) {
                final Context c = context(http, report);
                try {
                    scanWeb(c);
                    read = true;
                } catch (LimitedTransport.TimeUp e) {
                    read |= !c.site().responses().isEmpty();
                    throw e;
                } catch (IOException e) {
                    report.failed(http.base() + ": " + e.getMessage());
                    last = e;
                }
            }
            if (last != null && !read) {
                throw last;
            }
            if (transport.hasPorts() || transport.answersAtEveryPort()) {
                final Context c = context(webs.isEmpty() ? web(80, false, null) : webs.get(0), report);
                if (webs.stream().anyMatch(HttpClient::isTls)) {
                    progress.accept("checking: Certificate");
                    Certificate.check(c, 443);
                }
                if (!transport.hasPorts()) {
                    report.notChecked("other ports: a tunnel to a site usually answers at all of them with the site itself");
                    return;
                }
                progress.accept("checking: Ports (" + options.ports().size() + ")");
                new Ports().run(c);
            }
        } catch (LimitedTransport.TimeUp e) {
            if (!read && !webs.isEmpty()) {
                throw new IOException(tooLong(), e);
            }
            report.failed("the rest: " + tooLong());
        }
    }

    /**
     * One more check of each web server, which belongs to the network and comes after {@link #scan}.
     * It is within the scan's time, and what it cannot do takes nothing away from the report.
     */
    public void also(String what, List<HttpClient> webs, BiConsumer<HttpClient, Report> check, Report report) {
        for (HttpClient http : webs) {
            progress.accept("checking: " + what);
            try {
                check.accept(http, report);
            } catch (LimitedTransport.TimeUp e) {
                report.failed(what + ": " + tooLong());
                return;
            } catch (RuntimeException | StackOverflowError e) {
                bug(what + " of " + http.base(), e, report);
            }
        }
    }

    private static void bug(String what, Throwable e, Report report) {
        final StackTraceElement[] at = e.getStackTrace();
        report.failed(what + ": it failed, which is a bug (" + e.getClass().getSimpleName()
                + (at.length > 0 ? " at " + at[0].getFileName() + ":" + at[0].getLineNumber() : "") + ")");
    }

    /**
     * Reads a site for a {@link Comparison}, without the checks of a scan.
     *
     * @param sshPorts where to ask for SSH host keys
     * @throws IOException if there is nothing to compare
     */
    public Traits traits(List<HttpClient> webs, List<Integer> sshPorts, Report report) throws IOException {
        final Traits t = new Traits(transport);
        try {
            IOException last = null;
            for (HttpClient http : webs) {
                final Context c = context(http, report);
                progress.accept("reading " + http.base());
                try {
                    new Crawler(c.site(), options, report, http == forwarding).crawl();
                    t.web(c);
                } catch (IOException e) {
                    report.failed(http.base() + ": " + e.getMessage());
                    last = e;
                }
            }
            if (last != null && t.fronts.isEmpty()) {
                throw last;
            }
            if (t.fronts.values().stream().noneMatch(x -> x.status() == 200) && t.answers.stream().noneMatch(x -> x.status() == 200 && x.isHtml())) {
                noPage(t.fronts.values().iterator().next(), report);
            }
            if (transport.hasPorts()) {
                final Context c = context(webs.get(0), report);
                final boolean secure = webs.stream().anyMatch(HttpClient::isTls);
                if (secure) {
                    t.certificate(c, 443);
                }
                // An exit relay does not tell a closed port from one that it could not reach
                if (Site.isClearnetHost(transport.host()) && webs.size() < 2) {
                    if (secure) {
                        report.notChecked("port 80 of " + transport.host() + ": closed, or out of reach over Tor");
                    } else {
                        report.failed("port 443 of " + transport.host() + ", and with it the certificate: closed, or out of reach over Tor");
                    }
                }
                for (int port : sshPorts) {
                    progress.accept("asking for SSH host keys at port " + port);
                    if (!t.ssh(c, port)) {
                        report.notChecked("SSH host keys: port " + port + " of " + transport.host() + " is closed or could not be reached");
                    }
                }
            }
        } catch (LimitedTransport.TimeUp e) {
            if (t.answers.isEmpty()) {
                throw new IOException(tooLong(), e);
            }
            report.failed("the rest of " + transport.host() + ": " + tooLong());
        }
        return t;
    }

    /*
     * A service may well have no front page, and show its icon, certificate
     * and SSH host key all the same.  Another site's address is a mistake of
     * whoever gave this one.
     */
    private void noPage(Response front, Report report) throws IOException {
        final URI to = Links.location(front);
        final String host = to == null ? null : Hosts.of(to);
        if (host != null && !host.equalsIgnoreCase(transport.host())) {
            throw new IOException(front.url() + " leads to " + host + ": name that address");
        }
        report.failed("the pages of " + transport.host() + ": " + front.url() + (host != null ? " leads to " + to + ", which could not be read"
                : " answers with an error (" + front.status() + ")") + ", so that no page was read");
    }

    private Context context(HttpClient http, Report report) {
        final String name = Hosts.of(http.base()) != null ? Hosts.of(http.base()) : transport.host();
        return new Context(transport, new Site(http, new HashSet<>(List.of(Text.lower(name), Text.lower(transport.host())))),
                options, report);
    }

    private void scanWeb(Context c) throws IOException {
        LimitedTransport.TimeUp up = null;
        progress.accept("reading " + c.site().http().base());
        try {
            new Crawler(c.site(), options, c.report(), c.site().http() == forwarding).crawl();
        } catch (LimitedTransport.TimeUp e) {
            up = e;
        }
        for (Check check : WEB_CHECKS) {
            progress.accept("checking: " + check.getClass().getSimpleName());
            try {
                check.run(c);
            } catch (LimitedTransport.TimeUp e) {
                up = e; // those that ask for nothing can still look at what was read
            } catch (RuntimeException | StackOverflowError e) {
                // No site should be able to keep the others from being told what the other checks found
                bug("the check " + check.getClass().getSimpleName() + " of " + c.site().http().base(), e, c.report());
            }
        }
        if (up != null) {
            throw up;
        }
    }
}
