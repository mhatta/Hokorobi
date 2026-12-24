package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.function.Consumer;

import org.mhatta.hokorobi.check.Addresses;
import org.mhatta.hokorobi.check.Certificate;
import org.mhatta.hokorobi.check.Check;
import org.mhatta.hokorobi.check.Clearnet;
import org.mhatta.hokorobi.check.DirectoryListings;
import org.mhatta.hokorobi.check.ErrorPages;
import org.mhatta.hokorobi.check.ExposedFiles;
import org.mhatta.hokorobi.check.Images;
import org.mhatta.hokorobi.check.OtherSites;
import org.mhatta.hokorobi.check.Ports;
import org.mhatta.hokorobi.check.Secrets;
import org.mhatta.hokorobi.check.ServerStatus;
import org.mhatta.hokorobi.check.Software;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/** Runs the checks on one target. */
public final class Scanner {
    /* Those that ask for something first: the others look at all the answers */
    private static final List<Check> WEB_CHECKS = List.of(new ExposedFiles(), new ServerStatus(), new OtherSites(),
            new DirectoryListings(), new ErrorPages(), new Clearnet(), new Addresses(), new Software(), new Secrets(),
            new Images());

    private final Transport transport;
    private final Options options;
    private final Consumer<String> progress;

    public Scanner(Transport transport, Options options, Consumer<String> progress) {
        this.transport = transport;
        this.options = options;
        this.progress = progress;
    }

    /**
     * The target's web server: port 80, or 443 if there is no 80 or if all
     * that 80 does is to send visitors there.
     */
    public HttpClient findWeb() throws IOException {
        try {
            final HttpClient http = new HttpClient(transport, 80, false, null, options.timeoutMillis());
            transport.connect(80, Transport.Channel.WEB, options.timeoutMillis()).close();
            if (!sendsToHttps(http)) {
                return http;
            }
        } catch (Transport.ConnectFailure e) {
            if (e.kind() == Transport.ConnectFailure.Kind.UNREACHABLE) {
                throw e;
            }
        }
        transport.connect(443, Transport.Channel.WEB, options.timeoutMillis()).close();
        return new HttpClient(transport, 443, true, null, options.timeoutMillis());
    }

    private boolean sendsToHttps(HttpClient http) {
        try {
            final Response r = http.get("/", 1024);
            if (!r.isRedirect()) {
                return false;
            }
            final URI to = r.url().resolve(r.header("Location"));
            return "https".equalsIgnoreCase(to.getScheme()) && transport.host().equalsIgnoreCase(to.getHost())
                    && (to.getPort() == -1 || to.getPort() == 443);
        } catch (IOException | IllegalArgumentException e) {
            return false; // the scan of port 80 will tell
        }
    }

    /**
     * @throws IOException if the site could not be read at all: that is no clean bill
     */
    public void scan(HttpClient http, Report report) throws IOException {
        final String name = http.base().getHost() != null ? http.base().getHost() : transport.host();
        final Site site = new Site(http, new HashSet<>(List.of(Text.lower(name), Text.lower(transport.host()))));
        final Context c = new Context(transport, site, options, report);

        progress.accept("reading the site");
        new Crawler(site, options, report).crawl();
        for (Check check : WEB_CHECKS) {
            progress.accept("checking: " + check.getClass().getSimpleName());
            check.run(c);
        }
        if (transport.hasPorts()) {
            if (http.isTls() || isOpen(443, report)) {
                progress.accept("checking: Certificate");
                Certificate.check(c, 443);
            }
            progress.accept("checking: Ports (" + options.ports().size() + ")");
            new Ports().run(c);
        }
    }

    private boolean isOpen(int port, Report report) {
        try {
            transport.connect(port, Transport.Channel.PORTS, options.timeoutMillis()).close();
            return true;
        } catch (Transport.ConnectFailure e) {
            if (e.kind() == Transport.ConnectFailure.Kind.UNREACHABLE) {
                report.notChecked("port " + port + ": " + e.getMessage());
            }
            return false;
        } catch (IOException e) {
            report.notChecked("port " + port + ": " + e.getMessage());
            return false;
        }
    }
}
