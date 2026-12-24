package org.mhatta.hokorobi;

import java.io.IOException;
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

    /** The target's web server: port 80, or 443 if there is no 80. */
    public HttpClient findWeb() throws IOException {
        try {
            transport.connect(80, Transport.Channel.WEB, options.timeoutMillis()).close();
            return new HttpClient(transport, 80, false, null, options.timeoutMillis());
        } catch (Transport.ConnectFailure e) {
            if (e.kind() == Transport.ConnectFailure.Kind.UNREACHABLE) {
                throw e;
            }
        }
        transport.connect(443, Transport.Channel.WEB, options.timeoutMillis()).close();
        return new HttpClient(transport, 443, true, null, options.timeoutMillis());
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
