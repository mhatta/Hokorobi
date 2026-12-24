package org.mhatta.hokorobi.tor;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceInfo;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.logging.Logger;

import org.mhatta.hokorobi.LoopbackTransport;
import org.mhatta.hokorobi.Ownership;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Scanner;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

/** The command {@code hokorobi}. */
public final class Main {
    private static final long BOOTSTRAP_MILLIS = 5 * 60 * 1000;

    /** No scan, and why. */
    static final class NoScanException extends Exception {
        private static final long serialVersionUID = 1L;

        NoScanException(String message) {
            super(message);
        }
    }

    private Main() {}

    public static void main(String[] args) {
        // The report goes to standard output, everything else to standard error
        final PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
        System.setOut(System.err);
        System.exit(run(args, out));
    }

    static int run(String[] args, PrintStream out) {
        try {
            final Arguments a = Arguments.parse(args, defaultDataDir());
            switch (a.command) {
                case HELP -> out.print(Arguments.USAGE);
                case VERSION -> out.println("hokorobi " + version() + ", Orchid " + Tor.getVersion());
                case TOKEN -> token(a, out);
                case SCAN -> {
                    final Report r = a.local != null ? scanLocal(a) : scanOnion(a);
                    out.print(a.json ? JsonReport.of(r) : TextReport.of(r));
                    return r.worst() != null && r.worst().compareTo(a.failOn) >= 0 ? 1 : 0;
                }
            }
            return 0;
        } catch (Arguments.UsageException e) {
            System.err.println("hokorobi: " + e.getMessage() + " (see hokorobi --help)");
        } catch (NoScanException | IOException e) {
            System.err.println("hokorobi: " + e.getMessage());
        } catch (InterruptedException e) {
            System.err.println("hokorobi: interrupted");
        }
        return 2;
    }

    /* From the manifest: there is none when the classes are not in a jar */
    private static String version() {
        final String v = Main.class.getPackage().getImplementationVersion();
        return v == null ? "(unknown version)" : v;
    }

    private static Path defaultDataDir() {
        final String xdg = System.getenv("XDG_DATA_HOME");
        final Path base = xdg != null && !xdg.isEmpty() ? Path.of(xdg)
                : Path.of(System.getProperty("user.home"), ".local", "share");
        return base.resolve("hokorobi");
    }

    private static Ownership ownership(Arguments a) throws IOException {
        return Ownership.load(a.dataDir.resolve("token-secret"));
    }

    private static void token(Arguments a, PrintStream out) throws IOException {
        if (a.onion == null) {
            throw new IOException("a server on this machine needs no token");
        }
        System.err.println("Put this line in a file that the site serves as");
        System.err.println("  http://" + a.onion + Ownership.PATH);
        System.err.println("and delete it after the scan.");
        out.println(ownership(a).code(a.onion));
    }

    private static Report scanLocal(Arguments a) throws IOException {
        final URI u = a.local;
        final boolean tls = u.getScheme().equals("https");
        final int port = u.getPort() > 0 ? u.getPort() : tls ? 443 : 80;
        final LoopbackTransport t = new LoopbackTransport(u.getHost());
        final Report r = new Report(a.hostHeader == null ? u.toString() : u + " as " + a.hostHeader);
        r.notChecked("ports, and what Tor tells about the service: scan the onion address for those");
        new Scanner(t, a.options, Main::progress).scan(
                new HttpClient(t, port, tls, a.hostHeader, a.options.timeoutMillis()), r);
        return r;
    }

    private static Report scanOnion(Arguments a) throws NoScanException, IOException, InterruptedException {
        Logger.setHandler(new StderrLog(a.verbose));
        final Path state = a.dataDir.resolve("tor");
        Files.createDirectories(state);
        final TorClient tor = new TorClient();
        try {
            tor.getConfig().setDataDirectory(state.toFile());
            if (a.clientAuthKey != null) {
                tor.getConfig().addOnionClientAuth(OrchidTransport.service(a.onion), a.clientAuthKey);
            }
            progress("connecting to Tor");
            tor.start();
            tor.waitUntilReady(BOOTSTRAP_MILLIS);
            return scanOnion(tor, a, ownership(a));
        } catch (TimeoutException e) {
            throw new NoScanException("Tor did not connect in time (" + tor.getBootstrapPercent() + "%)");
        } finally {
            tor.close();
        }
    }

    /** With a Tor client that is ready. */
    static Report scanOnion(TorClient tor, Arguments a, Ownership ownership)
            throws NoScanException, IOException, InterruptedException {
        final OnionServiceInfo info;
        progress("reading the service's descriptor");
        try {
            info = tor.getOnionServiceInfo(OrchidTransport.service(a.onion), 2L * a.options.timeoutMillis());
        } catch (OnionServiceConnectException e) {
            throw new NoScanException(OrchidTransport.explain(e.getStage()));
        } catch (OpenFailedException e) {
            throw new NoScanException("the service's descriptor could not be read: " + e.getMessage());
        } catch (TimeoutException e) {
            throw new NoScanException("the service's descriptor could not be read in time");
        }

        final OrchidTransport t = new OrchidTransport(tor, a.onion);
        final Scanner scanner = new Scanner(t, a.options, Main::progress);
        final HttpClient http;
        progress("looking for the web server");
        try {
            http = scanner.findWeb();
        } catch (IOException e) {
            throw new NoScanException("there is no web server to scan: " + e.getMessage());
        }
        final Report r = new Report(a.onion);
        if (a.withoutToken) {
            progress("scanning without a token: only for a service you run, or whose operator agreed");
            r.notChecked("who runs the service: scanned without a token");
        } else if (!ownership.isProven(http, a.onion)) {
            throw new NoScanException("the site has no valid token at " + Ownership.PATH
                    + ": run \"hokorobi token " + a.onion + "\" first");
        }
        DescriptorCheck.check(info, a.onion, r);
        scanner.scan(http, r);
        return r;
    }

    private static void progress(String s) {
        System.err.println("hokorobi: " + s);
    }
}
