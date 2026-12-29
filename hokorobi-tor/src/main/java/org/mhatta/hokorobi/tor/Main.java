package org.mhatta.hokorobi.tor;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceInfo;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.Tor;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.logging.Logger;

import org.mhatta.hokorobi.Comparison;
import org.mhatta.hokorobi.LoopbackTransport;
import org.mhatta.hokorobi.Network;
import org.mhatta.hokorobi.Ownership;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Scanner;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Traits;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.audit.Audit;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.i2p.SamTransport;
import org.mhatta.hokorobi.i2p.TunnelCheck;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

/** The command {@code hokorobi}. */
public final class Main {
    private static final long BOOTSTRAP_MILLIS = 5 * 60 * 1000;
    /* For a router to build tunnels for us */
    private static final int SESSION_MILLIS = 5 * 60 * 1000;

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
                case SCAN, AUDIT, COMPARE -> {
                    final Report r = a.audit != null ? audit(a) : a.other != null ? compare(a) : a.local != null ? scanLocal(a)
                            : a.i2p != null ? scanI2p(a, ownership(a)) : scanOnion(a);
                    out.print(a.json ? JsonReport.of(r, a.known) : TextReport.of(r, a.known));
                    out.flush();
                    if (a.save != null) {
                        try {
                            save(a.save, JsonReport.of(r, a.known));
                        } catch (IOException e) {
                            throw new IOException("the report could not be saved to " + a.save + " (" + e.getClass().getSimpleName() + ")", e);
                        }
                    }
                    return status(r, a);
                }
            }
            return 0;
        } catch (Arguments.UsageException e) {
            System.err.println("hokorobi: " + e.getMessage() + " (see hokorobi --help)");
        } catch (NoScanException | IOException e) {
            System.err.println("hokorobi: " + e.getMessage());
        } catch (InterruptedException e) {
            System.err.println("hokorobi: interrupted");
        } catch (RuntimeException | OutOfMemoryError | StackOverflowError e) {
            // 1, which Java would exit with, means that a scan found something
            System.err.println("hokorobi: failed, which is a bug: " + e);
            for (StackTraceElement s : e.getStackTrace()) {
                System.err.println("  at " + s);
            }
        }
        return 2;
    }

    static int status(Report r, Arguments a) {
        final Severity worst = a.known.worstNew(r);
        if (worst != null && worst.compareTo(a.failOn) >= 0) {
            return 1;
        }
        final Severity hidden = a.known.worstNotListed(r);
        final boolean complete = r.isComplete() && (hidden == null || hidden.compareTo(a.failOn) < 0);
        return complete || a.allowIncomplete ? 0 : 3;
    }

    /* Whole or not at all: it may be what the next scan is compared with */
    static void save(Path file, String report) throws IOException {
        final Path to = file.toAbsolutePath();
        final Path part = Files.createTempFile(to.getParent(), "hokorobi", ".part"); // for the owner only
        try {
            Files.writeString(part, report);
            Files.move(part, to, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(part);
        }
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
        if (a.local != null) {
            throw new IOException("a server on this machine needs no token");
        }
        final Ownership ownership = ownership(a);
        if (a.pathOnly) {
            out.println(ownership.path(a.site()));
            return;
        }
        System.err.println("Put this line in a file that the site serves as");
        System.err.println("  " + (a.clearnet == null ? "http://" : "https://") + a.site() + ownership.path(a.site()));
        System.err.println("and delete it after the " + (a.clearnet == null ? "scan." : "comparison."));
        out.println(ownership.code(a.site()));
    }

    private static Report audit(Arguments a) throws NoScanException {
        final Report r = new Report(a.name(), a.options.secrets());
        try {
            Audit.run(a.audit, r);
        } catch (Audit.NoServiceException e) {
            throw new NoScanException(e.getMessage());
        }
        return r;
    }

    /** Reads two sites, one after the other, and puts them side by side here. */
    private static Report compare(Arguments a) throws NoScanException, IOException, InterruptedException {
        if (a.local != null && a.other.local != null) {
            return compare(null, a, null);
        }
        return withTor(a, tor -> compare(tor, a, ownership(a)));
    }

    /** With a Tor client that is ready, or none for servers on this machine. */
    static Report compare(TorClient tor, Arguments a, Ownership ownership) throws NoScanException, IOException {
        final Report r = new Report(a.name(), a.options.secrets());
        final Traits one = traits(tor, a, a, ownership, r);
        final Traits two = traits(tor, a.other, a, ownership, r);
        progress("comparing");
        Comparison.run(one, two, r);
        return r;
    }

    private static Traits traits(TorClient tor, Arguments site, Arguments a, Ownership ownership, Report r) throws NoScanException, IOException {
        final String name = site.site();
        if (site.local != null) {
            final Scanner s = new Scanner(new LoopbackTransport(site.local.getHost()), a.options, Main::progress);
            return s.traits(List.of(s.web(port(site.local), site.local.getScheme().equals("https"), null)), List.of(), r);
        }
        final Transport t = site.onion != null ? new OrchidTransport(tor, site.onion) : new ClearnetTransport(tor, site.clearnet);
        final Scanner s = new Scanner(t, a.options, Main::progress);
        final List<HttpClient> webs;
        progress("looking for the web server of " + name);
        try {
            webs = s.findWebs(r);
        } catch (IOException e) {
            throw new NoScanException(name + " could not be reached: " + e.getMessage());
        }
        if (webs.isEmpty()) {
            throw new NoScanException(name + " has no web server at port 80 or 443" + (site.clearnet != null ? ", or it could not be reached over Tor" : ""));
        }
        if (site.keyDir) {
            r.notChecked("who runs " + name + ": --key-dir was taken for it, not a token");
        } else if (!s.isProven(webs, ownership)) {
            throw new NoScanException(name + " has no valid token at " + ownership.path(name) + ": run \"hokorobi token " + name + "\" first."
                    + "  A comparison is for sites that are both yours");
        }
        return s.traits(webs, a.sshPorts, r);
    }

    private static int port(URI u) {
        return u.getPort() > 0 ? u.getPort() : u.getScheme().equals("https") ? 443 : 80;
    }

    private static Report scanLocal(Arguments a) throws IOException {
        final URI u = a.local;
        final boolean tls = u.getScheme().equals("https");
        final int port = port(u);
        final LoopbackTransport t = new LoopbackTransport(u.getHost());
        final Report r = new Report(a.name(), a.options.secrets());
        if (a.hostHeader != null) {
            r.setNetwork(Network.of(a.hostHeader));
        }
        r.notChecked("ports, and what the network tells about the service: scan the onion or I2P address for those");
        final Scanner scanner = new Scanner(t, a.options, Main::progress);
        scanner.scan(List.of(scanner.web(port, tls, a.hostHeader)), r);
        return r;
    }

    /** Through the router that is running: Hokorobi is no router of its own. */
    static Report scanI2p(Arguments a, Ownership ownership) throws NoScanException, IOException {
        progress("asking the I2P router for tunnels, which may take some minutes");
        final SamTransport open;
        try {
            open = new SamTransport(a.sam, a.i2p, SESSION_MILLIS);
        } catch (IOException e) {
            throw new NoScanException(e.getMessage());
        }
        try (SamTransport t = open) {
            final Scanner scanner = new Scanner(t, a.options, Main::progress);
            final Report r = new Report(a.name(), a.options.secrets());
            r.setNetwork(Network.I2P);
            final List<HttpClient> webs;
            progress("looking for web servers");
            try {
                webs = scanner.findWebs(r);
            } catch (IOException e) {
                throw new NoScanException("the site could not be reached: " + e.getMessage());
            }
            if (webs.isEmpty()) {
                throw new NoScanException("the site has no web server at port 80 or 443");
            }
            if (a.withoutToken) {
                progress("scanning without a token: only for a site you run, or whose operator agreed");
                r.notChecked("who runs the site: scanned without a token");
            } else if (!scanner.isProven(webs, ownership)) {
                throw new NoScanException("the site has no valid token at " + Ownership.PATH + ": run \"hokorobi token " + a.i2p + "\" first");
            }
            if (webs.stream().noneMatch(HttpClient::isTls)) {
                r.notChecked("HTTPS, if the router is i2pd: its SAM bridge does not pass on which port is asked for, and the site's first tunnel answers");
            }
            scanner.scan(webs, r);
            for (HttpClient http : webs) {
                if (!http.isTls()) {
                    progress("checking: the tunnel");
                    TunnelCheck.check(http, r);
                }
            }
            return r;
        }
    }

    private interface WithTor {
        Report run(TorClient tor) throws NoScanException, IOException, InterruptedException;
    }

    private static Report scanOnion(Arguments a) throws NoScanException, IOException, InterruptedException {
        return withTor(a, tor -> scanOnion(tor, a, ownership(a)));
    }

    private static Report withTor(Arguments a, WithTor what) throws NoScanException, IOException, InterruptedException {
        Logger.setHandler(new StderrLog(a.verbose));
        final Path state = a.dataDir.resolve("tor");
        Files.createDirectories(state);
        final TorClient tor = new TorClient();
        try {
            tor.getConfig().setDataDirectory(state.toFile());
            configure(tor.getConfig(), a);
            checkBridges(a.bridges.size(), tor.getUnusableBridges(), tor.getBridgesWithoutFingerprint());
            progress("connecting to Tor");
            tor.start();
            tor.waitUntilReady(BOOTSTRAP_MILLIS);
            return what.run(tor);
        } catch (TimeoutException e) {
            throw new NoScanException("Tor did not connect in time (" + tor.getBootstrapPercent() + "%)");
        } finally {
            tor.close();
        }
    }

    /* Orchid tells only its log */
    static void checkBridges(int all, int unusable, int withoutFingerprint) throws NoScanException {
        if (all > 0 && unusable >= all) {
            throw new NoScanException("none of the bridges can be used: plain, obfs4 and webtunnel lines work if they are"
                    + " complete, others (snowflake, meek) do not");
        }
        if (unusable > 0) {
            progress(unusable + " of " + all + " bridges cannot be used and are left out");
        }
        if (withoutFingerprint > 0) {
            progress("warning: " + withoutFingerprint + " bridge line(s) have no fingerprint: whoever is on the way could"
                    + " stand in for the bridge");
        }
    }

    static void configure(TorConfig config, Arguments a) {
        if (!a.bridges.isEmpty()) {
            a.bridges.forEach(config::addBridge);
            config.setUseBridges(true);
        }
        if (a.clientAuthKey != null) {
            config.addOnionClientAuth(OrchidTransport.service(a.onion), a.clientAuthKey);
        }
    }

    /** With a Tor client that is ready. */
    static Report scanOnion(TorClient tor, Arguments a, Ownership ownership)
            throws NoScanException, IOException, InterruptedException {
        final OnionServiceInfo info;
        progress("reading the service's descriptor");
        try {
            info = tor.getOnionServiceInfo(a.onion, 2L * a.options.timeoutMillis());
        } catch (OnionServiceConnectException e) {
            throw new NoScanException(OrchidTransport.explain(e.getStage()));
        } catch (OpenFailedException e) {
            throw new NoScanException("the service's descriptor could not be read: " + e.getMessage());
        } catch (TimeoutException e) {
            throw new NoScanException("the service's descriptor could not be read in time");
        }

        final OrchidTransport t = new OrchidTransport(tor, a.onion);
        final Scanner scanner = new Scanner(t, a.options, Main::progress);
        final Report r = new Report(a.name(), a.options.secrets());
        final List<HttpClient> webs;
        progress("looking for web servers");
        try {
            webs = scanner.findWebs(r);
        } catch (IOException e) {
            throw new NoScanException("the service could not be reached: " + e.getMessage());
        }
        if (a.keyDir) {
            progress("the service's directory was read in place of the token");
            r.notChecked("who runs the service: --key-dir was taken for it, not a token");
        } else if (a.withoutToken) {
            progress("scanning without a token: only for a service you run, or whose operator agreed");
            r.notChecked("who runs the service: scanned without a token");
        } else if (webs.isEmpty()) {
            throw new NoScanException("the service has no web server that could show a token: run Hokorobi on its server"
                    + " with --key-dir");
        } else if (!scanner.isProven(webs, ownership)) {
            throw new NoScanException("the site has no valid token at " + Ownership.PATH
                    + ": run \"hokorobi token " + a.onion + "\" first");
        }
        DescriptorCheck.check(info, a.onion, r);
        if (webs.isEmpty()) {
            r.notChecked("web pages: ports 80 and 443 have no web server");
        }
        scanner.scan(webs, r);
        return r;
    }

    private static void progress(String s) {
        System.err.println("hokorobi: " + s);
    }
}
