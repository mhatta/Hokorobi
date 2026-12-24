package org.mhatta.hokorobi.tor;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;

import org.mhatta.hokorobi.Ownership;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.TestSite;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.report.TextReport;

/**
 * Scans the onion service of a chutney network, with real tor on the other
 * side.  Not a unit test: see tools/chutney/run.sh, which sets the
 * service's ports.
 */
public final class ChutneyCheck {
    private static final int WEB = 4747;
    private static final int MAIL = 4748;
    private static final int TLS = 4750;

    private ChutneyCheck() {}

    @SuppressWarnings("try") // the servers only have to be there
    public static void main(String[] args) throws Exception {
        final File nodes = new File(args[0]);
        ApplicationProperties.setTrustedDirectoryAuthorities(authorities(nodes).toArray(new String[0]));
        final String onion = onion(nodes);
        final Path data = Files.createTempDirectory("hokorobi-chutney");
        final TorClient tor = new TorClient();
        boolean ok = false;
        try (TestSite site = TestSite.careless(WEB, onion);
                ServerSocket ignoredMail = greet(new ServerSocket(MAIL, 5, InetAddress.getLoopbackAddress()));
                ServerSocket ignoredTls = greet(tls(data))) {
            final TorConfig config = tor.getConfig();
            config.setDataDirectory(data.resolve("tor").toFile());
            config.setEnforceDistinctSubnets(false); // every relay is on 127.0.0.1
            config.setTestingTorNetwork(true);
            tor.start();
            tor.waitUntilReady(5 * 60 * 1000);

            final Arguments a = Arguments.parse(new String[] {"scan", "--ports", "22,25,6379,9051", onion}, data);
            final Ownership ownership = Ownership.load(data.resolve("token-secret"));
            waitForService(tor, onion);

            String refused = "";
            try {
                Main.scanOnion(tor, a, ownership);
            } catch (Main.NoScanException e) {
                refused = e.getMessage();
            }
            check("no scan without the token: " + refused, refused.contains("no valid token"));
            check("nothing but the root and the token asked for: " + site.requests(),
                    site.requests().stream().allMatch(r -> r.startsWith("GET / ") || r.startsWith("GET " + Ownership.PATH + " ")));

            new OrchidTransport(tor, "www." + onion).connect(80, Transport.Channel.WEB, 60_000).close();
            check("a subdomain is reached", true);

            final Report open = Main.scanOnion(tor, Arguments.parse(
                    new String[] {"scan", "--without-token", "--ports", "none", onion}, data), ownership);
            check("a scan without the token when asked for, and the report says so",
                    !open.groups().isEmpty() && open.notChecked().toString().contains("without a token"));

            site.html(Ownership.PATH, ownership.code(onion));
            final long start = System.nanoTime();
            final Report r = Main.scanOnion(tor, a, ownership);
            System.out.println(TextReport.of(r));
            System.out.println("the scan took " + (System.nanoTime() - start) / 1_000_000_000L + " s");
            final Set<String> found = r.groups().stream().map(g -> g.finding().id()).collect(Collectors.toCollection(TreeSet::new));
            for (String id : List.of("web.service-key", "web.exposed-file", "web.mod-status", "web.other-site", "web.cookie-domain",
                    "web.image-metadata", "web.server-signature", "tls.certificate-names", "port.banner-host-name", "tor.no-pow")) {
                check("found " + id, found.contains(id));
            }
            check("port 25 is open, 6379 has no server, 22 and 9051 do not exist",
                    places(r, "port.open").equals(List.of("port 25")) && places(r, "port.server-down").equals(List.of("port 6379")));
            check("everything was checked: " + r.notChecked(), r.notChecked().isEmpty());
            check("not a single onion service", !found.contains("tor.single-onion"));
            ok = true;
        } finally {
            tor.close();
        }
        System.out.println("all passed");
        System.exit(ok ? 0 : 1);
    }

    private static List<String> places(Report r, String id) {
        return r.groups().stream().filter(g -> g.finding().id().equals(id)).flatMap(g -> g.places().stream()).toList();
    }

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "ok: " : "FAILED: ") + what);
        if (!ok) {
            throw new AssertionError(what);
        }
    }

    /* The service publishes its descriptor some time after the network is up */
    private static void waitForService(TorClient tor, String onion) throws Exception {
        for (int i = 0; ; i++) {
            try {
                tor.getOnionServiceInfo(onion, 30_000);
                return;
            } catch (com.subgraph.orchid.OpenFailedException | java.util.concurrent.TimeoutException e) {
                if (i == 30) {
                    throw e;
                }
                Thread.sleep(10_000);
            }
        }
    }

    private static ServerSocket greet(ServerSocket server) {
        final Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket s = server.accept()) {
                    s.getOutputStream().write("220 mail.example.com ESMTP Postfix\r\n".getBytes(StandardCharsets.US_ASCII));
                    s.getOutputStream().flush();
                    s.getInputStream().read();
                } catch (IOException e) {
                    // the client went away, or the server was closed
                }
            }
        }, "greeting");
        t.setDaemon(true);
        t.start();
        return server;
    }

    private static ServerSocket tls(Path dir) throws Exception {
        final Path store = dir.resolve("keys");
        final Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-keyalg", "EC", "-alias", "x", "-dname", "CN=www.example.com", "-ext", "SAN=dns:www.example.com",
                "-storetype", "PKCS12", "-storepass", "changeit", "-keystore", store.toString()).inheritIO().start();
        if (p.waitFor() != 0) {
            throw new IOException("keytool failed");
        }
        final KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            ks.load(in, "changeit".toCharArray());
        }
        final KeyManagerFactory k = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        k.init(ks, "changeit".toCharArray());
        final SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(k.getKeyManagers(), null, null);
        return ctx.getServerSocketFactory().createServerSocket(TLS, 5, InetAddress.getLoopbackAddress());
    }

    private static String onion(File nodes) throws IOException {
        for (File n : nodes.listFiles()) {
            final File h = new File(n, "hidden_service/hostname");
            if (h.exists()) {
                return Files.readString(h.toPath()).strip();
            }
        }
        throw new IOException("no onion service in " + nodes);
    }

    private static List<String> authorities(File nodes) throws IOException {
        for (File n : nodes.listFiles()) {
            final File torrc = new File(n, "torrc");
            if (torrc.exists()) {
                final List<String> l = new ArrayList<>();
                for (String s : Files.readAllLines(torrc.toPath())) {
                    if (s.startsWith("DirAuthority ")) {
                        l.add("authority " + s.substring(s.indexOf(' ') + 1).strip());
                    }
                }
                if (!l.isEmpty()) {
                    return l;
                }
            }
        }
        throw new IOException("no directory authorities in " + nodes);
    }
}
