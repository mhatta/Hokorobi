package org.mhatta.hokorobi.tor;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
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

import org.mhatta.hokorobi.HostileServer;
import org.mhatta.hokorobi.Ownership;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.TestSite;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.report.TextReport;

/**
 * Scans the onion service of a chutney network, with real tor on the other
 * side, and one without a web server.  Not a unit test: see
 * tools/chutney/run.sh, which sets the services' ports.
 */
public final class ChutneyCheck {
    private static final int WEB = 4747;
    private static final int MAIL = 4748;
    private static final int TLS = 4750;
    /** Behind port 8443: a handshake that never ends. */
    private static final int DRIP = 4751;

    private ChutneyCheck() {}

    @SuppressWarnings("try") // the servers only have to be there
    public static void main(String[] args) throws Exception {
        final File nodes = new File(args[0]);
        ApplicationProperties.setTrustedDirectoryAuthorities(authorities(nodes).toArray(new String[0]));
        final String onion = Files.readString(service(nodes, "hidden_service").resolve("hostname")).strip();
        final Path data = Files.createTempDirectory("hokorobi-chutney");
        final TorClient tor = new TorClient();
        boolean ok = false;
        try (TestSite site = TestSite.careless(WEB, onion);
                ServerSocket ignoredMail = serve(new ServerSocket(MAIL, 5, InetAddress.getLoopbackAddress()), ChutneyCheck::greet);
                ServerSocket ignoredDrip = serve(new ServerSocket(DRIP, 5, InetAddress.getLoopbackAddress()), HostileServer::drip);
                ServerSocket ignoredTls = serve(tls(data, TLS), ChutneyCheck::page)) {
            final TorConfig config = tor.getConfig();
            config.setDataDirectory(data.resolve("tor").toFile());
            config.setEnforceDistinctSubnets(false); // every relay is on 127.0.0.1
            config.setTestingTorNetwork(true);
            config.setClientRejectInternalAddress(false); // the clearnet site is on 127.0.0.1 too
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
                    "web.image-metadata", "web.document-metadata", "web.admin-page", "web.server-signature", "tls.certificate-names", "port.banner-host-name", "tor.no-pow")) {
                check("found " + id, found.contains(id));
            }
            check("port 25 is open, 6379 has no server, 22 and 9051 do not exist",
                    places(r, "port.open").equals(List.of("port 25")) && places(r, "port.server-down").equals(List.of("port 6379")));
            check("nothing that should have been checked could not be: " + r.notChecked(), r.isComplete());
            check("port 443 was read as well: " + places(r, "web.ip-address"),
                    places(r, "web.ip-address").stream().anyMatch(p -> p.startsWith("https://" + onion)));
            check("not a single onion service", !found.contains("tor.single-onion"));
            check("the numbers of the descriptor: " + r.counts(), r.counts().getOrDefault("introduction points", 0) > 0
                    && r.counts().getOrDefault("descriptor lifetime in minutes", 0) > 0);

            final long drip = System.nanoTime();
            String ended = "";
            try {
                new HttpClient(new OrchidTransport(tor, onion), 8443, true, null, 5000).get("/", 100);
            } catch (IOException e) {
                ended = e.getMessage();
            }
            check("a handshake that never ends was ended after " + (System.nanoTime() - drip) / 1_000_000_000L + " s: " + ended,
                    ended.contains("took too long"));

            try (TestSite two = TestSite.careless(0, "127.0.0.1")) {
                two.otherHost("127.0.0.1:" + two.port(), TestSite.answer("404 Not Found", "", new byte[0]));
                final byte[] icon = "an icon of our own, which no other site has: drawn by hand, on a rainy day".getBytes(StandardCharsets.US_ASCII);
                site.put("/favicon.ico", "Content-Type: image/x-icon\r\n", icon);
                two.put("/favicon.ico", "Content-Type: image/x-icon\r\n", icon);
                final Report both = Main.compare(tor, Arguments.parse(
                        new String[] {"compare", onion, "http://127.0.0.1:" + two.port()}, data), ownership);
                System.out.println(TextReport.of(both));
                check("a comparison finds the icon, the ID and the pictures that both sites have", !places(both, "same.favicon").isEmpty()
                        && !places(both, "same.analytics-id").isEmpty() && !places(both, "same.file").isEmpty());
                // As a clearnet site, through an exit relay
                final Transport exit = new ClearnetTransport(tor, "127.0.0.1");
                check("an exit relay reaches a web server", new HttpClient(exit, two.port(), false, null, 60_000).get("/", 1000).status() == 200);
                String closed = "";
                try {
                    exit.connect(TLS + 100, Transport.Channel.WEB, 15_000).close();
                } catch (Transport.ConnectFailure e) {
                    closed = e.kind() + ": " + e.getMessage();
                }
                check("and says of a closed port: " + closed, closed.startsWith("CLOSED"));
            }

            final Path mailOnly = service(nodes, "mail_service");
            final String other = Files.readString(mailOnly.resolve("hostname")).strip();
            waitForService(tor, other);
            refused = "";
            try {
                Main.scanOnion(tor, Arguments.parse(new String[] {"scan", other}, data), ownership);
            } catch (Main.NoScanException e) {
                refused = e.getMessage();
            }
            check("no scan of a service without a web server: " + refused, refused.contains("--key-dir"));
            final Report m = Main.scanOnion(tor, Arguments.parse(
                    new String[] {"scan", "--ports", "22,25", "--key-dir", mailOnly.toString()}, data), ownership);
            System.out.println(TextReport.of(m));
            check("the report tells of the directory", m.notChecked().toString().contains("--key-dir"));
            check("but with its directory", m.isComplete() && places(m, "port.banner-host-name").equals(List.of("port 25")));
            tor.close();
            bridge(nodes, data, other, mailOnly, ownership);
            ok = true;
        } finally {
            tor.close();
        }
        System.out.println("all passed");
        System.exit(ok ? 0 : 1);
    }

    /* A relay serves as well as a bridge: Orchid is told of no other way in */
    private static void bridge(File nodes, Path data, String onion, Path keyDir, Ownership ownership) throws Exception {
        final Path relay = List.of(nodes.listFiles()).stream().filter(f -> f.getName().endsWith("r")).sorted().findFirst().orElseThrow().toPath();
        final String port = Files.readAllLines(relay.resolve("torrc")).stream().filter(l -> l.startsWith("OrPort "))
                .findFirst().orElseThrow().replaceFirst("OrPort (?:127\\.0\\.0\\.1:)?(\\d+).*", "$1");
        final String line = "Bridge 127.0.0.1:" + port + " " + Files.readString(relay.resolve("fingerprint")).strip().split(" ")[1];
        final Path file = Files.writeString(data.resolve("bridges"), "# a test\n" + line + "\n");
        final Arguments a = Arguments.parse(new String[] {"scan", "--ports", "25", "--key-dir", keyDir.toString(),
            "--bridges-file", file.toString()}, data);
        final TorClient tor = new TorClient();
        try {
            final TorConfig config = tor.getConfig();
            config.setDataDirectory(data.resolve("tor-bridge").toFile());
            config.setEnforceDistinctSubnets(false);
            config.setTestingTorNetwork(true);
            Main.configure(config, a);
            check("a bridge is set: " + config.getBridges(), config.getUseBridges() && config.getBridges().size() == 1);
            tor.start();
            tor.waitUntilReady(3 * 60 * 1000);
            check("a scan through a bridge", places(Main.scanOnion(tor, a, ownership), "port.open").equals(List.of("port 25"))
                    && a.onion.equals(onion));
        } finally {
            tor.close();
        }
    }

    static List<String> places(Report r, String id) {
        return r.groups().stream().filter(g -> g.finding().id().equals(id)).flatMap(g -> g.places().stream()).toList();
    }

    static void check(String what, boolean ok) {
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

    interface Behaviour {
        void answer(Socket s) throws IOException, InterruptedException;
    }

    private static void greet(Socket s) throws IOException {
        s.getOutputStream().write("220 mail.example.com ESMTP Postfix\r\n".getBytes(StandardCharsets.US_ASCII));
        s.getOutputStream().flush();
        s.getInputStream().read();
    }

    /* The same page for every path */
    static void page(Socket s) throws IOException {
        final BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.ISO_8859_1));
        boolean more = true;
        while (more) {
            more = false;
            String l = in.readLine();
            if (l == null) {
                return;
            }
            for (; l != null && !l.isEmpty(); l = in.readLine()) {
                more |= l.equals("Connection: keep-alive");
            }
            s.getOutputStream().write(TestSite.answer("200 OK", "Content-Type: text/html\r\n",
                    "<title>Secure</title>2a01:4f8:1::3".getBytes(StandardCharsets.US_ASCII)));
            s.getOutputStream().flush();
        }
    }

    static ServerSocket serve(ServerSocket server, Behaviour b) {
        final Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    final Socket s = server.accept();
                    final Thread one = new Thread(() -> {
                        try (s) {
                            b.answer(s);
                        } catch (IOException | InterruptedException e) {
                            // the client went away
                        }
                    }, "test server connection");
                    one.setDaemon(true);
                    one.start();
                } catch (IOException e) {
                    // the server was closed
                }
            }
        }, "test server");
        t.setDaemon(true);
        t.start();
        return server;
    }

    static ServerSocket tls(Path dir, int port) throws Exception {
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
        return ctx.getServerSocketFactory().createServerSocket(port, 5, InetAddress.getLoopbackAddress());
    }

    private static Path service(File nodes, String name) throws IOException {
        for (File n : nodes.listFiles()) {
            final Path p = n.toPath().resolve(name);
            if (Files.exists(p.resolve("hostname"))) {
                return p;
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
