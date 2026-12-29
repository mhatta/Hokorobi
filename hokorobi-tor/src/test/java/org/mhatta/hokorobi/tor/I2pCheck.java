package org.mhatta.hokorobi.tor;

import static org.mhatta.hokorobi.tor.ChutneyCheck.check;
import static org.mhatta.hokorobi.tor.ChutneyCheck.places;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.mhatta.hokorobi.Ownership;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.TestSite;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.i2p.SamTransport;
import org.mhatta.hokorobi.report.TextReport;

/**
 * Scans the sites of an I2P test network, with real routers on both sides.
 * Not a unit test: see tools/i2p/run.sh, which makes the network and the
 * tunnels.  With "java" after the directory, the routers are Java I2P's, whose
 * SAM bridge can ask for port 443.
 */
public final class I2pCheck {
    /* As in run.sh */
    private static final String SAM = "127.0.0.1:23001";
    private static final int WEB = 4757;
    private static final int PLAIN = 4758;
    private static final int TLS = 4760;

    private I2pCheck() {}

    @SuppressWarnings("try") // the server only has to be there
    public static void main(String[] args) throws Exception {
        final Path router = Path.of(args[0]).resolve("2");
        final String host = address(router.resolve("site.dat"));
        final String plain = address(router.resolve("plain.dat"));
        final boolean java = args.length > 1 && args[1].equals("java");
        final Path data = Files.createTempDirectory("hokorobi-i2p");
        final Ownership ownership = Ownership.load(data.resolve("token-secret"));
        try (TestSite site = TestSite.careless(WEB, host);
                TestSite second = new TestSite(PLAIN).repeatRequests();
                ServerSocket ignored = ChutneyCheck.serve(ChutneyCheck.tls(data, TLS), ChutneyCheck::page)) {
            second.put("/", "Content-Type: text/html\r\nDate: Mon, 28 Dec 2026 10:11:12 GMT\r\nServer: nginx/1.24.0\r\n", "<title>Second</title>".getBytes());
            waitFor(host);
            waitFor(plain);

            final Arguments a = parse(data, "scan", "--sam", SAM, host);
            String refused = "";
            try {
                Main.scanI2p(a, ownership);
            } catch (Main.NoScanException e) {
                refused = e.getMessage();
            }
            check("no scan without the token: " + refused, refused.contains("no valid token"));
            check("nothing but the root and the token asked for: " + site.requests(),
                    site.requests().stream().allMatch(r -> r.startsWith("GET / ") || r.startsWith("GET " + Ownership.PATH + " ")));

            site.html(Ownership.PATH, ownership.code(host));
            final long start = System.nanoTime();
            final Report r = Main.scanI2p(a, ownership);
            System.out.println(TextReport.of(r));
            System.out.println("the scan took " + (System.nanoTime() - start) / 1_000_000_000L + " s");
            final Set<String> found = r.groups().stream().map(g -> g.finding().id()).collect(Collectors.toCollection(TreeSet::new));
            for (String id : List.of("web.service-key", "web.exposed-file", "web.mod-status", "web.other-site", "web.cookie-domain",
                    "web.image-metadata", "web.document-metadata", "web.admin-page", "web.server-signature")) {
                check("found " + id, found.contains(id));
            }
            check("nothing that should have been checked could not be: " + r.notChecked(), r.isComplete());
            if (java) {
                check("port 443 was read as well: " + places(r, "web.ip-address"), found.contains("tls.certificate-names")
                        && places(r, "web.ip-address").stream().anyMatch(p -> p.startsWith("https://" + host)));
            } else {
                check("the report says that HTTPS cannot be looked for: " + r.notChecked(), r.notChecked().toString().contains("if the router is i2pd"));
            }
            check("an HTTP tunnel is taken for one: " + found, !found.contains("i2p.plain-tunnel") && !found.contains("i2p.forged-destination"));

            final Report p = Main.scanI2p(parse(data, "scan", "--without-token", "--sam", SAM, plain), ownership);
            System.out.println(TextReport.of(p));
            check("a standard tunnel passes headers on, both ways", !places(p, "i2p.plain-tunnel").isEmpty()
                    && !places(p, "i2p.forged-destination").isEmpty());
            check("which is all that could be checked", p.isComplete());
            check("no word of Tor: " + p.groups(), p.groups().stream().noneMatch(g -> g.finding().toString().matches("(?s).*\\b([Oo]nion|HiddenService|[Tt]or)\\b.*")));
            check("the report says that there was no token, and no HTTPS", p.notChecked().toString().contains("without a token")
                    && p.notChecked().toString().contains("no HTTPS server"));

            String none = "";
            try {
                Main.scanI2p(parse(data, "scan", "--timeout", "30", "--sam", SAM, "a".repeat(52) + ".b32.i2p"), ownership);
            } catch (Main.NoScanException e) {
                none = e.getMessage();
            }
            check("a site that is not there: " + none, none.contains("could not be reached"));
        }
        System.out.println("all passed");
        System.exit(0);
    }

    private static Arguments parse(Path data, String... args) throws Exception {
        return Arguments.parse(args, data);
    }

    /* The hash of the destination, with which a file of private keys begins */
    private static String address(Path keys) throws Exception {
        final byte[] b = Files.readAllBytes(keys);
        final int length = 387 + (b[385] & 0xFF) * 256 + (b[386] & 0xFF);
        final byte[] hash = MessageDigest.getInstance("SHA-256").digest(Arrays.copyOf(b, length));
        final StringBuilder s = new StringBuilder();
        for (int bit = 0; bit < 256; bit += 5) {
            int n = 0;
            for (int i = bit; i < bit + 5; i++) {
                n = n << 1 | (i < 256 ? hash[i / 8] >> 7 - i % 8 & 1 : 0);
            }
            s.append("abcdefghijklmnopqrstuvwxyz234567".charAt(n));
        }
        return s + ".b32.i2p";
    }

    /* The routers have to find each other and build tunnels first */
    private static void waitFor(String host) throws Exception {
        for (int i = 0; ; i++) {
            try (SamTransport t = new SamTransport(new InetSocketAddress("127.0.0.1", 23001), host, 60_000)) {
                t.connect(80, Transport.Channel.WEB, 30_000).close();
                System.out.println("reached " + host);
                return;
            } catch (IOException e) {
                System.out.println("waiting for the network: " + e.getMessage());
                if (i == 20) {
                    throw e;
                }
                Thread.sleep(5_000);
            }
        }
    }
}
