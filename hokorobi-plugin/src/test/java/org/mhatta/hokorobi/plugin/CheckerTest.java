package org.mhatta.hokorobi.plugin;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.TestSite;

import net.i2p.data.Destination;

public class CheckerTest {
    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();
    private Checker checker;

    @After
    public void close() {
        if (checker != null) {
            checker.close();
        }
    }

    private static Site site(char c) throws Exception {
        final String key = String.valueOf(c).repeat(52);
        final Destination d = Destination.create(new ByteArrayInputStream(new byte[387]));
        return new Site("<b>\"" + c + "\"</b>", key, key + ".b32.i2p", d, false);
    }

    /** To a server on this machine, with nothing at port 443. */
    private static class LocalWay implements Way {
        private final Site site;
        private final int port;

        LocalWay(Site site, int port) {
            this.site = site;
            this.port = port;
        }

        @Override
        public void open() throws IOException {
            // is open
        }

        @Override
        public String host() {
            return site.host();
        }

        @Override
        public boolean hasPorts() {
            return false;
        }

        @Override
        public Socket connect(int p, Channel channel, int timeoutMillis) throws IOException {
            if (p != 80) {
                throw new ConnectFailure(ConnectFailure.Kind.CLOSED, "closed", null);
            }
            return new Socket("127.0.0.1", port);
        }

        @Override
        public void close() {
            // has nothing to close
        }
    }

    private Checker checker(List<String> secrets, java.util.function.Function<Site, Way> ways) {
        return checker(() -> secrets, ways);
    }

    private Checker checker(java.util.function.Supplier<List<String>> secrets, java.util.function.Function<Site, Way> ways) {
        checker = new Checker(reports(), folder.getRoot().toPath(), Path.of("/i2p"), secrets, ways);
        return checker;
    }

    private Path reports() {
        return folder.getRoot().toPath().resolve("plugins/hokorobi/reports");
    }

    private void done() throws InterruptedException {
        for (int i = 0; i < 1200 && checker.isBusy(); i++) {
            Thread.sleep(50);
        }
        assertFalse(checker.isBusy());
    }

    private String page(Site... sites) {
        return Page.of("/hokorobi/", List.of(sites), List.of("<i>"), checker, "abc", "1");
    }

    @Test
    public void checksKeepsAndCompares() throws Exception {
        final Site a = site('a');
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>this is 203.0.113.9 <img src=\"http://www.example.org/<script>\">");
            checker(List.of("203.0.113.9"), x -> new LocalWay(x, s.port()));
            assertNull(checker.result(a.key()));
            assertFalse(page(a).contains("id=\"" + a.key()));
            checker.check(a);
            done();
            assertNull(checker.result(a.key()).failure());
            final List<String> ids = checker.result(a.key()).report().findings().stream().map(f -> f.finding().id()).toList();
            assertTrue(ids.toString(), ids.containsAll(List.of("own-secret", "web.clearnet-resource")));
            assertEquals(Severity.HIGH, checker.result(a.key()).report().findings().get(0).finding().severity());
            final String html = page(a);
            assertFalse(html, html.contains("203.0.113.9") || html.contains("<script") || html.contains("<b>\"") || html.contains("<i>"));
            assertTrue(html, html.contains("&lt;b&gt;&quot;a&quot;") && html.contains("own-secret") && !html.contains("found before"));

            // It is there again after the router was started anew, and is what the next check is compared with
            checker.close();
            checker(List.of("203.0.113.9"), x -> new LocalWay(x, s.port()));
            assertTrue(page(a).contains("own-secret"));
            s.html("/", "<title>x</title>this is 203.0.113.9");
            checker.check(a);
            done();
            assertTrue(checker.result(a.key()).report().findings().stream().allMatch(f -> f.status() == Known.Status.KNOWN));
            assertEquals(1, checker.result(a.key()).report().gone().size());
            assertTrue(page(a), page(a).contains("found before") && page(a).contains("No longer found"));
        }
    }

    @Test
    public void goesOnAfterAFailureAndKeepsTheReport() throws Exception {
        final Site a = site('a');
        final Site b = site('b');
        Files.createDirectories(reports());
        Files.writeString(reports().resolve(a.key() + ".json"), "{\"format\": 1");
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>");
            checker(List.of(), x -> new LocalWay(x, s.port()) {
                @Override
                public void open() throws IOException {
                    if (x.equals(a)) {
                        throw new IOException("no <tunnels>");
                    }
                }
            });
            assertNotNull(checker.result(a.key()).failure());
            checker.check(a);
            checker.check(b);
            done();
            assertEquals("no <tunnels>", checker.result(a.key()).failure());
            assertTrue(page(a, b).contains("no &lt;tunnels&gt;"));
            assertTrue(checker.result(b.key()).report().complete());
            assertEquals(List.of(a.key() + ".json", b.key() + ".json"), files());
        }
    }

    @Test
    public void looksForTheAddressThatTheMachineHasNow() throws Exception {
        final Site a = site('a');
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>this is 203.0.113.9");
            final java.util.concurrent.atomic.AtomicReference<List<String>> now = new java.util.concurrent.atomic.AtomicReference<>(List.of("2001:db8::1"));
            checker(now::get, x -> new LocalWay(x, s.port()));
            checker.check(a);
            done();
            assertFalse(page(a).contains("own-secret"));
            assertTrue(page(a), page(a).contains("public IPv4 address: the router does not know it"));
            now.set(List.of("2001:db8::1", "203.0.113.9"));
            checker.check(a);
            done();
            assertTrue(page(a).contains("own-secret") && !page(a).contains("the router does not know it"));
        }
    }

    @Test
    public void theFileOfTheLastReportCannotSpoilThisOne() throws Exception {
        final Site a = site('a');
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>this is 203.0.113.9");
            checker(List.of("203.0.113.9"), x -> new LocalWay(x, s.port()));
            Files.createDirectories(reports());
            final Path f = reports().resolve(a.key() + ".json");
            Files.write(f, new byte[] {(byte) 0xFF, (byte) 0xFE, 1});
            checker.check(a);
            done();
            assertTrue(page(a), page(a).contains("own-secret") && page(a).contains("the last report cannot be read"));
            checker.check(a);
            done();
            assertTrue(page(a), page(a).contains("found before") && !page(a).contains("the last report cannot be read"));
            // A directory in its place: it can be neither read nor replaced
            Files.delete(f);
            Files.createDirectories(f.resolve("x"));
            checker.check(a);
            done();
            assertNull(checker.result(a.key()).failure());
            assertTrue(page(a), page(a).contains("own-secret") && page(a).contains("could not be kept in"));
        }
    }

    private List<String> files() throws IOException {
        try (var l = Files.list(reports())) {
            return l.map(p -> p.getFileName().toString()).sorted().collect(Collectors.toList());
        }
    }

    @Test
    public void stops() throws Exception {
        final CountDownLatch open = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);
        final Site a = site('a');
        final Site b = site('b');
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>");
            checker(List.of(), x -> new LocalWay(x, s.port()) {
                @Override
                public void open() throws IOException {
                    if (x.equals(a)) {
                        open.countDown();
                        // As a router that builds no tunnels: only close() ends it
                        boolean done = false;
                        while (!done) {
                            try {
                                done = closed.await(1, TimeUnit.MINUTES);
                            } catch (InterruptedException e) {
                                continue;
                            }
                        }
                        throw new IOException("closed");
                    }
                }

                @Override
                public void close() {
                    super.close();
                    closed.countDown();
                }
            });
            checker.check(a);
            checker.check(b);
            assertTrue(open.await(1, TimeUnit.MINUTES));
            checker.check(a); // is being checked already
            assertEquals(1, checker.progress().waiting());
            assertTrue(page(a).contains("value=\"stop\""));
            checker.stop();
            checker.check(b); // asked for after the stop
            done();
            assertNull(checker.result(a.key()));
            assertNotNull(checker.result(b.key()).report());
            checker.close();
            checker.check(a);
            assertFalse(checker.isBusy());
        }
    }

    @Test
    public void auditsTheRouter() throws Exception {
        org.junit.Assume.assumeTrue(Checker.canAudit());
        checker(List.of(), x -> null);
        checker.audit();
        done();
        assertEquals("no tunnel of this router leads to a server", checker.result(Checker.AUDIT).failure());
        final Path tunnels = folder.getRoot().toPath().resolve("i2p/i2ptunnel.config.d");
        Files.createDirectories(tunnels);
        Files.writeString(tunnels.resolve("0.config"), "name=a\ntype=server\ntargetHost=192.0.2.1\ntargetPort=80\nprivKeyFile=a.dat\n");
        checker.audit();
        done();
        assertEquals("i2p.tunnel-target", checker.result(Checker.AUDIT).report().findings().get(0).finding().id());
        assertTrue(page(site('a')).contains("i2p.tunnel-target"));
        assertEquals("&lt;a href=&#39;x&#39;&gt;&amp;", Page.escape("<a href='x'>&"));
    }
}
