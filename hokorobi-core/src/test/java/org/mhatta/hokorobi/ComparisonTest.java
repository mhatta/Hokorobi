package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.Test;
import org.mhatta.hokorobi.report.TextReport;

public class ComparisonTest {
    private static final String ONION = "shop.onion";
    private static final String CLEAR = "www.example.net";
    private static final String SHARED = "<p>This is a sentence that somebody wrote only once, and then used on two of their sites.</p>";

    /* A site of this machine under another name */
    private static Transport named(String host, int port) {
        final Transport t = new LoopbackTransport("127.0.0.1");
        return new Transport() {
            @Override
            public String host() {
                return host;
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
                return t.connect(port, channel, timeoutMillis);
            }
        };
    }

    private static Traits read(String host, int port, Report r) throws IOException {
        final Scanner s = new Scanner(named(host, port), Options.defaults(), x -> { });
        return s.traits(s.findWebs(r), List.of(), r);
    }

    private static Report compare(TestSite onion, TestSite clear) throws IOException {
        final Report r = new Report("x");
        final Traits a = read(ONION, onion.port(), r);
        Comparison.run(a, read(CLEAR, clear.port(), r), r);
        return r;
    }

    private static String ids(Report r) {
        return r.groups().stream().map(g -> g.finding().severity() + " " + g.finding().id()).collect(Collectors.toCollection(TreeSet::new)).toString();
    }

    private static byte[] bytes(int n, int seed) {
        final byte[] b = new byte[n];
        new java.util.Random(seed).nextBytes(b);
        return b;
    }

    @Test
    public void sitesWithNothingInCommon() throws Exception {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            a.html("/", "<title>Shop</title>Hello<script src=/jquery.min.js></script>").put("/favicon.ico", "", bytes(500, 1));
            b.html("/", "<title>Me</title>Hello<script src=/js/jquery.min.js></script>").put("/favicon.ico", "", bytes(500, 2));
            a.put("/jquery.min.js", "Content-Type: text/javascript\r\n", bytes(500, 3));
            b.put("/js/jquery.min.js", "Content-Type: text/javascript\r\n", bytes(500, 3));
            final Report r = compare(a, b);
            assertEquals(TextReport.of(r), "[]", ids(r));
            // Said, but no failure
            assertEquals("[1 file(s) of http://shop.onion/ that many sites have, such as libraries, are not compared,"
                    + " 1 file(s) of http://www.example.net/ that many sites have, such as libraries, are not compared]", r.notChecked().toString());
            assertTrue(r.isComplete());
            assertTrue(a.requests().stream().allMatch(q -> q.startsWith("GET ")));
        }
    }

    @Test
    public void whatTiesThemTogether() throws Exception {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            final String common = "<title>Hanako's bicycles</title>" + SHARED + "<img src=/i.png><a href='mailto:hanako@mail.example.net'>m</a>GTM-ABCDEF1";
            a.put("/", "Content-Type: text/html\r\nX-Shop-Node: 1\r\nOnion-Location: http://" + ONION + "/\r\n", common.getBytes(StandardCharsets.UTF_8));
            b.put("/", "Content-Type: text/html\r\nX-Shop-Node: 2\r\nOnion-Location: http://" + ONION + "/\r\n", (common + "!").getBytes(StandardCharsets.UTF_8));
            for (TestSite s : List.of(a, b)) {
                s.put("/favicon.ico", "", bytes(500, 1));
                s.put("/i.png", "Content-Type: image/png\r\nLast-Modified: Mon, 28 Dec 2026 01:02:03 GMT\r\n", bytes(500, 2));
            }
            final Report r = compare(a, b);
            assertEquals(TextReport.of(r), "[HIGH same.analytics-id, INFO onion-location.announced, LOW onion-location.no-https, LOW same.header, LOW same.title, MEDIUM same.contact, MEDIUM same.favicon,"
                    + " MEDIUM same.file-time, MEDIUM same.link, MEDIUM same.text]", ids(r));
            assertFalse(TextReport.of(r).contains("hanako@"));
            // The same file, of another time
            b.put("/i.png", "Content-Type: image/png\r\nLast-Modified: Tue, 29 Dec 2026 01:02:03 GMT\r\n", bytes(500, 2));
            assertTrue(ids(compare(a, b)).contains("LOW same.file,"));
        }
    }

    @Test
    public void oneServerForBoth() throws Exception {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            final byte[] front = "<title>Me</title>my page".getBytes(StandardCharsets.UTF_8);
            b.html("/", "<title>Me</title>my page");
            a.html("/", "<title>Shop</title>");
            // TestSite answers every other name with this, as a server does whose default site it is
            a.otherHost(ONION, TestSite.answer("200 OK", "Content-Type: text/html\r\n", front));
            assertEquals("[HIGH same.host]", ids(compare(a, b)));
            a.otherHost(ONION, TestSite.answer("200 OK", "Content-Type: text/html\r\n", "<title>Shop</title>!".getBytes(StandardCharsets.UTF_8)));
            assertEquals("its own page for every name", "[]", ids(compare(a, b)));
        }
        try (TestSite b = new TestSite(0); HostileServer a = new HostileServer(true, (path, host, s) -> {
            if (!path.equals("/")) {
                HostileServer.missing(s);
            } else if (host.equals(CLEAR)) {
                HostileServer.html(s, "<title>Me</title>my page, a little later");
            } else if (host.equals(ONION)) {
                HostileServer.html(s, "<title>Shop</title>");
            } else {
                HostileServer.missing(s);
            }
        })) {
            b.html("/", "<title>Me</title>my page");
            final Report r = new Report("x");
            Comparison.run(read(ONION, a.port(), r), read(CLEAR, b.port(), r), r);
            assertEquals(TextReport.of(r), "[HIGH same.host]", ids(r));
        }
    }

    @Test
    public void aRedirectNamesTheOtherSiteToo() throws Exception {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            a.html("/", "<title>Shop</title><a href=/old>old</a>").raw("/old", "HTTP/1.1 302 Found\r\nLocation: https://" + CLEAR + "/\r\nContent-Length: 0\r\n\r\n");
            b.html("/", "<title>Me</title>");
            assertEquals("[MEDIUM same.link]", ids(compare(a, b)));
        }
    }

    /** What looks like the name of a library is compared all the same. */
    @Test
    public void ownPicturesWithCommonNames() throws Exception {
        for (String p : List.of("/img/summer-moment.png", "/icons/me.png", "/wp-content/themes/mine/logo.png", "/js/momentous.js", "/wp-content/themes/mine/main.js")) {
            try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
                for (TestSite s : List.of(a, b)) {
                    s.html("/", "<title>" + s.port() + " x</title><script src=" + p + "></script>").put(p, "", bytes(500, 1));
                }
                assertEquals(p, "[LOW same.file]", ids(compare(a, b)));
            }
        }
        for (String p : List.of("/jquery.min.js", "/js/jquery-3.7.1.js", "/bootstrap.bundle.min.js", "/vendor/react-dom.production.min.js", "/icons/folder.gif",
                "/wp-includes/css/x.css", "/css/font-awesome.min.css")) {
            assertTrue(p, org.mhatta.hokorobi.check.Paths.isCommon(p));
        }
    }

    /** A clearnet site through an exit relay, where a closed port looks like one out of reach. */
    @Test
    public void whatCouldNotBeReachedIsSaid() throws Exception {
        try (TestSite a = new TestSite(0)) {
            a.html("/", "<title>Shop</title>");
            for (String host : List.of(CLEAR, ONION)) {
                final Report r = new Report("x");
                final Scanner s = new Scanner(ports(host, a.port(), host.equals(CLEAR) ? Transport.ConnectFailure.Kind.CLOSED
                        : Transport.ConnectFailure.Kind.UNREACHABLE), Options.defaults(), x -> { });
                s.traits(List.of(s.web(80, false, null)), List.of(22), r);
                assertFalse(host, r.isComplete());
                assertTrue(r.notChecked().toString(), r.notChecked().toString().contains(host.equals(CLEAR) ? "port 443 of " + CLEAR
                        : "SSH host keys at port 22 of " + ONION));
            }
        }
    }

    private static Transport ports(String host, int port, Transport.ConnectFailure.Kind other) {
        final Transport t = named(host, port);
        return new Transport() {
            @Override
            public String host() {
                return host;
            }

            @Override
            public boolean hasPorts() {
                return true;
            }

            @Override
            public Socket connect(int p, Channel channel, int timeoutMillis) throws IOException {
                if (p != 80) {
                    throw new ConnectFailure(other, "x", null);
                }
                return t.connect(p, channel, timeoutMillis);
            }
        };
    }

    /** On the way to a clearnet site others read along, and its visitors must not see what the file is for. */
    @Test
    public void theTokenOfAClearnetSiteTellsNothing() throws Exception {
        final Ownership o = new Ownership(new byte[32]);
        assertEquals(Ownership.PATH, o.path(ONION));
        assertTrue(o.path(CLEAR), o.path(CLEAR).matches("/[0-9a-f]{20}\\.txt"));
        assertFalse(o.path(CLEAR).equals(o.path("www.example.org")));
        assertFalse(o.path(CLEAR).equals(new Ownership(new byte[] {1}).path(CLEAR)));
        assertFalse(o.code(CLEAR).contains(o.path(CLEAR).substring(1, 9)));
        final java.util.List<Integer> asked = new java.util.concurrent.CopyOnWriteArrayList<>();
        try (TestSite a = new TestSite(0)) {
            a.html(o.path(CLEAR), o.code(CLEAR));
            final Transport t = named(CLEAR, a.port());
            final Transport noting = new Transport() {
                @Override
                public String host() {
                    return CLEAR;
                }

                @Override
                public boolean hasPorts() {
                    return true;
                }

                @Override
                public Socket connect(int p, Channel channel, int timeoutMillis) throws IOException {
                    asked.add(p);
                    return t.connect(80, channel, timeoutMillis);
                }
            };
            final Scanner s = new Scanner(noting, Options.defaults(), x -> { });
            assertTrue(s.isProven(List.of(s.web(80, false, null)), o));
            asked.clear();
            try {
                s.isProven(List.of(s.web(80, false, null), s.web(443, true, null)), o);
            } catch (IOException e) {
                // TestSite speaks no TLS
            }
            assertFalse(asked.isEmpty());
            assertFalse(asked.toString(), asked.contains(80));
        }
    }

    /** The exit relay could read the onion address if a clearnet site were asked for it. */
    @Test
    public void theClearnetSiteIsNeverAskedForTheOnionAddress() throws Exception {
        final TreeSet<String> hosts = new TreeSet<>();
        try (TestSite a = new TestSite(0); HostileServer b = new HostileServer(true, (path, host, s) -> {
            hosts.add(host);
            HostileServer.html(s, "<title>Me</title>");
        })) {
            a.html("/", "<title>Shop</title>");
            final Report r = new Report("x");
            Comparison.run(read(ONION, a.port(), r), read(CLEAR, b.port(), r), r);
            assertEquals("[" + CLEAR + "]", hosts.toString());
        }
    }

    @Test
    public void aSiteThatCannotBeReadIsNotTakenForOneWithNothingInCommon() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.raw("/", "HTTP/1.1 301 Moved\r\nLocation: https://example.net/\r\nContent-Length: 0\r\n\r\n");
            try {
                read(CLEAR, s.port(), new Report("x"));
                throw new AssertionError("a site to compare");
            } catch (IOException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("leads to example.net: name that address"));
            }
            s.raw("/", "HTTP/1.1 301 Moved\r\nLocation: https://" + CLEAR + "/\r\nContent-Length: 0\r\n\r\n");
            final Report r = new Report("x");
            read(CLEAR, s.port(), r);
            assertFalse(r.isComplete());
            assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("leads to https://" + CLEAR + "/, which could not be read"));
        }
    }

    /** As many onion services are: a directory without an index, and files in it for those who know their names. */
    @Test
    public void aSiteWithoutAFrontPage() throws Exception {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            final String forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<title>403 Forbidden</title>";
            a.raw("/", forbidden);
            b.html("/", "<title>Me</title>");
            Report r = compare(a, b);
            assertEquals("[]", ids(r));
            assertFalse(r.isComplete());
            assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("the pages of " + ONION));
            for (TestSite s : List.of(a, b)) {
                s.put("/favicon.ico", "", bytes(500, 1));
            }
            r = compare(a, b);
            assertEquals("[MEDIUM same.favicon]", ids(r));
            assertFalse(r.isComplete());
            // Two servers' error pages say nothing about them
            b.raw("/", forbidden);
            a.otherHost(ONION, TestSite.answer("403 Forbidden", "Content-Type: text/html\r\n", "<title>403 Forbidden</title>!".getBytes(StandardCharsets.UTF_8)));
            assertEquals("[MEDIUM same.favicon]", ids(compare(a, b)));
        }
    }

    private static final String V3 = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    private static final String OTHER = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    private static String located(String clear, String headers, String page) throws IOException {
        try (TestSite a = new TestSite(0); TestSite b = new TestSite(0)) {
            a.html("/", "<title>Shop</title>");
            b.put("/", "Content-Type: text/html\r\n" + headers, ("<title>Me</title>" + page).getBytes(StandardCharsets.UTF_8));
            final Report r = new Report("x");
            final Traits t = read(V3, a.port(), r);
            Comparison.run(t, read(clear, b.port(), r), r);
            // One way round or the other
            final Report q = new Report("x");
            Comparison.run(read(clear, b.port(), q), read(V3, a.port(), q), q);
            assertEquals(ids(r), ids(q));
            return ids(r);
        }
    }

    @Test
    public void onionLocation() throws Exception {
        final String announced = "[INFO onion-location.announced, LOW onion-location.no-https, MEDIUM same.link]";
        assertEquals(announced, located(CLEAR, "Onion-Location: http://" + V3 + "/\r\n", ""));
        assertEquals(announced, located(CLEAR, "Onion-Location: http://www." + V3.toUpperCase(java.util.Locale.ROOT) + "/x\r\n", ""));
        assertEquals(announced, located(CLEAR, "", "<meta http-equiv=Onion-Location content='http://" + V3 + "/'>"));
        // A copy on this machine has no HTTPS
        assertEquals("[INFO onion-location.announced, MEDIUM same.link]", located("127.0.0.1", "Onion-Location: http://" + V3 + "/\r\n", ""));
        assertEquals("[MEDIUM onion-location.other]", located(CLEAR, "Onion-Location: http://" + OTHER + "/\r\n", ""));
        assertEquals("[MEDIUM onion-location.other]", located(CLEAR, "", "<meta http-equiv=onion-location content='http://" + OTHER + "/'>"));
        for (String no : List.of("http://expyuzz4wqqyqhjn.onion/", "/shop", V3.substring(3), "https://www.example.org/", "http://[/", "mailto:a@b", "")) {
            assertEquals(no, "[LOW onion-location.invalid]", located(CLEAR, "Onion-Location: " + no + "\r\n", ""));
        }
        assertEquals("[]", located(CLEAR, "", "<p>onion-location</p>"));
        // Of another onion service: Tor Browser does not look at it
        assertEquals("[]", located(OTHER, "Onion-Location: http://" + OTHER + "/\r\n", ""));
    }
}
