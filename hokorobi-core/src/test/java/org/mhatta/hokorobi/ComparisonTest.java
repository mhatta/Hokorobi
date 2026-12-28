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
            assertEquals(List.of(), r.notChecked());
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
            assertEquals(TextReport.of(r), "[HIGH same.analytics-id, LOW same.header, LOW same.title, MEDIUM same.contact, MEDIUM same.favicon,"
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
            // TestSite answers every other name with this: an unknown one as well, which a scan finds
            a.otherHost(ONION, TestSite.answer("200 OK", "Content-Type: text/html\r\n", front));
            assertEquals("[]", ids(compare(a, b)));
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
            for (String[] c : new String[][] {{"403 Forbidden\r\n", "it may refuse visitors who come over Tor"},
                {"301 Moved\r\nLocation: https://example.net/\r\n", "leads to example.net: name that address"}}) {
                s.raw("/", "HTTP/1.1 " + c[0] + "Content-Length: 0\r\n\r\n");
                try {
                    read(CLEAR, s.port(), new Report("x"));
                    throw new AssertionError("a site to compare");
                } catch (IOException e) {
                    assertTrue(e.getMessage(), e.getMessage().contains(c[1]));
                }
            }
        }
    }
}
