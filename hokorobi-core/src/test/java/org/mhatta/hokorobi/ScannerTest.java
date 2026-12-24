package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.Test;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

public class ScannerTest {
    private static final String HOST = "shop.onion.test";

    private static Report scan(TestSite site, Options o) throws java.io.IOException {
        final LoopbackTransport t = new LoopbackTransport("127.0.0.1");
        final Report r = new Report("test", o.secrets());
        final Scanner s = new Scanner(t, o, x -> { });
        s.scan(List.of(s.web(site.port(), false, HOST)), r);
        return r;
    }

    private static Set<String> ids(Report r) {
        return r.groups().stream().map(g -> g.finding().id()).collect(Collectors.toSet());
    }

    @Test
    public void aCleanSiteHasNoFindings() throws Exception {
        try (TestSite s = TestSite.clean(0, HOST)) {
            final Report r = scan(s, Options.defaults());
            assertEquals(TextReport.of(r), List.of(), r.groups());
            assertNull(new Known().worstNew(r));
            assertEquals(List.of(), r.notChecked());
        }
    }

    @Test
    public void everyMistakeIsFound() throws Exception {
        try (TestSite s = TestSite.careless(0, HOST)) {
            final Options d = Options.defaults();
            final Report r = scan(s, new Options(d.maxPages(), d.maxFiles(), 5000, 5, List.of(), List.of("nowhere", "hanako yamada")));
            assertEquals(Set.of("web.service-key", "web.exposed-file", "web.phpinfo", "web.mod-status", "web.nginx-status",
                    "web.other-site", "web.directory-listing", "web.server-signature", "web.clearnet-resource",
                    "web.clearnet-redirect", "web.cookie-domain", "web.analytics-id", "web.ip-address", "web.private-address",
                    "web.software", "web.private-key", "web.image-metadata", "web.document-metadata", "web.admin-page", "own-secret"), ids(r));
            assertEquals(Severity.HIGH, new Known().worstNew(r));

            // A report repeats no secret
            for (String text : List.of(TextReport.of(r), JsonReport.of(r))) {
                assertFalse(text.contains(TestSite.WIF));
                assertFalse(text.contains("SN1234"));
                assertFalse(text.toLowerCase(java.util.Locale.ROOT).contains("hanako"));
                assertFalse(text.contains("DB_PASSWORD"));
                assertFalse(text.contains("Taro"));
                assertTrue(text.contains("my_cdn.example.org"));
                assertTrue(text.contains("2a01:4f8:1::2"));
                assertTrue(text.contains("LibreOffice 7.4"));
                assertTrue(text.contains("1 link(s) that may change something: /logout"));
                assertTrue(text.contains("entry 2 of your list"));
                assertTrue(text.contains("cdn.example.net"));
                assertTrue(text.contains("fonts.example.net"));
            }
            // Links that may change something are left alone
            assertFalse(s.requests().toString(), s.requests().stream().anyMatch(q -> q.contains("logout")));
            assertTrue(s.requests().stream().allMatch(q -> q.startsWith("GET ")));
        }
    }

    @Test
    public void aSiteThatAnswersEverythingHasNoExposedFiles() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>");
            s.raw("404", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>x</title>PATH=/usr/bin <b>hi</b>");
            assertEquals(Set.of(), ids(scan(s, Options.defaults())));
        }
    }

    @Test
    public void aServerThatHangsUpOnUnknownNamesIsRight() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title>").otherHost(HOST, new byte[0]);
            final Report r = scan(s, Options.defaults());
            assertEquals(Set.of(), ids(r));
            assertEquals(List.of(), r.notChecked());
        }
    }

    /** Port 80 is the first site, 443 the second. */
    private static Transport ports(TestSite http, TestSite https) {
        final Transport t = new LoopbackTransport("127.0.0.1");
        return new Transport() {
            @Override
            public String host() {
                return HOST;
            }

            @Override
            public boolean hasPorts() {
                return false;
            }

            @Override
            public java.net.Socket connect(int port, Channel channel, int timeoutMillis) throws java.io.IOException {
                return t.connect(port == 443 ? https.port() : http.port(), channel, timeoutMillis);
            }
        };
    }

    private static String webs(Scanner s) throws java.io.IOException {
        return s.findWebs(new Report("x")).stream().map(h -> h.base().getScheme()).toList().toString();
    }

    @Test
    public void aServiceMayHaveNoWebServer() throws Exception {
        final Transport t = new Transport() {
            @Override
            public String host() {
                return HOST;
            }

            @Override
            public boolean hasPorts() {
                return true;
            }

            @Override
            public java.net.Socket connect(int port, Channel channel, int timeoutMillis) throws java.io.IOException {
                throw new ConnectFailure(port == 80 ? ConnectFailure.Kind.SERVER_DOWN
                        : port == 25 ? ConnectFailure.Kind.UNREACHABLE : ConnectFailure.Kind.CLOSED, "x", null);
            }
        };
        final Report r = new Report("x");
        final Scanner s = new Scanner(t, new Options(1, 1, 1000, 1, List.of(22), List.of()), x -> { });
        assertEquals(List.of(), s.findWebs(r));
        s.scan(List.of(), r);
        assertEquals(Set.of("port.server-down"), ids(r));
        assertEquals("[port 80]", r.groups().get(0).places().toString());
        assertTrue(r.isComplete());
        new Scanner(t, new Options(1, 1, 1000, 1, List.of(25), List.of()), x -> { }).scan(List.of(), r);
        assertFalse(r.isComplete());
    }

    @Test
    public void leavesAloneOnlyWhatMayChangeSomething() {
        for (String p : List.of("/logout", "/user/log-out.php", "/delete-post/3", "/post/3/delete", "/deleteUser", "/user-delete",
                "/userDelete", "/x?action=delete", "/x?logout", "/wp-login.php?action=logout", "/reset", "/a?reset=1", "/x?do=removeItem&id=1",
                "/deletepost?id=3", "/x?deleteid=3", "/removeitem/4", "/x?action=deleteuser", "/%64elete/5", "/logoutnow", "/removed-posts")) {
            assertTrue(p, Crawler.mayChangeSomething(p));
        }
        for (String p : List.of("/", "/css/reset.css", "/password-reset-help", "/img/delete.png", "/undelete", "/presets/",
                "/js/logout-button.js", "/%", "/%zz/x")) {
            assertFalse(p, Crawler.mayChangeSomething(p));
        }
    }

    @Test
    public void followsASiteToHttpsButToNoOtherHost() throws Exception {
        try (TestSite http = new TestSite(0); TestSite https = new TestSite(0)) {
            final Scanner s = new Scanner(ports(http, https), Options.defaults(), x -> { });
            http.html("/", "<title>x</title>");
            assertEquals("[http, https]", webs(s));
            http.raw("/", "HTTP/1.1 301 Moved\r\nLocation: https://" + HOST + "/\r\nContent-Length: 0\r\n\r\n");
            assertEquals("[http, https]", webs(s));
            // Port 80 is known to send visitors on, and may show more than that
            http.html("/server-status", "Apache Server Status for x");
            https.raw("/", "SSH-2.0");
            final Report r = new Report("x");
            s.scan(s.findWebs(r).subList(0, 1), r);
            assertEquals(Set.of("web.mod-status"), ids(r));
            assertTrue(r.notChecked().toString(), r.isComplete());
            for (String to : List.of("https://example.com/", "/index.html", "https://www." + HOST + "/")) {
                http.raw("/", "HTTP/1.1 301 Moved\r\nLocation: " + to + "\r\nContent-Length: 0\r\n\r\n");
                assertEquals(to, "[http, https]", webs(s));
            }
        }
    }

    @Test
    public void aSiteThatMovedIsNotReportedAsChecked() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.raw("/", "HTTP/1.1 301 Moved\r\nLocation: https://www." + HOST + "/\r\nContent-Length: 0\r\n\r\n");
            final Report r = scan(s, Options.defaults());
            assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("it redirects to https://www." + HOST));
        }
    }

    @Test
    public void whatWasLeftOutIsSaid() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<a href=/1>1</a><a href=/2>2</a><a href=/3>3</a>");
            final Report r = scan(s, new Options(2, 0, 5000, 5, List.of(), List.of()));
            assertTrue(r.notChecked().toString(), r.notChecked().contains("2 more page(s): the limit is 2"));
        }
    }

    @Test
    public void aServerThatIsNotThereIsNotClean() throws Exception {
        final int port;
        try (TestSite s = new TestSite(0)) {
            port = s.port();
        }
        final LoopbackTransport t = new LoopbackTransport("127.0.0.1");
        try {
            final Scanner s = new Scanner(t, Options.defaults(), x -> { });
            s.scan(List.of(s.web(port, false, null)), new Report("test"));
            throw new AssertionError("a report on nothing");
        } catch (java.io.IOException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("could not be read"));
        }
    }

    @Test
    public void onlyLoopbackIsReachedDirectly() {
        for (String h : List.of("192.168.0.1", "example.com", "127.0.0.1.example.com", "0.0.0.0")) {
            try {
                new LoopbackTransport(h);
                throw new AssertionError(h);
            } catch (IllegalArgumentException e) {
                // as it should be
            }
        }
    }

    @Test
    public void tokensDifferByHostAndInstallation() throws Exception {
        final Ownership a = new Ownership(new byte[32]);
        assertEquals(a.code("A.onion"), a.code("a.onion"));
        assertFalse(a.code("a.onion").equals(a.code("b.onion")));
        assertFalse(a.code("a.onion").equals(new Ownership(new byte[] {1}).code("a.onion")));
        try (TestSite s = new TestSite(0)) {
            final HttpClient http = new HttpClient(new LoopbackTransport("127.0.0.1"), s.port(), false, null, 2000);
            assertFalse(a.isProven(http, "a.onion"));
            s.html(Ownership.PATH, a.code("a.onion") + "\n");
            assertTrue(a.isProven(http, "a.onion"));
            assertFalse(a.isProven(http, "b.onion"));
        }
    }
}
