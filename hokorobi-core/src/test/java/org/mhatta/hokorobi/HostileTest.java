package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import org.junit.Test;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

/** The servers of the audits of 0.1.0 and 0.2.0: each made it say less than the truth, or not end. */
public class HostileTest {
    private static final String KEY = "-----BEGIN RSA PRIVATE KEY-----";

    private static Report scan(HostileServer s, boolean tls, int timeout, long maxMillis, String... secrets) throws IOException {
        final Options o = new Options(40, 20, timeout, 1, List.of(), List.of(secrets));
        final Report r = new Report("test", o.secrets());
        final Scanner scanner = new Scanner(new LoopbackTransport("127.0.0.1"), o, x -> { }, maxMillis);
        scanner.scan(List.of(scanner.web(s.port(), tls, null)), r);
        return r;
    }

    private static Report scan(HostileServer s, String... secrets) throws IOException {
        return scan(s, false, 5000, 300_000, secrets);
    }

    private static boolean has(Report r, String id) {
        return r.groups().stream().anyMatch(g -> g.finding().id().equals(id));
    }

    private static byte[] gzip(String s) throws IOException {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(b)) {
            g.write(s.getBytes(StandardCharsets.UTF_8));
        }
        return b.toByteArray();
    }

    @Test
    public void readsWhatIsCompressedAllTheSame() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nContent-Encoding: gzip\r\n", gzip("<title>x</title>" + KEY));
            } else if (path.equals("/.git/HEAD")) {
                HostileServer.send(c, "200 OK", "Content-Encoding: gzip\r\n", gzip("ref: refs/heads/master\n"));
            } else {
                HostileServer.missing(c);
            }
        })) {
            final Report r = scan(s);
            assertTrue(has(r, "web.private-key"));
            assertTrue(has(r, "web.exposed-file"));
            assertTrue(r.notChecked().toString(), r.isComplete());
        }
    }

    @Test
    public void saysWhatItCannotUnpack() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) ->
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nContent-Encoding: br\r\n", new byte[] {1, 2, 3}))) {
            final Report r = scan(s);
            assertFalse(r.isComplete());
            assertTrue(r.notChecked().toString(), r.notChecked().get(0).contains("sent compressed (br)"));
            assertFalse(TextReport.of(r).contains("Nothing found."));
        }
    }

    @Test(timeout = 60_000)
    public void aSmallFileThatUnpacksToAHugeOneDoesNoHarm() throws Exception {
        final byte[] bomb = gzip("<p>".repeat(20_000_000));
        try (HostileServer s = new HostileServer(true, (path, host, c) ->
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nContent-Encoding: gzip\r\n", bomb))) {
            assertTrue(scan(s).notChecked().toString().contains("only the first 512 KB were read"));
        }
    }

    @Test
    public void saysThatALongPageWasCut() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.html(c, "<title>x</title>" + "a ".repeat(300_000) + KEY);
            } else {
                HostileServer.missing(c);
            }
        })) {
            final Report r = scan(s);
            assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("only the first 512 KB were read"));
            assertTrue(r.isComplete()); // a limit, not a failure
        }
    }

    @Test
    public void aServerThatHangsUpIsNotClean() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/") && !host.contains("invalid")) {
                HostileServer.html(c, "<title>x</title>");
            }
        })) {
            final Report r = scan(s);
            assertFalse(r.isComplete());
            assertTrue(TextReport.of(r), TextReport.of(r).contains("this scan is not complete"));
            assertTrue(JsonReport.of(r).contains("\"complete\": false"));
        }
    }

    @Test
    public void asksASecondTimeWhereAnAnswerFailed() throws Exception {
        final java.util.Set<String> seen = java.util.concurrent.ConcurrentHashMap.newKeySet();
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            // The first time, one hangs up and one breaks off
            if (path.equals("/key") && seen.add(path)) {
                return;
            }
            if (path.equals("/.git/HEAD") && seen.add(path)) {
                c.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 23\r\n\r\nre".getBytes(StandardCharsets.US_ASCII));
                return;
            }
            if (path.equals("/")) {
                HostileServer.html(c, "<title>x</title><a href=/key>k</a>");
            } else if (path.equals("/key")) {
                HostileServer.html(c, KEY);
            } else if (path.equals("/.git/HEAD")) {
                HostileServer.send(c, "200 OK", "", "ref: refs/heads/master\n".getBytes(StandardCharsets.US_ASCII));
            } else {
                HostileServer.missing(c);
            }
        })) {
            final Report r = scan(s);
            assertTrue(r.notChecked().toString(), r.isComplete());
            assertTrue(has(r, "web.private-key") && has(r, "web.exposed-file"));
        }
    }

    @Test
    public void connectsASecondTimeButNotForEver() throws Exception {
        final java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        final Transport t = new Transport() {
            @Override
            public String host() {
                return "x.onion";
            }

            @Override
            public boolean hasPorts() {
                return true;
            }

            @Override
            public java.net.Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
                calls.incrementAndGet();
                throw new ConnectFailure(port == 22 && calls.get() > 1 ? ConnectFailure.Kind.CLOSED : ConnectFailure.Kind.UNREACHABLE, "x", null);
            }
        };
        final Report once = new Report("x");
        new Scanner(t, new Options(1, 1, 1000, 1, List.of(22), List.of()), x -> { }).scan(List.of(), once);
        assertTrue(once.isComplete());
        assertEquals(2, calls.getAndSet(100));
        final Report r = new Report("x");
        new Scanner(t, new Options(1, 1, 1000, 1, List.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), List.of()), x -> { }).scan(List.of(), r);
        assertFalse(r.isComplete());
        assertEquals(115, calls.get());
    }

    @Test
    public void aPageThatBreaksOffIsNotClean() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) ->
                c.getOutputStream().write("HTTP/1.1 404 No\r\nContent-Type: text/html\r\nContent-Length: 99\r\n\r\nabc".getBytes(StandardCharsets.US_ASCII)))) {
            assertTrue(scan(s).notChecked().get(0).contains("the connection broke"));
        }
    }

    @Test
    public void whatIsSecretStaysOutOfEveryLine() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nX-Backend: 185.220.101.7\r\nServer: Real.Example.com 2\r\n",
                        ("<title>x</title>185.220.101.7 2A01:4F8:0::9 <script src='//real.example.com/a.js'></script>"
                        + "<a href='/p?session=SESSION123&x=%E5%B1%B1%E7%94%B0'>p</a><a href='/185.220.101.7/x'>q</a>")
                        .getBytes(StandardCharsets.UTF_8));
            } else if (path.startsWith("/p") || path.startsWith("/185")) {
                HostileServer.html(c, "Traceback (most recent call last) 2a01:4f8:0:0:0:0:0:9");
            } else {
                HostileServer.missing(c);
            }
        })) {
            final Report r = scan(s, "185.220.101.7", "real.example.com", "2a01:4f8::9", "山田");
            assertTrue(has(r, "own-secret") && has(r, "web.ip-address") && has(r, "web.clearnet-resource") && has(r, "web.stack-trace"));
            for (String t : List.of(TextReport.of(r), JsonReport.of(r))) {
                for (String secret : List.of("185.220", "real.example", "4f8", "SESSION123", "%E5%B1")) {
                    assertFalse(secret + " in " + t, Text.lower(t).contains(Text.lower(secret)));
                }
                assertTrue(t, t.contains("?session=*"));
                for (int i = 1; i <= 3; i++) {
                    assertTrue(t, t.contains("entry " + i + " of your list, in the content"));
                }
            }
        }
    }

    @Test(timeout = 20_000)
    public void aHandshakeThatDripsComesToAnEnd() throws Exception {
        try (HostileServer s = new HostileServer(false, (path, host, c) -> HostileServer.drip(c))) {
            scan(s, true, 1000, 300_000);
            fail("a report on nothing");
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("took too long"));
        }
    }

    @Test(timeout = 20_000)
    public void aScanComesToAnEnd() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            Thread.sleep(200);
            HostileServer.html(c, "<title>x</title>" + KEY + "<a href=" + path + "a><a href=" + path + "b>");
        })) {
            final Report r = scan(s, false, 5000, 3000);
            assertFalse(r.isComplete());
            assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("longer than 1 minute"));
            // What was read is looked at all the same
            assertTrue(has(r, "web.private-key"));
        }
    }

    @Test
    public void followsLinksThatAreNotProperlyWritten() throws Exception {
        for (String link : List.of("/\u65e5\u8a18", "/a|b", "/a b", "/a//b", "http://127.0.0.1:PORT/k#x")) {
            for (String type : List.of("Content-Type: text/html\r\n", "")) {
                try (HostileServer s = new HostileServer(true, (path, host, c) -> {
                    if (path.equals("/")) {
                        HostileServer.send(c, "200 OK", type, ("<html><title>x</title><a href='" + link.replace("PORT", host.replaceAll(".*:", ""))
                                + "'>.</a><img src='http://cdn.example.com/a|b.png'>").getBytes(StandardCharsets.UTF_8));
                    } else if (path.matches("/(%E6%97%A5%E8%A8%98|a%7Cb|a%20b|a//b|k)")) {
                        HostileServer.html(c, KEY);
                    } else {
                        HostileServer.missing(c);
                    }
                })) {
                    final Report r = scan(s);
                    assertTrue(link + type, has(r, "web.private-key"));
                    assertTrue(link + type, has(r, "web.clearnet-resource"));
                }
            }
        }
    }

    @Test
    public void seesHostsInHeadersAndRefreshes() throws Exception {
        for (String header : List.of("Content-Security-Policy: default-src 'self' 'sha256-a.bC/d='; img-src https://*.shop.example.com:443/x data:",
                "Access-Control-Allow-Origin: https://shop.example.com", "Link: <https://shop.example.com/wp-json/>; rel=\"https://api.w.org/\"",
                "Alt-Svc: h2=\"shop.example.com:443\"; ma=2592000", "X-Frame-Options: ALLOW-FROM https://shop.example.com/",
                "Report-To: {\"max_age\":1,\"endpoints\":[{\"url\":\"https://shop.example.com/r\"}]}", "Refresh: 5; url=https://shop.example.com/")) {
            try (HostileServer s = new HostileServer(true, (path, host, c) -> {
                if (path.equals("/")) {
                    HostileServer.send(c, "200 OK", "Content-Type: text/html\r\n" + header + "\r\n", "<title>x</title>".getBytes(StandardCharsets.US_ASCII));
                } else {
                    HostileServer.missing(c);
                }
            })) {
                final Report r = scan(s);
                assertEquals(header + r.groups(), 1, r.groups().size());
                assertTrue(header, has(r, header.startsWith("Refresh") ? "web.clearnet-redirect" : "web.clearnet-header"));
                assertTrue(header, r.groups().get(0).finding().evidence().endsWith("shop.example.com"));
            }
        }
        // Nothing of the clearnet, and a page that only a refresh leads to
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nContent-Security-Policy: default-src 'self' http://127.0.0.1 http://x.onion a.b.c1.onion;"
                        + " report-uri /csp?v=1.2.3\r\nAccess-Control-Allow-Origin: *\r\nAlt-Svc: clear\r\nLink: </a.css>; rel=preload\r\n",
                        "<title>x</title><meta http-equiv=refresh content='0;url=/next'>".getBytes(StandardCharsets.US_ASCII));
            } else if (path.equals("/next")) {
                HostileServer.html(c, KEY);
            } else {
                HostileServer.missing(c);
            }
        })) {
            final Report r = scan(s);
            assertEquals(r.groups().toString(), 1, r.groups().size());
            assertTrue(has(r, "web.private-key"));
        }
    }

    @Test
    public void anAddressThatWasCutIsNotShown() throws Exception {
        // As much is read of /.git/HEAD as tells what it is; let the end be anywhere in the address
        for (int i = 60; i < 110; i++) {
            final String page = " ".repeat(i) + "2a01:4f8:c0c:1234::7 185.220.101.77 ";
            try (HostileServer s = new HostileServer(true, (path, host, c) -> {
                if (path.equals("/.git/HEAD")) {
                    HostileServer.html(c, page);
                } else {
                    HostileServer.missing(c);
                }
            })) {
                final String t = TextReport.of(scan(s, "2a01:4f8:c0c:1234::7", "185.220.101.77"));
                assertFalse(t, t.contains("2a01") || t.contains("185."));
            }
        }
    }

    @Test
    public void saysWhichLinksItCannotFollow() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.html(c, "<title>x</title><a href='http://[x/'>a</a><a href='http://www.127.0.0.1:81/'>b</a><a href=mailto:a@example.com>c</a>");
            } else {
                HostileServer.missing(c);
            }
        })) {
            final String n = scan(s).notChecked().toString();
            assertTrue(n, n.contains("1 link(s) that are no address"));
            assertTrue(n, n.contains("other addresses of the service that pages link to: http://www.127.0.0.1:81"));
        }
    }

    @Test
    public void leavesAloneWhatMayChangeSomethingInEveryCheck() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.html(c, "<title>x</title><a href=/removeitem/4>a</a><a href=/%64elete/5>b</a><a href='/x?deleteid=3'>c</a><a href=/ok/1>d</a>");
            } else {
                HostileServer.missing(c);
            }
        })) {
            final String n = scan(s).notChecked().toString();
            assertTrue(n, n.contains("3 link(s) that may change something: /removeitem/4 | /%64elete/5 | /x?deleteid=*"));
            assertTrue(s.paths.contains("/ok/"));
            assertFalse(s.paths.toString(), s.paths.stream().anyMatch(p -> p.contains("remove") || p.contains("elete")));
        }
    }

    @Test
    public void halfASecretIsNotShownEither() throws Exception {
        for (int i = 20; i < 340; i++) {
            final String x = "t".repeat(i);
            final Report r = new Report("x", List.of("185.220.101.7"));
            r.add(new Finding("web.x", Severity.LOW, x + "185.220.101.7", x + "185.220.101.7", x + "185.220.101.7", ""));
            r.failed(x + "185.220.101.7");
            assertFalse(JsonReport.of(r).contains("185."));
        }
        for (int i = 30; i < 110; i += 1) {
            final String x = "t".repeat(i);
            try (HostileServer s = new HostileServer(true, (path, host, c) -> {
                if (path.equals("/")) {
                    HostileServer.html(c, "<title>" + (host.contains("invalid") ? x + "185.220.101.7" : "") + "</title><a href='/delete/" + x
                            + "185.220.101.7'>x</a><a href='/p;jsessionid=SECRETSESSION'>y</a>");
                } else {
                    HostileServer.html(c, "Traceback (most recent call last)");
                }
            })) {
                final String t = JsonReport.of(scan(s, "185.220.101.7"));
                assertFalse(t, t.contains("185."));
                assertFalse(t, t.contains("SECRETSESSION"));
                assertTrue(t, t.contains("/p;jsessionid=*"));
            }
        }
    }

    @Test
    public void findsWhatIsSecretInAnyEncoding() throws Exception {
        final String name = "\u5c71\u7530\u82b1\u5b50";
        for (String cs : List.of("UTF-8", "Shift_JIS", "EUC-JP", "ISO-2022-JP", "UTF-16")) {
            for (String type : List.of("text/html", "text/html; charset=" + cs)) {
                if (cs.equals("UTF-16") && type.equals("text/html")) {
                    continue; // nothing tells
                }
                encoded(name, type, ("<html><title>x</title>" + name).getBytes(cs));
            }
        }
        encoded(name, "text/html", "<title>x</title>&#23665;&#x7530;&#33457;&#23376;".getBytes(StandardCharsets.US_ASCII));
        encoded(name, "text/html", "<title>x</title><a href='/?n=%E5%B1%B1%e7%94%b0%E8%8A%B1%E5%AD%90'>x</a>".getBytes(StandardCharsets.US_ASCII));
        encoded(name, "text/html", "<title>x</title><a href='/?n=%8ER%93c%89%D4%8Eq'>x</a>".getBytes(StandardCharsets.US_ASCII));
    }

    private static void encoded(String name, String type, byte[] page) throws IOException {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.send(c, "200 OK", "Content-Type: " + type + "\r\n", page);
            } else {
                HostileServer.missing(c);
            }
        })) {
            assertTrue(type + " " + Text.latin1(page), has(scan(s, name), "own-secret"));
        }
    }

    @Test
    public void aFileOfThousandsOfPartsDoesNoHarm() throws Exception {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int i = 0; i < 26_000; i++) {
            b.writeBytes(gzip(""));
        }
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\nContent-Encoding: gzip\r\n", b.toByteArray());
            } else {
                HostileServer.missing(c);
            }
        })) {
            // Unpacked where the stack is large enough, reported where it is not
            assertFalse(has(scan(s), "web.private-key"));
        }
    }

    @Test
    public void saysThatALinkWasTooLong() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) -> {
            if (path.equals("/")) {
                HostileServer.html(c, "<title>x</title><a href=/" + "a/".repeat(1500) + ">x</a><img src=data:image/png;base64," + "A".repeat(5000) + ">");
            } else {
                HostileServer.missing(c);
            }
        })) {
            assertTrue(scan(s).notChecked().toString().contains(": 1 link(s) longer than"));
        }
    }

    /** In a heap of the size that build.gradle sets for tests. */
    @Test(timeout = 60_000)
    public void hugePagesFit() throws Exception {
        final String deep = "/a".repeat(950);
        final StringBuilder addresses = new StringBuilder("<title>x</title>");
        for (int i = 0; i < 30_000; i++) {
            addresses.append(11 + i % 100).append('.').append(i % 250).append('.').append(i / 250).append(".20 ");
        }
        for (int kind = 0; kind < 3; kind++) {
            final int k = kind;
            try (HostileServer s = new HostileServer(true, (path, host, c) -> {
                final StringBuilder b = new StringBuilder(k == 2 ? addresses : "<title>x</title>");
                final String p = path.length() < 10 ? path.replace("/", "") : "x";
                for (int i = 0; b.length() < 500_000; i++) {
                    b.append(k == 1 ? "<a href=" + i + p + ">" : "<a href=/" + p + i + deep + ">");
                }
                HostileServer.html(c, b.toString());
            })) {
                final Report r = scan(s);
                assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("more page(s)"));
                if (k == 2) {
                    assertEquals(50, r.groups().stream().filter(g -> g.finding().id().equals("web.ip-address")).count());
                    assertTrue(r.notChecked().toString().contains("web.ip-address, medium: "));
                }
            }
        }
    }
}
