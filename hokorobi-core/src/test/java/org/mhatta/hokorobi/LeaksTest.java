package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.zip.GZIPOutputStream;

import org.junit.Test;
import org.mhatta.hokorobi.report.TextReport;

/** The checks that came with 0.4.0: each finds its mistake, and leaves what only looks like one. */
public class LeaksTest {
    private static final String HOST = "shop.onion.test";

    private static Report scan(int port) throws IOException {
        final Report r = new Report("test");
        final Scanner s = new Scanner(new LoopbackTransport("127.0.0.1"), Options.defaults(), x -> { });
        s.scan(List.of(s.web(port, false, HOST)), r);
        return r;
    }

    private static String ids(Report r) {
        return r.groups().stream().map(g -> g.finding().severity() + " " + g.finding().id()).collect(Collectors.toCollection(TreeSet::new)).toString();
    }

    private static TestSite site(String front) throws IOException {
        return new TestSite(0).html("/", "<title>x</title>" + front);
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    public void whatWasLeftBehind() throws Exception {
        try (TestSite s = site("<a href=/view.php?id=1>v</a>").html("/view.php?id=1", "v")) {
            s.put("/wp-config.php.bak", "", b("<?php define('DB_PASSWORD', 'geheim');"));
            s.put("/view.php~", "", b("<?php include 'db.php';"));
            s.put("/dump.sql", "", b("-- MySQL dump 10.13  Distrib 8.0\n"));
            s.put("/backup.zip", "", b("PK\3\4xxxx"));
            s.put("/.vscode/sftp.json", "", b("{\"name\": \"x\", \"host\": \"203.0.114.9\"}"));
            s.put("/docker-compose.yml", "", b("version: '3'\nservices:\n  web:\n"));
            s.put("/.ssh/id_ed25519", "", b("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE"));
            s.put("/.git-credentials", "", b("https://hanako:geheim@git.example.net\n"));
            s.put("/.bash_history", "", b("cd /var/www\nsudo vim x\nexit\n"));
            final Report r = scan(s.port());
            assertEquals(TextReport.of(r), 9, r.groups().stream().filter(g -> g.finding().id().equals("web.exposed-file")).count());
            assertFalse(TextReport.of(r).contains("geheim"));
        }
        // A site that answers everything with a page of its own, in HTML and in Markdown
        for (String page : List.of("<!doctype html><p>services:\n cd /x\nls\nCREATE TABLE</p>", "# Not here\n\nTry again.")) {
            try (TestSite s = site("")) {
                s.raw("404", "HTTP/1.1 200 OK\r\nContent-Type: text/" + (page.startsWith("<") ? "html" : "plain") + "\r\n\r\n" + page);
                final Report r = scan(s.port());
                assertEquals(TextReport.of(r), "[]", ids(r));
            }
        }
    }

    @Test
    public void wordpress() throws Exception {
        final String rest = "{\"name\":\"x\",\"description\":\"\",\"url\":\"http:\\/\\/" + HOST + "\",\"home\":\"http:\\/\\/%s\",\"gmt_offset\":\"%s\",\"timezone_string\":\"%s\",\"namespaces\":[\"wp\\/v2\"]}";
        try (TestSite s = site("<script src=/wp-includes/js/x.js></script>").put("/wp-includes/js/x.js", "Content-Type: text/javascript\r\n", b("x"))) {
            s.put("/wp-json/", "Content-Type: application/json\r\n", b(String.format(rest, HOST, "0", "")));
            s.raw("/xmlrpc.php", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            assertEquals("[]", ids(scan(s.port())));
            s.put("/wp-json/", "Content-Type: application/json\r\n", b(String.format(rest, "blog.example.net", "9", "Asia\\/Tokyo")));
            s.put("/wp-json/wp/v2/users", "Content-Type: application/json\r\n", b("[{\"id\":1,\"name\":\"H\",\"slug\":\"hanako\"}]"));
            s.raw("/?author=1", "HTTP/1.1 301 Moved\r\nLocation: http://" + HOST + "/author/hanako/\r\nContent-Length: 0\r\n\r\n");
            s.raw("/xmlrpc.php", "HTTP/1.1 405 Method Not Allowed\r\n\r\nXML-RPC server accepts POST requests only.");
            final Report r = scan(s.port());
            assertEquals("[LOW web.time-zone, MEDIUM web.clearnet-name, MEDIUM web.user-names, MEDIUM web.xmlrpc]", ids(r));
            assertFalse(TextReport.of(r).contains("okyo"));
        }
    }

    @Test
    public void addressesThatNoPageLinksTo() throws Exception {
        try (TestSite s = site("<link rel=canonical href='http://" + HOST + "/'><a rel=noopener href=https://www.example.net/>a link is fine</a>")) {
            s.put("/robots.txt", "Content-Type: text/plain\r\n", b("User-agent: *\nDisallow: /x\nSitemap: http://" + HOST + "/s.xml\n"));
            assertEquals("[]", ids(scan(s.port())));
            s.put("/robots.txt", "Content-Type: text/plain\r\n", b("User-agent: *\nSitemap: https://www.example.net/s.xml\n"));
            assertEquals("[MEDIUM web.clearnet-name]", ids(scan(s.port())));
            s.html("/", "<link rel=canonical href='https://www.example.net/'>").html("/robots.txt", "Sitemap: https://no.example.net/");
            final Report r = scan(s.port());
            assertEquals("[MEDIUM web.clearnet-name]", ids(r));
            assertEquals("link canonical: www.example.net", r.groups().get(0).finding().evidence());
        }
    }

    @Test
    public void redirectsWithTheServersOwnName() throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, socket) -> {
            // Without a Host header, HostileServer gives the whole request
            if (path.equals("/icons") && host.startsWith("GET")) {
                HostileServer.send(socket, "301 Moved", "Location: http://vps7.example.com/icons/\r\n", new byte[0]);
            } else if (path.equals("/dir/x")) {
                HostileServer.send(socket, "302 Found", "Location: http://" + HOST + ":8080/dir/\r\n", new byte[0]);
            } else if (path.equals("/")) {
                HostileServer.html(socket, "<title>x</title><a href=/dir/x>x</a>");
            } else {
                HostileServer.missing(socket);
            }
        })) {
            final Report r = scan(s.port());
            assertEquals(TextReport.of(r), "[HIGH web.redirect-name, LOW web.redirect-port]", ids(r));
        }
    }

    @Test
    public void cookiesOfALoadBalancer() throws Exception {
        try (TestSite s = new TestSite(0)) {
            // 185.220.101.7 and 10.1.1.100 with their bytes the other way round
            for (String[] c : new String[][] {{"BIGipServerweb=" + (185L | 220L << 8 | 101L << 16 | 7L << 24) + ".20480.0000", "[HIGH web.encoded-address]"},
                {"BIGipServerweb=1677787402.36895.0000", "[LOW web.encoded-address]"}, {"v=1234567890.123", "[]"}}) {
                s.put("/", "Content-Type: text/html\r\nSet-Cookie: " + c[0] + "; path=/\r\n", b("<title>x</title>"));
                assertEquals(c[0], c[1], ids(scan(s.port())));
            }
        }
    }

    private static HostileServer clock(long secondsAhead, long gzipAhead) throws IOException {
        return new HostileServer(true, (path, host, socket) -> {
            final ZonedDateTime now = ZonedDateTime.now(ZoneOffset.UTC).plusSeconds(secondsAhead);
            final ByteArrayOutputStream z = new ByteArrayOutputStream();
            try (GZIPOutputStream g = new GZIPOutputStream(z)) {
                g.write(b("<title>x</title>"));
            }
            final byte[] body = z.toByteArray();
            final long t = now.toEpochSecond() + gzipAhead;
            for (int i = 0; i < 4; i++) {
                body[4 + i] = (byte) (gzipAhead == 0 ? 0 : t >> 8 * i);
            }
            HostileServer.send(socket, path.equals("/") ? "200 OK" : "404 Not Found", "Content-Type: text/html\r\nContent-Encoding: gzip\r\nDate: "
                    + DateTimeFormatter.RFC_1123_DATE_TIME.format(now) + "\r\n", body);
        });
    }

    @Test
    public void clocks() throws Exception {
        for (long[] c : new long[][] {{0, 0, 0}, {5, 1, 0}, {-3, -100_000, 0}, {100, 0, 1}, {-4000, 0, 1}, {0, 9 * 3600, 2}, {0, -(3 * 3600 + 1800), 2}, {0, 700, 0}}) {
            try (HostileServer s = clock(c[0], c[1])) {
                assertEquals(c[0] + " " + c[1], c[2] == 0 ? "[]" : c[2] == 1 ? "[LOW web.clock]" : "[LOW web.time-zone]", ids(scan(s.port())));
            }
        }
    }

    @Test
    public void timesOnPages() throws Exception {
        for (String t : List.of("<time datetime='2026-12-28T10:11:12+09:00'>", "Mon, 28 Dec 2026 10:11:12 +0900", "2026-12-28 10:11:12 -0500", "2026-12-28T10:11-03:30")) {
            try (TestSite s = site(t)) {
                assertEquals(t, "[LOW web.time-zone]", ids(scan(s.port())));
            }
        }
        try (TestSite s = site("2026-12-28T10:11:12Z 2026-12-28T10:11:12+00:00 Mon, 28 Dec 2026 10:11:12 +0000, 2026-12-28 10:11-12:30, 2026-12-28 10-12")) {
            assertEquals("[]", ids(scan(s.port())));
        }
    }

    @Test
    public void sourceMapsAndPaths() throws Exception {
        try (TestSite s = site("<script src=/a.js></script><script src=/jquery.min.js></script>")) {
            s.put("/a.js", "Content-Type: text/javascript\r\n", b("x()\n//# sourceMappingURL=a.js.map"));
            s.put("/jquery.min.js", "Content-Type: text/javascript\r\n", b("x()\n//# sourceMappingURL=jquery.min.map"));
            s.put("/jquery.min.map", "Content-Type: application/json\r\n", b("{\"version\":3,\"sources\":[\"jquery.js\"]}"));
            assertEquals("[]", ids(scan(s.port())));
            s.put("/a.js.map", "Content-Type: application/json\r\n", b("{\"version\":3,\"sources\":[\"/home/hanako/src/a.ts\"]}"));
            final Report r = scan(s.port());
            assertEquals("[LOW web.source-map, MEDIUM web.local-path]", ids(r));
            assertFalse(TextReport.of(r).contains("hanako"));
        }
    }

    /** Development builds have such a line.  It is no address on the web. */
    @Test
    public void aSourceMapThatIsNoAddress() throws Exception {
        for (String map : List.of("webpack:///a.js.map", "mailto:x", "//", "http://", "data:application/json,x", "javascript:x")) {
            try (TestSite s = site("<script src=/a.js></script>")) {
                s.put("/a.js", "Content-Type: text/javascript\r\n", b("x()\n//# sourceMappingURL=" + map));
                final Report r = scan(s.port());
                assertEquals(map, "[]", ids(r));
                assertTrue(map + r.notChecked(), r.isComplete());
            }
        }
    }

    /** Where reading stopped, the half of a secret must not get through. */
    @Test
    public void halfASecretAtTheEndOfWhatWasRead() throws Exception {
        final String secret = "real-host.example.com";
        final Options d = Options.defaults();
        for (int kind = 0; kind < 3; kind++) {
            try (TestSite s = new TestSite(0)) {
                final String before = kind == 0 ? "x@" : kind == 1 ? "<link rel=canonical href=https://" : "Sitemap: https://";
                final int limit = kind == 2 ? 64 * 1024 : 512 * 1024;
                final String start = "<title>x</title>\n";
                for (int cut = 9; cut < secret.length(); cut += 3) {
                    final int fill = limit - cut - before.length();
                    if (kind < 2) {
                        s.html("/", start + " ".repeat(fill - start.length()) + before + secret + "/ more");
                    } else {
                        s.html("/", start).put("/robots.txt", "Content-Type: text/plain\r\n", b(" ".repeat(fill - 1) + "\n" + before + secret + "/ more"));
                    }
                    final Report r = new Report("test", List.of(secret));
                    final Scanner q = new Scanner(new LoopbackTransport("127.0.0.1"), new Options(d.maxPages(), d.maxFiles(), d.timeoutMillis(), d.maxMinutes(),
                            List.of(), List.of(secret)), x -> { });
                    q.scan(List.of(q.web(s.port(), false, HOST)), r);
                    assertFalse(kind + " " + cut + TextReport.of(r), TextReport.of(r).contains("real-host"));
                }
            }
        }
    }

    @Test
    public void contacts() throws Exception {
        try (TestSite s = site("<a href='mailto:hanako@mail.example.net?subject=x'>m</a> logo@2x.png a@b someone@example.com 0x52908400098527886E0F7030069857D2E4169EE7")) {
            final Report r = scan(s.port());
            assertEquals("[INFO web.mail-address, INFO web.payment-address]", ids(r));
            assertFalse(TextReport.of(r).contains("hanako"));
            assertTrue(TextReport.of(r).contains("at mail.example.net"));
        }
    }

    @Test
    public void aVideoWithItsHeaderAtTheEnd() throws Exception {
        final byte[] video = LeaksTest.class.getResourceAsStream("check/position.mp4").readAllBytes();
        final byte[] big = new byte[1024 * 1024];
        System.arraycopy(video, 0, big, 0, 32); // ftyp
        System.arraycopy(video, 32, big, big.length - video.length + 32, video.length - 32);
        for (boolean ranges : new boolean[] {true, false}) {
            final int[] asked = new int[1];
            try (HostileServer s = new HostileServer(true, (path, host, socket) -> {
                if (path.equals("/")) {
                    HostileServer.html(socket, "<title>x</title><video src=/v.mp4></video>");
                } else if (path.equals("/v.mp4")) {
                    final boolean end = ranges && asked[0]++ > 0;
                    HostileServer.send(socket, end ? "206 Partial Content" : "200 OK", "Content-Type: video/mp4\r\n",
                            end ? java.util.Arrays.copyOfRange(big, big.length - 512 * 1024, big.length) : big);
                } else {
                    HostileServer.missing(socket);
                }
            })) {
                final Report r = scan(s.port());
                assertEquals(ranges ? "[HIGH web.video-metadata, LOW web.video-metadata]" : "[]", ids(r));
                assertEquals(!ranges, r.notChecked().toString().contains("the metadata of the video"));
            }
        }
    }
}
