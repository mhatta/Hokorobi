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

/** The servers of the audit of 0.1.0: each made it say less than the truth, or not end. */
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
