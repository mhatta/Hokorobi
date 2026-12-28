package org.mhatta.hokorobi;

import static org.junit.Assert.assertFalse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Random;

import org.junit.Test;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

/**
 * Scans sites put together at random.  Whatever a server sends, a scan ends
 * with a report that can be read again, and without what is secret.
 */
public class RandomSiteTest {
    private static final int SITES = Integer.getInteger("hokorobi.sites", 400);
    private static final String[] SECRETS = {"185.220.101.7", "real-host.example.com", "\u5c71\u7530\u82b1\u5b50", "2a01:4f8:c0c:1234::7"};
    /* Not half of them either */
    private static final String[] TRACES = {"185.220", "real-host", "\u5c71\u7530", "%e5%b1%b1%e7%94%b0", "2a01:4f8:c0c", "2a01%3a4f8"};
    private static final String[] HEADERS = {"Server: ", "Location: ", "Set-Cookie: a=b; domain=", "X-Powered-By: ", "Via: 1.1 ", "Refresh: 0; url=",
        "Content-Security-Policy: default-src ", "Link: <", "Content-Encoding: ", "Transfer-Encoding: ", "Content-Length: ", "Alt-Svc: h2=\""};
    private static final String[] PARTS = {"<a href='", "'>", "<img src=\"", "\">", "<title>", "</title>", "<base href=", "<style>@import '", "url(",
        "<iframe src=", "<!--", "-->", "<form action=", "<meta http-equiv=refresh content='0;url=", "http://", "https://", "//", "/", "?", "&", "=", ";",
        "#", "%", "%zz", "\0", "\u001b[31m", "\n", "\u65e5\u8a18", "<address>Apache Server at ", " Port 80</address>", "Traceback (most recent call last)",
        "-----BEGIN PRIVATE KEY-----", "UA-1234567-1", "10.0.0.1", "::", "2001:db8::1", "&#x5c71;", "srcset='a 1x, b 2x'", "<meta charset=", "Index of /",
        "session=", "@", "\u202e", "x", "y ", "<div>"};
    private static final int[] STATUS = {200, 200, 200, 301, 404, 500, 204};
    private static final String[] CHARSETS = {"UTF-8", "UTF-8", "UTF-8", "Shift_JIS", "EUC-JP", "UTF-16"};

    private static String secret(Random r) {
        final String s = SECRETS[r.nextInt(SECRETS.length)];
        return switch (r.nextInt(5)) {
            case 0 -> URLEncoder.encode(s, StandardCharsets.UTF_8);
            case 1 -> s.toUpperCase(java.util.Locale.ROOT);
            default -> s;
        };
    }

    private static String text(Random r) {
        final StringBuilder b = new StringBuilder();
        for (int i = r.nextInt(60); i > 0; i--) {
            b.append(PARTS[r.nextInt(PARTS.length)]);
            if (r.nextInt(12) == 0) {
                b.append(secret(r));
            }
            if (r.nextInt(40) == 0) {
                b.append("t".repeat(r.nextInt(400)));
            }
        }
        return b.toString();
    }

    private static byte[] answer(Random r) {
        final ByteArrayOutputStream o = new ByteArrayOutputStream();
        final int status = STATUS[r.nextInt(STATUS.length)];
        final StringBuilder h = new StringBuilder("HTTP/1.1 " + status + " x\r\n");
        if (r.nextInt(5) > 0) {
            h.append("Content-Type: text/html\r\n");
        }
        if (status == 301) {
            h.append("Location: ").append(text(r).replaceAll("[\r\n]", "")).append("\r\n");
        }
        for (int i = r.nextInt(4); i > 0; i--) {
            h.append(HEADERS[r.nextInt(HEADERS.length)]).append((r.nextBoolean() ? secret(r) : text(r)).replaceAll("[\r\n]", "")).append("\r\n");
        }
        o.writeBytes((h + "\r\n").getBytes(StandardCharsets.UTF_8));
        o.writeBytes(text(r).getBytes(Charset.forName(CHARSETS[r.nextInt(CHARSETS.length)])));
        if (r.nextInt(4) == 0) {
            final byte[] junk = new byte[r.nextInt(50)];
            r.nextBytes(junk);
            o.writeBytes(junk);
        }
        return o.toByteArray();
    }

    @Test(timeout = 600_000)
    public void everySiteGivesAReportWithoutSecrets() throws Exception {
        final Options o = new Options(12, 5, 5000, 5, List.of(), List.of(SECRETS));
        for (int i = 0; i < SITES; i++) {
            final int site = 20_000 + i;
            final Report r = new Report("test", o.secrets());
            try (HostileServer s = new HostileServer(true, (path, host, c) ->
                    c.getOutputStream().write(answer(new Random(site * 31L + path.hashCode() + (host.contains("invalid") ? 1 : 0)))))) {
                final Scanner scanner = new Scanner(new LoopbackTransport("127.0.0.1"), o, x -> { });
                try {
                    scanner.scan(List.of(scanner.web(s.port(), false, null)), r);
                } catch (IOException e) {
                    r.failed(e.getMessage()); // not even the first page could be read
                }
                if (i % 4 == 0) {
                    try {
                        final Scanner two = new Scanner(new LoopbackTransport("127.0.0.1"), o, x -> { });
                        final Traits t = two.traits(List.of(two.web(s.port(), false, null)), List.of(), r);
                        Comparison.run(t, t, r);
                    } catch (IOException e) {
                        // nothing to compare
                    }
                }
            } catch (RuntimeException | StackOverflowError e) {
                throw new AssertionError("site " + site, e);
            }
            final String json = JsonReport.of(r);
            new Known(json, List.of());
            final String text = TextReport.of(r);
            // With kanji right beside it, a part of it is part of another name, which is not the secret
            final String all = Text.lower(text + json).replaceAll("real-host\\.example\\.xn--|xn--real-host-", "");
            for (String t : TRACES) {
                assertFalse("site " + site + " shows " + t + ":\n" + text, all.contains(t));
            }
            assertFalse("site " + site + ":\n" + text, text.chars().anyMatch(ch -> ch < ' ' && ch != '\n' || ch == 0x7F || ch == 0x202E));
        }
    }
}
