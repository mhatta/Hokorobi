package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.Test;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

public class LinksTest {
    private static void is(String expected, String ref) throws URISyntaxException {
        assertEquals(ref, expected, String.valueOf(Links.resolve(URI.create("http://x.onion/a/b?c"), ref)));
    }

    @Test
    public void readsReferencesAsBrowsersDo() throws URISyntaxException {
        is("http://x.onion/%E6%97%A5%E8%A8%98.html", "/\u65e5\u8a18.html");
        is("http://x.onion/a/%F0%9F%98%80", "\ud83d\ude00");
        is("http://x.onion/a%7Cb?q=%7B1%7D%5B%5D", "/a|b?q={1}[]");
        is("http://x.onion/a/100%25", "100%");
        is("http://x.onion/%E5%B1%b1", "/%E5%B1%b1");
        is("http://x.onion/a%20b", " /a b\n");
        is("http://x.onion/a/b?x=1", "?x=1");
        is("http://x.onion/c", "../../../c");
        is("http://x.onion/", "/..");
        is("http://x.onion/c", "\\c");
        is("http://my_cdn.example.com/i.png", "//my_cdn.example.com/i.png#x");
        is("https://example.com/", "https://example.com");
        is("http://xn--wgv71a119e.jp/", "http://\u65e5\u672c\u8a9e.jp/");
        is("http://[2a01:4f8::1]:81/x", "http://[2a01:4f8::1]:81/x");
        is("mailto:a@example.com", "mailto:a@example.com");
        is("javascript:alert(%221%22)", "javascript:alert(\"1\")");
        is("http://x.onion/a//b", "/a//b");
        is("http://x.onion/a/%E6%97%A5%E8%A8%98:1", "\u65e5\u8a18:1");
        is("http://x.onion/a/c", "http:c");
        is("https://c/", "https:c");
        is("http://example.com/", "///example.com");
        is("http://x.onion/c", "/%2e%2E/c");
        assertNull(Links.resolve(URI.create("http://x.onion/"), "#top"));
        assertNull(Links.resolve(URI.create("http://x.onion/"), " "));
        for (String s : new String[] {"http://[x/", "http://a b/"}) {
            try {
                fail(s + " -> " + Links.resolve(URI.create("http://x.onion/"), s));
            } catch (URISyntaxException e) {
                // as it should be
            }
        }
    }

    /* Browsers leave some characters as they are that Hokorobi encodes: servers take them for the same */
    private static String same(String address) {
        final Matcher m = Pattern.compile("%([2-7][0-9A-Fa-f])").matcher(address.replace("%25", "%"));
        return Text.lower(m.replaceAll(x -> Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(x.group(1), 16)))))
                .replaceFirst("^(http://[^/]*):80/", "$1/").replaceFirst("^(https://[^/]*):443/", "$1/");
    }

    /** With a table that tools/links.js wrote. */
    @Test
    public void agreesWithTheUrlStandard() throws Exception {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(LinksTest.class.getResourceAsStream("links.tsv"), StandardCharsets.US_ASCII))) {
            int n = 0;
            for (String l = in.readLine(); l != null; l = in.readLine(), n++) {
                final String[] c = Pattern.compile("\\\\u([0-9a-f]{4})").matcher(l)
                        .replaceAll(m -> Matcher.quoteReplacement(m.group(1).equals("0009") ? "\\t" : String.valueOf((char) Integer.parseInt(m.group(1), 16))))
                        .split("\t", -1);
                final URI base = URI.create(c[0]);
                final URI u = Links.resolve(base, c[1].replace("\\t", "\t"));
                assertEquals(l, same(c[2]), same(u == null ? base.toString() : u.toString()));
            }
            assertEquals(1500, n);
        }
    }

    @Test
    public void readsRefreshes() throws Exception {
        for (String s : new String[] {"0;url=/c", "5; URL='/c'x", "0 , \"/c\"", "3 /c", ";url = /c"}) {
            assertEquals(s, "[http://x.onion/c]", Links.refreshes(page("Refresh: " + s, "")).toString());
        }
        assertEquals("[]", Links.refreshes(page("Refresh: 5", "")).toString());
        assertEquals("[http://x.onion/c]", Links.refreshes(page("X: y", "<title>x</title><META HTTP-EQUIV=Refresh CONTENT='0; url=c'>")).toString());
        assertEquals("[]", Links.refreshes(page("X: y", "<title>refresh</title><meta name=refresh content='0; url=c'>")).toString());
    }

    private static Response page(String header, String body) throws Exception {
        try (HostileServer s = new HostileServer(true, (path, host, c) ->
                HostileServer.send(c, "200 OK", "Content-Type: text/html\r\n" + header + "\r\n", body.getBytes(StandardCharsets.UTF_8)))) {
            return new HttpClient(new LoopbackTransport("127.0.0.1"), s.port(), false, "x.onion", 5000).get("/", 10_000);
        }
    }
}
