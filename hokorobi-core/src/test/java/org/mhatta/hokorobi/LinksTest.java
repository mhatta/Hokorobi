package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import java.net.URI;
import java.net.URISyntaxException;

import org.junit.Test;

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
}
