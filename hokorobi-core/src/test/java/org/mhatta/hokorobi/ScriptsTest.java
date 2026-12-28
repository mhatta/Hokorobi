package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.junit.Test;

/** Addresses in scripts: those that are used, those that only stand there, and those that are none. */
public class ScriptsTest {
    private static final String HOST = "shop.onion.test";

    /* A script as a file of its own */
    private static String found(String script) throws IOException {
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title><script src=/main.js></script>");
            s.put("/main.js", "Content-Type: text/javascript\r\n", script.getBytes(StandardCharsets.UTF_8));
            return found(s);
        }
    }

    private static String found(TestSite s) throws IOException {
        final Report r = new Report("test");
        final Scanner c = new Scanner(new LoopbackTransport("127.0.0.1"), Options.defaults(), x -> { });
        c.scan(List.of(c.web(s.port(), false, HOST)), r);
        return r.groups().stream().map(g -> g.finding().severity() + " " + g.finding().id() + " " + g.finding().evidence())
                .collect(Collectors.toCollection(TreeSet::new)).toString();
    }

    @Test
    public void whereScriptsGo() throws Exception {
        for (String s : List.of(
                "fetch('https://api.shop.net/v1')",
                "await fetch(`https://api.shop.net/v1/${id}`)",
                "new WebSocket(\"wss://api.shop.net/live\")",
                "var u = 'ws://api.shop.net:8080/'",
                "new EventSource('//api.shop.net/events')",
                "x.open('GET', 'https://api.shop.net/')",
                "x.open(\"POST\",\"//api.shop.net/\",!0)",
                "$.getJSON('https://api.shop.net/x')",
                "axios.post( 'https://api.shop.net/x', y)",
                "navigator.sendBeacon('https://api.shop.net/x')",
                "import a from 'https://api.shop.net/a.js'",
                "import('https://api.shop.net/a.js')",
                "i.src = 'https://api.shop.net/p.gif'",
                "window.location.href='https://api.shop.net/'",
                "const o={apiUrl:\"https://API.shop.net\"}",
                "axios.defaults.baseURL = 'https://api.shop.net/'",
                "NEXT_PUBLIC_API_URL:\"https://api.shop.net\"",
                "var x = {\"ajax_url\":\"https:\\/\\/api.shop.net\\/wp-admin\\/admin-ajax.php\"}",
                "e({\"endpoint\":\"https:\\u002F\\u002Fapi.shop.net\\u002F\"})")) {
            assertEquals(s, "[MEDIUM web.clearnet-script api.shop.net]", found(s));
        }
        assertEquals("[MEDIUM web.clearnet-script 198.51.99.7]", found("fetch('http://198.51.99.7:3000/')"));
    }

    @Test
    public void iceServers() throws Exception {
        assertEquals("[MEDIUM web.webrtc-server stun.shop.net, MEDIUM web.webrtc-server turn.shop.net]",
                found("new RTCPeerConnection({iceServers:[{urls:'stun:stun.shop.net:3478'},{urls:\"turns:turn.shop.net?transport=tcp\"}]})"));
        assertEquals("[]", found("go('turn:left'); say('stun: him'); x = 'turn:" + HOST + ":3478'"));
    }

    @Test
    public void addressesThatOnlyStandThere() throws Exception {
        assertEquals("[INFO web.script-address lib.author.net]", found("throw Error('see ' + 'https://lib.author.net/errors/12')"));
        // Used in one place: that is what counts
        assertEquals("[MEDIUM web.clearnet-script lib.author.net]", found("a='https://lib.author.net/1';fetch('https://lib.author.net/2')"));
        // The site links to it for everyone to see
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title><a href=https://lib.author.net/>friends</a><script>a='https://lib.author.net/1'</script>");
            assertEquals("[]", found(s));
        }
    }

    @Test
    public void whatIsNoLeak() throws Exception {
        for (String s : List.of(
                "document.createElementNS('http://www.w3.org/2000/svg','svg')",
                "e('https://reactjs.org/docs/error-decoder.html?invariant='+c)",
                "fetch('/api/x'); fetch('//')",
                "fetch('http://" + HOST + "/api'); new WebSocket('ws://" + HOST + "/')",
                "fetch('http://localhost:3000/'); fetch('http://127.0.0.1:3000/')",
                "fetch('http://example.com/'); api='https://api.example.test/'",
                "fetch('http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/')",
                "new URL('http://a/c%20d?a=1'); new URL('http://x')",
                "fetch(`https://${host}/x`); /^https?:\\/\\//.test(u); a = \"//comment.net\"",
                "// https://lib.author.net/licence")) {
            assertEquals(s, "[]", found(s));
        }
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title><script type=application/ld+json>{\"url\":\"https://api.shop.net\"}</script><p>fetch('https://api.shop.net/')</p>"
                    + "<script src=/js/jquery.min.js></script>");
            s.put("/js/jquery.min.js", "Content-Type: text/javascript\r\n", "a='https://api.shop.net/'".getBytes(StandardCharsets.UTF_8));
            assertEquals("[]", found(s));
        }
    }

    @Test
    public void scriptsInPages() throws Exception {
        try (TestSite s = new TestSite(0)) {
            s.html("/", "<title>x</title><script>fetch('https://api.shop.net/')</script><script type=application/json>{\"apiBase\":\"https://b.shop.net\"}</script>");
            assertEquals("[MEDIUM web.clearnet-script api.shop.net, MEDIUM web.clearnet-script b.shop.net]", found(s));
        }
    }

    /** What a server sends to keep the scan busy. */
    @Test(timeout = 60_000)
    public void hostileScripts() throws Exception {
        for (String s : List.of("\"", "\"//", "\"https://a", "\"https://a.b/", "api", "api_url:", "\"stun:a.", "\\/", " ", "fetch(", ".open('GET',", "a.")) {
            assertFalse(found(s.repeat(500_000 / s.length())).contains("HIGH"));
            assertFalse(found("fetch(" + s.repeat(400_000 / s.length()) + "'https://").contains("HIGH"));
        }
    }
}
