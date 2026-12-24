package org.mhatta.hokorobi.http;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;

import org.junit.Test;
import org.mhatta.hokorobi.LoopbackTransport;

public class HttpClientTest {
    private static Response read(String s, int max) throws IOException {
        return HttpClient.read(URI.create("http://x/"), new ByteArrayInputStream(s.getBytes(StandardCharsets.ISO_8859_1)), max);
    }

    @Test
    public void readsChunks() throws IOException {
        final Response r = read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 100);
        assertEquals("abcde", r.text());
        assertFalse(r.truncated());
        assertEquals("abcd", read("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n", 4).text());
    }

    @Test
    public void readsToTheLimitOrTheEnd() throws IOException {
        assertEquals("abc", read("HTTP/1.0 200 OK\n\nabc", 3).text());
        assertFalse(read("HTTP/1.0 200 OK\n\nabc", 3).truncated());
        assertTrue(read("HTTP/1.0 200 OK\n\nabcd", 3).truncated());
        assertTrue(read("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 100).truncated());
        assertArrayEquals(new byte[0], read("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nabc", 100).body());
    }

    @Test
    public void passesOverInformationalAnswers() throws IOException {
        assertEquals(204, read("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", 9).status());
    }

    @Test
    public void refusesWhatIsNotHttp() {
        for (String s : new String[] {"SSH-2.0-x\r\n", "", "HTTP/1.1 abc\r\n\r\n", "HTTP/1.1 200 OK\r\nx: " + "y".repeat(70_000)}) {
            try {
                read(s, 10);
                fail(s.substring(0, Math.min(20, s.length())));
            } catch (IOException e) {
                // as it should be
            }
        }
    }

    @Test(timeout = 10_000)
    public void aSlowServerDoesNotHoldTheScan() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            final Thread t = new Thread(() -> {
                try (Socket s = server.accept()) {
                    while (true) {
                        s.getOutputStream().write('H');
                        s.getOutputStream().flush();
                        Thread.sleep(100);
                    }
                } catch (IOException | InterruptedException e) {
                    // the client gave up
                }
            });
            t.setDaemon(true);
            t.start();
            final HttpClient c = new HttpClient(new LoopbackTransport("127.0.0.1"), server.getLocalPort(), false, null, 1000);
            try {
                c.get("/", 100);
                fail();
            } catch (IOException e) {
                // as it should be
            }
        }
    }

    @Test
    public void putsNothingIntoARequestThatIsNotAPath() throws IOException {
        final HttpClient c = new HttpClient(new LoopbackTransport("127.0.0.1"), 1, false, null, 1000);
        for (String p : new String[] {"/a b", "/a\r\nX: y", "http://example.com/"}) {
            try {
                c.get(p, 1);
                fail(p);
            } catch (IllegalArgumentException e) {
                // as it should be
            }
        }
    }
}
