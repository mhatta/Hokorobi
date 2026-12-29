package org.mhatta.hokorobi.http;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.LoopbackTransport;
import org.mhatta.hokorobi.Transport;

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
        assertTrue(read("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", 100).broken());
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

    /* What each request gets, in turn; "" closes the connection, and so does what ends in "!" after it was sent */
    private static final class Script implements Transport, AutoCloseable {
        private final ServerSocket server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        private final java.util.Deque<String> answers = new java.util.concurrent.ConcurrentLinkedDeque<>();
        private final List<String> requests = new java.util.concurrent.CopyOnWriteArrayList<>();
        private int connections;

        Script(String... answers) throws IOException {
            this.answers.addAll(List.of(answers));
            final Thread t = new Thread(() -> {
                while (!server.isClosed()) {
                    try (Socket s = server.accept()) {
                        final BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.ISO_8859_1));
                        boolean open = true;
                        while (open) {
                            final StringBuilder b = new StringBuilder();
                            String l = in.readLine();
                            for (; l != null && !l.isEmpty(); l = in.readLine()) {
                                b.append(l).append('\n');
                            }
                            if (l == null) {
                                break;
                            }
                            requests.add(b.toString());
                            final String a = this.answers.poll();
                            open = a != null && !a.isEmpty() && !a.endsWith("!");
                            s.getOutputStream().write((a == null ? "" : a.replaceFirst("!$", "")).getBytes(StandardCharsets.ISO_8859_1));
                            s.getOutputStream().flush();
                        }
                    } catch (IOException e) {
                        // the client hung up
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        @Override
        public String host() {
            return "example.i2p";
        }

        @Override
        public boolean hasPorts() {
            return false;
        }

        @Override
        public boolean keepsConnections() {
            return true;
        }

        @Override
        public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
            connections++;
            return new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort());
        }

        @Override
        public void close() throws IOException {
            server.close();
        }
    }

    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private static String texts(Script s, int max, int n) throws IOException {
        final HttpClient c = new HttpClient(s, 80, false, null, 2000);
        final StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append(c.get("/" + i, max).text()).append(' ');
        }
        return b + String.valueOf(s.connections);
    }

    @Test
    public void asksAgainOverTheSameConnection() throws IOException {
        try (Script s = new Script(OK, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: y\r\n\r\n",
                "HTTP/1.1 304 Not Modified\r\n\r\n", "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found", OK)) {
            // Of the error page, two letters were asked for, and all were read
            assertEquals("ok ab  no ok 2", texts(s, 2, 5));
            assertTrue(s.requests.get(0), s.requests.get(0).contains("Connection: keep-alive"));
        }
    }

    @Test
    public void takesANewConnectionWhereTheOldOneIsOfNoUse() throws IOException {
        try (Script s = new Script(OK + "!", OK, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde", OK, OK + "and more", OK)) {
            // Closed by the server; read in part; more than was announced
            assertEquals("ok ok ab ok ok ok 4", texts(s, 2, 6));
        }
    }

    @Test
    public void anAnswerWithoutAnEndIsAskedForInTheOldWay() throws IOException {
        final String endless = "HTTP/1.1 200 OK\r\n\r\nabc";
        try (Script s = new Script(endless, endless + "!", endless, endless + "!", endless, endless + "!", endless + "!", endless + "!")) {
            assertEquals("abc abc abc abc abc 8", texts(s, 10, 5));
            assertTrue(s.requests.get(1), s.requests.get(1).contains("Connection: close"));
            assertEquals("and no longer tried", 8, s.requests.size());
        }
    }

    @Test
    public void headersOfOurOwn() throws IOException {
        try (Script s = new Script(OK)) {
            final HttpClient c = new HttpClient(s, 80, false, null, 2000);
            c.get("/", 10, java.util.Map.of("X-I2P-DestB32", "abc"));
            assertTrue(s.requests.get(0), s.requests.get(0).contains("\nX-I2P-DestB32: abc\n"));
            try {
                c.get("/", 10, java.util.Map.of("X", "a\r\nY: b"));
                fail();
            } catch (IllegalArgumentException e) {
                // as it should be
            }
        }
    }
}
