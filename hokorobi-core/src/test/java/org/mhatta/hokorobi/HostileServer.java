package org.mhatta.hokorobi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** A server on 127.0.0.1 that answers as badly as it is told to. */
public final class HostileServer implements AutoCloseable {
    /** Gets the path and the Host header; what it does with the socket is its own affair. */
    public interface Behaviour {
        void answer(String path, String host, Socket s) throws IOException, InterruptedException;
    }

    private final ServerSocket server = new ServerSocket(0, 50, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
    public final List<String> paths = new CopyOnWriteArrayList<>();

    /** @param http whether to read a request first */
    public HostileServer(boolean http, Behaviour b) throws IOException {
        final Thread t = new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    final Socket s = server.accept();
                    final Thread c = new Thread(() -> serve(http, b, s), "hostile connection");
                    c.setDaemon(true);
                    c.start();
                } catch (IOException e) {
                    return;
                }
            }
        }, "hostile server");
        t.setDaemon(true);
        t.start();
    }

    private void serve(boolean http, Behaviour b, Socket s) {
        try (s) {
            String path = "";
            String host = "";
            if (http) {
                final ByteArrayOutputStream r = new ByteArrayOutputStream();
                while (!r.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) {
                    final int c = s.getInputStream().read();
                    if (c < 0) {
                        return;
                    }
                    r.write(c);
                }
                final String q = r.toString(StandardCharsets.ISO_8859_1);
                path = q.split(" ")[1];
                host = q.replaceFirst("(?s).*\r\nHost: ([^\r]*)\r\n.*", "$1");
                paths.add(path);
            }
            b.answer(path, host, s);
        } catch (IOException | InterruptedException e) {
            // the client went away
        }
    }

    public int port() {
        return server.getLocalPort();
    }

    @Override
    public void close() throws IOException {
        server.close();
    }

    static void send(Socket s, String status, String headers, byte[] body) throws IOException {
        s.getOutputStream().write(TestSite.answer(status, headers, body));
        s.getOutputStream().flush();
    }

    static void html(Socket s, String body) throws IOException {
        send(s, "200 OK", "Content-Type: text/html\r\n", body.getBytes(StandardCharsets.UTF_8));
    }

    static void missing(Socket s) throws IOException {
        send(s, "404 Not Found", "Content-Type: text/plain\r\n", new byte[] {'n', 'o'});
    }

    /** A TLS record that never ends, a byte at a time. */
    public static void drip(Socket s) throws IOException, InterruptedException {
        s.getOutputStream().write(new byte[] {0x16, 3, 3, 0x40, 0});
        while (true) {
            s.getOutputStream().write(2);
            s.getOutputStream().flush();
            Thread.sleep(100);
        }
    }
}
