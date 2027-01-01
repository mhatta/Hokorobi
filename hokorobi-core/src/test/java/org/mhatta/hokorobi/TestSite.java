package org.mhatta.hokorobi;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/** A small web server on 127.0.0.1, with every mistake or with none. */
public final class TestSite implements AutoCloseable {
    /** The example key of the Bitcoin wiki's page on the format. */
    public static final String WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";

    private final ServerSocket server;
    private final Thread acceptor;
    private final Map<String, byte[]> answers = new ConcurrentHashMap<>();
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private volatile byte[] otherHost;
    private volatile String ownHost;
    private volatile boolean repeating;
    private volatile long delayMillis;

    public TestSite(int port) throws IOException {
        server = new ServerSocket(port, 50, InetAddress.getByAddress(new byte[] {127, 0, 0, 1}));
        acceptor = new Thread(this::serve, "test site");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    public int port() {
        return server.getLocalPort();
    }

    public List<String> requests() {
        return requests;
    }

    public TestSite put(String path, String headers, byte[] body) {
        answers.put(path, answer("200 OK", headers, body));
        return this;
    }

    public TestSite html(String path, String body) {
        return put(path, "Content-Type: text/html; charset=utf-8\r\n", body.getBytes(StandardCharsets.UTF_8));
    }

    public TestSite raw(String path, String answer) {
        answers.put(path, answer.getBytes(StandardCharsets.ISO_8859_1));
        return this;
    }

    /** Error pages show the headers of the request from now on. */
    public TestSite repeatRequests() {
        repeating = true;
        return this;
    }

    /** Each answer takes a while from now on. */
    public TestSite slow(long millis) {
        delayMillis = millis;
        return this;
    }

    /** What answers when the Host header is not {@code own}. */
    public TestSite otherHost(String own, byte[] answer) {
        ownHost = own;
        otherHost = answer;
        return this;
    }

    public static byte[] answer(String status, String headers, byte[] body) {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes(("HTTP/1.1 " + status + "\r\n" + headers + "Content-Length: " + body.length + "\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        b.writeBytes(body);
        return b.toByteArray();
    }

    private void serve() {
        while (!server.isClosed()) {
            try {
                final Socket s = server.accept();
                final Thread t = new Thread(() -> answer(s), "test site connection");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                return;
            }
        }
    }

    private void answer(Socket s) {
        try (s) {
            final BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.ISO_8859_1));
            while (answerOne(in, s.getOutputStream())) {
                // the next request over the same connection
            }
        } catch (IOException e) {
            // the client went away
        }
    }

    /* Whether the connection may stay open */
    private boolean answerOne(BufferedReader in, OutputStream out) throws IOException {
        final String first = in.readLine();
        if (first == null || !first.startsWith("GET /")) {
            return false; // or a handshake
        }
        String host = "";
        final StringBuilder headers = new StringBuilder();
        for (String l = in.readLine(); l != null && !l.isEmpty(); l = in.readLine()) {
            headers.append(l).append('\n');
            if (l.startsWith("Host: ")) {
                host = l.substring(6);
            }
        }
        requests.add(first);
        final String path = first.split(" ")[1];
        byte[] a;
        if (otherHost != null && !host.equals(ownHost)) {
            a = otherHost;
        } else {
            a = answers.get(path);
            if (a == null && repeating) {
                a = answer("404 Not Found", "Content-Type: text/plain\r\n", headers.toString().getBytes(StandardCharsets.ISO_8859_1));
            }
            if (a == null) {
                a = answers.get("404");
            }
            if (a == null) {
                a = answer("404 Not Found", "Content-Type: text/plain\r\n", "no".getBytes(StandardCharsets.US_ASCII));
            }
        }
        try {
            Thread.sleep(delayMillis);
        } catch (InterruptedException e) {
            return false;
        }
        out.write(a);
        out.flush();
        return headers.toString().contains("Connection: keep-alive\n") && new String(a, StandardCharsets.ISO_8859_1).contains("\r\nContent-Length: ");
    }

    @Override
    public void close() throws IOException {
        server.close();
        try {
            // Until the thread is out of accept(), it may take one more connection
            acceptor.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Nothing to find. */
    public static TestSite clean(int port, String own) throws IOException {
        return new TestSite(port)
                .html("/", "<title>Clean</title><link rel=stylesheet href=/s.css><a href=/about>about</a>"
                        + "<img src=/i.jpg><a href='https://www.torproject.org/'>a link is fine</a>")
                .html("/about", "<title>About</title>jQuery version 3.4.1.0 and v10.20.30.40, at 12:34:56, std::dead::beef, ::1,"
                        + " 2001:db8::1, 00:1a:2b:3c:4d:5e, a phpMyAdmin and Munin :: how-to")
                .put("/s.css", "Content-Type: text/css\r\nServer: nginx\r\n", "body{background:url(/i.jpg)}".getBytes(StandardCharsets.UTF_8))
                .put("/i.jpg", "Content-Type: image/jpeg\r\n", new byte[] {(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xD9})
                .otherHost(own, answer("404 Not Found", "", new byte[0]));
    }

    /** Every mistake that the web checks look for. */
    public static TestSite careless(int port, String own) throws IOException {
        final TestSite t = new TestSite(port);
        t.put("/", "Content-Type: text/html\r\nServer: Apache/2.4.58 (Ubuntu)\r\nX-Powered-By: PHP/8.1.2\r\n"
                + "Set-Cookie: s=1; Domain=.shop.example.com; Path=/\r\nX-Backend: 185.220.101.7\r\n",
                ("<title>Careless</title><script src='https://cdn.example.net/x.js'></script>"
                        + "<script>ga('create','UA-1234567-1')</script><a href='/old'>old</a><a href='/logout'>out</a>"
                        + "<img src='/images/cam.jpg'><img src='/images/cam.png'><a href='/keys.html'>k</a>"
                        + "<style>@import '//fonts.example.net/f.css';</style>"
                        + "<img src='http://my_cdn.example.org/a.gif'><a href='/a.pdf'>p</a> [2a01:4f8:1::2]:80").getBytes(StandardCharsets.UTF_8));
        t.html("/keys.html", "<title>Keys</title><pre>" + WIF + "\n-----BEGIN OPENSSH PRIVATE KEY-----\n</pre>"
                + "<!-- served by 192.168.1.20, Hanako Yamada -->");
        t.raw("/old", "HTTP/1.1 302 Found\r\nLocation: http://www.shop.example.com/old\r\nContent-Length: 0\r\n\r\n");
        t.put("/a.pdf", "Content-Type: application/pdf\r\n", pdf());
        t.html("/munin/", "<html><head><title>Munin :: overview</title>");
        t.html("/images/", "<title>Index of /images</title>");
        t.put("/images/cam.jpg", "Content-Type: image/jpeg\r\n", jpeg());
        t.put("/images/cam.png", "Content-Type: image/png\r\n", png());
        t.put("/hs_ed25519_secret_key", "", "== ed25519v1-secret: type0 ==\0\0\0not a key".getBytes(StandardCharsets.ISO_8859_1));
        t.put("/.git/HEAD", "", "ref: refs/heads/master\n".getBytes(StandardCharsets.US_ASCII));
        t.put("/.env", "", "APP_KEY=x\nDB_PASSWORD=y\n".getBytes(StandardCharsets.US_ASCII));
        t.html("/info.php", "<title>PHP 8.1.2 - phpinfo()</title>PHP Version 8.1.2");
        t.html("/server-status", "<title>Apache Status</title><h1>Apache Server Status for x</h1><dt>Server Version: Apache/2.4.58</dt>");
        t.put("/nginx_status", "Content-Type: text/plain\r\n", "Active connections: 3 \n".getBytes(StandardCharsets.US_ASCII));
        t.answers.put("404", answer("404 Not Found", "Content-Type: text/html\r\n",
                "<title>404</title><address>Apache/2.4.58 (Ubuntu) Server at vps7.example.com Port 80</address>".getBytes(StandardCharsets.US_ASCII)));
        t.otherHost(own, answer("200 OK", "Content-Type: text/html\r\n",
                "<title>My other site</title>".getBytes(StandardCharsets.US_ASCII)));
        return t;
    }

    /** Exif with a camera, its serial number and a position. */
    public static byte[] exif() {
        final ByteBuffer b = ByteBuffer.allocate(200);
        b.putShort((short) 0x4D4D).putShort((short) 42).putInt(8);
        b.putShort((short) 3);
        entry(b, 0x0110, 2, 8, 100);
        entry(b, 0x8769, 4, 1, 60);
        entry(b, 0x8825, 4, 1, 80);
        b.position(60);
        b.putShort((short) 1);
        entry(b, 0xA431, 2, 7, 110);
        b.position(80);
        b.putShort((short) 1);
        entry(b, 2, 5, 3, 120);
        b.position(100);
        b.put("CAM 900\0".getBytes(StandardCharsets.US_ASCII));
        b.position(110);
        b.put("SN1234\0".getBytes(StandardCharsets.US_ASCII));
        return b.array();
    }

    private static void entry(ByteBuffer b, int tag, int type, int count, int value) {
        b.putShort((short) tag).putShort((short) type).putInt(count).putInt(value);
    }

    public static byte[] jpeg() {
        final byte[] e = exif();
        final ByteBuffer b = ByteBuffer.allocate(e.length + 14);
        b.putShort((short) 0xFFD8).putShort((short) 0xFFE1).putShort((short) (e.length + 8));
        b.put("Exif\0\0".getBytes(StandardCharsets.US_ASCII)).put(e).putShort((short) 0xFFD9);
        return b.array();
    }

    /** A document that names its author. */
    public static byte[] pdf() {
        return ("%PDF-1.4\n1 0 obj\n<</Author (Taro \\(T\\) Yamada) /Producer <FEFF004C0069006200720065004F0066006600690063006500200037002E0034>"
                + " /CreationDate (D:20260102030405+09'00')>>\nendobj\n").getBytes(StandardCharsets.ISO_8859_1);
    }

    /** With the Exif data at the end, as programs write it. */
    public static byte[] webp() {
        final byte[] e = exif();
        final ByteBuffer b = ByteBuffer.allocate(e.length + 32).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.put("RIFF".getBytes(StandardCharsets.US_ASCII)).putInt(e.length + 24).put("WEBPVP8 ".getBytes(StandardCharsets.US_ASCII));
        b.putInt(3).put(new byte[4]).put("EXIF".getBytes(StandardCharsets.US_ASCII)).putInt(e.length).put(e);
        return b.array();
    }

    public static byte[] png() {
        final byte[] e = exif();
        final ByteBuffer b = ByteBuffer.allocate(e.length + 20);
        b.put(new byte[] {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'});
        b.putInt(e.length).put("eXIf".getBytes(StandardCharsets.US_ASCII)).put(e).putInt(0);
        return b.array();
    }
}
