package org.mhatta.hokorobi.i2p;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.UnaryOperator;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mhatta.hokorobi.Network;
import org.mhatta.hokorobi.Options;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Scanner;
import org.mhatta.hokorobi.TestSite;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.http.HttpClient;

public class SamTransportTest {
    private static final String B32 = "a".repeat(52) + ".b32.i2p";
    private static final String DESTINATION = "K".repeat(512) + "BQAEAAcAAA==";

    /* A bridge that passes streams on to a site */
    private ServerSocket bridge;
    private TestSite site;
    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final List<Socket> controls = new CopyOnWriteArrayList<>();
    private volatile String version = "3.3";
    private volatile UnaryOperator<String> connect = l -> "STREAM STATUS RESULT=OK";
    private volatile String session = "SESSION STATUS RESULT=OK DESTINATION=secret";

    @Before
    public void start() throws IOException {
        site = new TestSite(0).html("/", "<title>I2P</title>");
        bridge = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        thread(() -> {
            while (true) {
                final Socket s = bridge.accept();
                thread(() -> serve(s));
            }
        });
    }

    @After
    public void stop() throws IOException {
        bridge.close();
        site.close();
    }

    private interface Task {
        void run() throws IOException;
    }

    private static void thread(Task r) {
        final Thread t = new Thread(() -> {
            try {
                r.run();
            } catch (IOException e) {
                // closed
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private void serve(Socket s) throws IOException {
        while (true) {
            final String l = line(s.getInputStream());
            if (l == null) {
                s.close();
                return;
            }
            lines.add(l);
            if (l.startsWith("HELLO")) {
                say(s, "HELLO REPLY RESULT=OK VERSION=" + version);
            } else if (l.startsWith("SESSION")) {
                controls.add(s);
                say(s, session);
            } else if (l.startsWith("NAMING")) {
                say(s, "NAMING REPLY RESULT=OK NAME=" + B32 + " VALUE=" + DESTINATION);
            } else if (l.startsWith("STREAM")) {
                final String r = connect.apply(l);
                say(s, r);
                if (!r.contains("RESULT=OK")) {
                    s.close();
                    return;
                }
                final Socket to = new Socket(InetAddress.getLoopbackAddress(), site.port());
                thread(() -> copy(to, s));
                copy(s, to);
                return;
            }
        }
    }

    private static void copy(Socket from, Socket to) throws IOException {
        try (from; to) {
            from.getInputStream().transferTo(to.getOutputStream());
        }
    }

    private static void say(Socket s, String l) throws IOException {
        final OutputStream out = s.getOutputStream();
        out.write((l + "\n").getBytes(StandardCharsets.UTF_8));
        out.flush();
    }

    private static String line(InputStream in) throws IOException {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0) {
                return null;
            }
            b.write(c);
        }
        return b.toString(StandardCharsets.UTF_8);
    }

    private SamTransport open(String host) throws IOException {
        return new SamTransport(new InetSocketAddress(InetAddress.getLoopbackAddress(), bridge.getLocalPort()), host, 5000);
    }

    private long streams() {
        return lines.stream().filter(l -> l.startsWith("STREAM CONNECT")).count();
    }

    @Test
    public void addresses() {
        for (String s : List.of("example.i2p", "www.example.i2p", B32, "a".repeat(56) + ".b32.i2p", "XN--abc.I2P")) {
            assertTrue(s, SamTransport.isI2p(s));
        }
        for (String s : List.of("i2p", ".i2p", "a b.i2p", "a=b.i2p", "x\n.i2p", "short.b32.i2p", "example.i2p.example.org", "-a.i2p", "a.onion")) {
            assertFalse(s, SamTransport.isI2p(s));
        }
    }

    @Test
    public void asksForAPortUnderAnAddressOfItsOwn() throws IOException {
        try (SamTransport t = open("Example.i2p")) {
            t.connect(443, Transport.Channel.WEB, 5000).close();
        }
        assertTrue(lines.toString(), lines.stream().anyMatch(l -> l.startsWith("SESSION CREATE STYLE=STREAM ID=hokorobi-") && l.contains("DESTINATION=TRANSIENT")));
        assertTrue(lines.toString(), lines.stream().anyMatch(l -> l.startsWith("STREAM CONNECT") && l.contains("DESTINATION=example.i2p ") && l.endsWith("TO_PORT=443")));
    }

    @Test
    public void anOldBridgeKnowsNoPorts() throws IOException {
        version = "3.1";
        try (SamTransport t = open(B32)) {
            t.connect(80, Transport.Channel.WEB, 5000).close();
            assertFalse(lines.toString(), lines.toString().contains("TO_PORT"));
            t.connect(443, Transport.Channel.WEB, 5000);
            fail();
        } catch (Transport.ConnectFailure e) {
            assertEquals(Transport.ConnectFailure.Kind.CLOSED, e.kind());
        }
    }

    @Test
    public void whyThereIsNoConnection() throws IOException {
        try (SamTransport t = open("example.i2p")) {
            assertEquals("CLOSED", failure(t, "CONNECTION_REFUSED"));
            assertEquals("UNREACHABLE", failure(t, "CANT_REACH_PEER MESSAGE=\"Connection \\\"timed\\\" out\""));
            assertEquals("UNREACHABLE", failure(t, "INVALID_ID"));
            assertEquals("UNREACHABLE", failure(t, "I2P_ERROR"));
        }
        assertEquals("a \"b\" c", SamTransport.pairs("X RESULT=NO MESSAGE=\"a \\\"b\\\" c\" Y=").get("MESSAGE"));
    }

    private String failure(SamTransport t, String result) throws IOException {
        connect = l -> "STREAM STATUS RESULT=" + result;
        try {
            t.connect(80, Transport.Channel.WEB, 5000).close();
            return "none";
        } catch (Transport.ConnectFailure e) {
            return e.kind().name();
        }
    }

    @Test
    public void looksUpWhatTheSessionDoesNotFind() throws IOException {
        connect = l -> l.contains(DESTINATION) ? "STREAM STATUS RESULT=OK" : "STREAM STATUS RESULT=INVALID_KEY MESSAGE=\"Lease set not found\"";
        try (SamTransport t = open(B32)) {
            t.connect(80, Transport.Channel.WEB, 5000).close();
            t.connect(80, Transport.Channel.WEB, 5000).close();
        }
        assertEquals(1, lines.stream().filter(l -> l.startsWith("NAMING LOOKUP")).count());
        assertEquals(3, streams());
    }

    @Test
    public void givesUpOnASiteThatStaysSilent() throws IOException {
        try (SamTransport t = open("example.i2p")) {
            for (int i = 0; i < 20; i++) {
                assertEquals("UNREACHABLE", failure(t, "CANT_REACH_PEER"));
            }
        }
        assertEquals(5, streams());
    }

    @Test
    public void answersPingsAndNoticesTheEnd() throws Exception {
        try (SamTransport t = open("example.i2p")) {
            say(controls.get(0), "PING 1234 x");
            for (int i = 0; i < 100 && !lines.contains("PONG 1234 x"); i++) {
                Thread.sleep(20);
            }
            assertTrue(lines.toString(), lines.contains("PONG 1234 x"));
            controls.get(0).close();
            String why = "";
            for (int i = 0; i < 100 && why.isEmpty(); i++) {
                Thread.sleep(20);
                try {
                    t.connect(80, Transport.Channel.WEB, 5000).close();
                } catch (Transport.ConnectFailure e) {
                    why = e.getMessage();
                }
            }
            assertEquals("the connection to the I2P router ended", why);
        }
    }

    @Test
    public void noSession() throws IOException {
        session = "SESSION STATUS RESULT=I2P_ERROR MESSAGE=\"no tunnels\"";
        refused("the I2P router makes no session: I2P_ERROR (no tunnels)");
        version = "x\nHELLO";
        session = "nonsense";
        refused("the SAM bridge gives an answer that is not understood: HELLO");
    }

    @Test
    public void noBridge() throws IOException {
        final ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        s.close();
        try {
            new SamTransport(new InetSocketAddress(InetAddress.getLoopbackAddress(), s.getLocalPort()), B32, 2000).close();
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("no SAM bridge of an I2P router at 127.0.0.1:"));
        }
    }

    private void refused(String message) {
        try {
            open("example.i2p").close();
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith(message));
        }
    }

    @Test
    public void aWebServerIsNoBridge() throws IOException {
        try (TestSite web = new TestSite(0)) {
            new SamTransport(new InetSocketAddress(InetAddress.getLoopbackAddress(), web.port()), B32, 2000).close();
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().endsWith("is no SAM bridge"));
        }
    }

    private Report scan() throws IOException {
        final Report r = new Report("test");
        r.setNetwork(Network.I2P);
        try (SamTransport t = open("example.i2p")) {
            final Scanner s = new Scanner(t, Options.defaults(), x -> { });
            final List<HttpClient> webs = s.findWebs(r);
            assertEquals(1, webs.size());
            s.scan(webs, r);
            s.also("the tunnel", webs, TunnelCheck::check, r);
        }
        return r;
    }

    private static boolean found(Report r, String id) {
        return r.groups().stream().anyMatch(g -> g.finding().id().equals(id));
    }

    @Test
    public void aScanNeedsFewConnections() throws IOException {
        final Report r = scan();
        assertTrue(r.notChecked().toString(), r.isComplete());
        assertTrue(site.requests().size() + " requests", site.requests().size() > 60);
        // One to see that port 80 is there, one for 443, which is none, and those of answers that were read in part
        assertTrue(streams() + " connections", streams() < 12);
        assertTrue(r.notChecked().toString(), r.notChecked().toString().contains("port 443: no HTTPS"));
    }

    @Test
    public void aGoodTunnelHasNoFindings() throws IOException {
        // It replaces the headers and removes the server's; the second is not Date to the letter
        site.put("/", "Content-Type: text/html\r\nX-Date: x\r\n", "<title>I2P</title>".getBytes(StandardCharsets.UTF_8));
        final Report r = scan();
        assertFalse(found(r, "i2p.plain-tunnel"));
        assertFalse(found(r, "i2p.forged-destination"));
    }

    @Test
    public void aStandardTunnelPassesHeadersOn() throws IOException {
        site.put("/", "Content-Type: text/html\r\nServer: x\r\n", "<title>I2P</title>".getBytes(StandardCharsets.UTF_8));
        assertTrue(found(scan(), "i2p.plain-tunnel"));
        site.repeatRequests();
        assertTrue(found(scan(), "i2p.forged-destination"));
    }

    @Test
    public void aKeyOfTheSite() throws IOException {
        final byte[] key = new byte[679];
        key[384] = 5;
        key[386] = 4;
        key[388] = 7;
        site.put("/eepPriv.dat", "Content-Type: application/octet-stream\r\n", key);
        assertTrue(found(scan(), "web.service-key"));
        // The public part alone is no secret
        site.put("/eepPriv.dat", "Content-Type: application/octet-stream\r\n", java.util.Arrays.copyOf(key, 391));
        assertFalse(found(scan(), "web.service-key"));
    }
}
