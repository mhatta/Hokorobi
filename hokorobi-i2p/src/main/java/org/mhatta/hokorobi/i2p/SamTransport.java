package org.mhatta.hokorobi.i2p;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.Transport;

/**
 * One I2P site, reached through the SAM bridge (version 3) of a router that is
 * running.  The router's HTTP proxy would do for browsing, but changes
 * headers on the way; SAM passes on what the site sends.
 *
 * <p>Asks under an I2P address made for this session, which ends with it.
 */
public final class SamTransport implements Transport, AutoCloseable {
    public static final int DEFAULT_PORT = 7656;

    private static final Pattern NAME = Pattern.compile("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,8}i2p");
    private static final Pattern PAIR = Pattern.compile("([A-Z_]+)=(?:\"((?:[^\"\\\\]|\\\\.)*)\"|(\\S*))");
    private static final int MAX_LINE = 8 * 1024;
    /* From here on, a client can name the port that it wants */
    private static final double WITH_PORTS = 3.2;
    private static final int LOCAL_MILLIS = 30_000;
    /* Each takes a minute, and a tunnel that has enough of us stays silent for an hour */
    private static final int MAX_UNANSWERED = 5;

    private final InetSocketAddress bridge;
    private final String host;
    private final String id = "hokorobi-" + HexFormat.of().formatHex(random(8));
    /* The session lasts as long as this connection */
    private final Socket control;
    private final double version;
    private volatile String ended;
    /* In a row */
    private int unanswered;
    /* What the router is asked for: the name, or the whole destination if it had to be looked up */
    private volatile String destination;

    /**
     * @param sessionMillis how long the router may take to build its tunnels
     * @throws IOException if there is no session, with a message for the user
     */
    public SamTransport(InetSocketAddress bridge, String host, int sessionMillis) throws IOException {
        if (!isI2p(host)) {
            throw new IllegalArgumentException("not an I2P address");
        }
        this.bridge = bridge;
        this.host = Text.lower(host);
        destination = this.host;
        final double[] v = new double[1];
        control = hello(LOCAL_MILLIS, v);
        version = v[0];
        try {
            control.setSoTimeout(sessionMillis);
            // Both kinds of keys: sites that were not set up again for years have the old
            send(control, "SESSION CREATE STYLE=STREAM ID=" + id + " DESTINATION=TRANSIENT"
                    + " SIGNATURE_TYPE=7 i2cp.leaseSetEncType=4,0 inbound.nickname=hokorobi outbound.nickname=hokorobi");
            final Map<String, String> r = answer(control, "SESSION STATUS");
            if (!"OK".equals(r.get("RESULT"))) {
                throw new IOException("the I2P router makes no session: " + reason(r));
            }
        } catch (SocketTimeoutException e) {
            control.close();
            throw new IOException("the I2P router built no tunnels in time: it may have started just now, or have no network", e);
        } catch (IOException e) {
            control.close();
            throw e;
        }
        final Thread t = new Thread(this::watch, "SAM session");
        t.setDaemon(true);
        t.start();
    }

    /** Whether this is the address of an I2P site: {@code NAME.i2p} or {@code ....b32.i2p}. */
    public static boolean isI2p(String host) {
        final String h = Text.lower(host);
        // What the router looks up as a hash has 52 letters, or more with an encrypted lease set
        return h.length() <= 253 && NAME.matcher(h).matches()
                && (!h.endsWith(".b32.i2p") || h.matches("[a-z2-7]{52,103}\\.b32\\.i2p"));
    }

    @Override
    public String host() {
        return host;
    }

    /** False: the usual tunnel answers at every port with the same server, so that a scan would tell nothing. */
    @Override
    public boolean hasPorts() {
        return false;
    }

    @Override
    public boolean answersAtEveryPort() {
        return true;
    }

    /** Java I2P's tunnels take 30 connections a minute, 80 an hour and 200 a day from one visitor, unless told otherwise. */
    @Override
    public boolean keepsConnections() {
        return true;
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        if (ended != null) {
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, ended, null);
        }
        if (version < WITH_PORTS && port != 80) {
            throw new ConnectFailure(ConnectFailure.Kind.CLOSED, "the I2P router's SAM bridge is too old to ask for port " + port, null);
        }
        if (unanswered >= MAX_UNANSWERED) {
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, "the site no longer answers: it is down, or its tunnel's limit for one visitor was reached", null);
        }
        unanswered++;
        final Socket s = open(port, timeoutMillis);
        unanswered = 0;
        return s;
    }

    private Socket open(int port, int timeoutMillis) throws IOException {
        final String to = destination;
        try {
            return connect(to, port, timeoutMillis);
        } catch (NoLeaseSetException e) {
            // Java I2P looks for it from within the session, where a site of the same router is not known
            final String found = to.equals(host) ? lookUp(timeoutMillis) : null;
            if (found == null) {
                throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, e.getMessage(), e);
            }
            destination = found;
        }
        try {
            return connect(destination, port, timeoutMillis);
        } catch (NoLeaseSetException e) {
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, e.getMessage(), e);
        }
    }

    private static final class NoLeaseSetException extends IOException {
        private static final long serialVersionUID = 1L;

        NoLeaseSetException(String message) {
            super(message);
        }
    }

    /* The destination in Base64, or null */
    private String lookUp(int timeoutMillis) {
        try (Socket s = hello(Math.min(timeoutMillis, LOCAL_MILLIS), new double[1])) {
            s.setSoTimeout(timeoutMillis);
            send(s, "NAMING LOOKUP NAME=" + host);
            final String v = answer(s, "NAMING REPLY").getOrDefault("VALUE", "");
            return v.matches("[A-Za-z0-9~=-]{516,2000}") ? v : null;
        } catch (IOException e) {
            return null;
        }
    }

    private Socket connect(String to, int port, int timeoutMillis) throws IOException {
        final Socket s;
        try {
            s = hello(Math.min(timeoutMillis, LOCAL_MILLIS), new double[1]);
        } catch (IOException e) {
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, e.getMessage(), e);
        }
        try {
            s.setSoTimeout(timeoutMillis);
            send(s, "STREAM CONNECT ID=" + id + " DESTINATION=" + to + " SILENT=false" + (version < WITH_PORTS ? "" : " TO_PORT=" + port));
            final Map<String, String> r = answer(s, "STREAM STATUS");
            final String result = r.getOrDefault("RESULT", "");
            if (result.equals("OK")) {
                s.setSoTimeout(0);
                return s;
            }
            if (result.equals("INVALID_KEY") || result.equals("KEY_NOT_FOUND")) {
                throw new NoLeaseSetException(explain(result, r));
            }
            throw new ConnectFailure(result.equals("CONNECTION_REFUSED") ? ConnectFailure.Kind.CLOSED : ConnectFailure.Kind.UNREACHABLE,
                    explain(result, r), null);
        } catch (SocketTimeoutException e) {
            s.close();
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, "no answer in time", e);
        } catch (ConnectFailure | NoLeaseSetException e) {
            s.close();
            throw e;
        } catch (IOException e) {
            s.close();
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, "the I2P router hung up", e);
        }
    }

    private String explain(String result, Map<String, String> r) {
        return switch (result) {
            case "CONNECTION_REFUSED" -> "the site takes no connections at this port";
            case "CANT_REACH_PEER", "TIMEOUT", "PEER_NOT_FOUND" -> "the site did not answer: it is down or has started just now, or its tunnel's limit for one visitor was reached";
            case "INVALID_KEY", "KEY_NOT_FOUND" -> host.endsWith(".b32.i2p") ? "the router found no lease set of the site: it is down, or has started just now"
                    : "the router's address book does not know this name, or found no lease set of the site: try its .b32.i2p address";
            case "INVALID_ID" -> "the router ended the session";
            default -> "the router could not connect: " + reason(r);
        };
    }

    private static String reason(Map<String, String> r) {
        final String m = r.getOrDefault("MESSAGE", "");
        return Text.clean(r.getOrDefault("RESULT", "no reason given") + (m.isEmpty() ? "" : " (" + m + ")"), 200);
    }

    private Socket hello(int timeoutMillis, double[] version) throws IOException {
        final Socket s = new Socket();
        try {
            s.connect(bridge, timeoutMillis);
        } catch (IOException e) {
            s.close();
            throw new IOException("no SAM bridge of an I2P router at " + bridge.getAddress().getHostAddress() + ":" + bridge.getPort()
                    + ": start it in the router console (Java I2P: \"Clients\" in the configuration, \"SAM application bridge\";"
                    + " i2pd: \"enabled = true\" under [sam]), or name it with --sam", e);
        }
        try {
            s.setSoTimeout(timeoutMillis);
            s.setTcpNoDelay(true);
            send(s, "HELLO VERSION MIN=3.0 MAX=3.3");
            final Map<String, String> r = answer(s, "HELLO REPLY");
            if (!"OK".equals(r.get("RESULT"))) {
                throw new IOException("the I2P router's SAM bridge refuses: " + reason(r));
            }
            final String v = r.getOrDefault("VERSION", "");
            version[0] = v.matches("3\\.\\d") ? Double.parseDouble(v) : 3.0;
            return s;
        } catch (SocketTimeoutException | EOFException e) {
            s.close();
            throw new IOException("what listens at " + bridge.getAddress().getHostAddress() + ":" + bridge.getPort() + " is no SAM bridge", e);
        } catch (IOException e) {
            s.close();
            throw e;
        }
    }

    /* Java I2P asks every few minutes whether we are there, and ends the session if no one answers */
    private void watch() {
        try {
            control.setSoTimeout(0);
            while (true) {
                final String s = line(control.getInputStream());
                if (s.startsWith("PING")) {
                    send(control, "PONG" + s.substring(4));
                } else if (s.startsWith("SESSION STATUS")) {
                    ended = "the I2P router ended the session";
                }
            }
        } catch (IOException e) {
            ended = "the connection to the I2P router ended";
        }
    }

    private static void send(Socket s, String line) throws IOException {
        s.getOutputStream().write((line + "\n").getBytes(StandardCharsets.US_ASCII));
        s.getOutputStream().flush();
    }

    private static Map<String, String> answer(Socket s, String what) throws IOException {
        final String line = line(s.getInputStream());
        if (!line.startsWith(what)) {
            throw new IOException("the SAM bridge gives an answer that is not understood: " + Text.clean(line, 100));
        }
        return pairs(line);
    }

    static Map<String, String> pairs(String line) {
        final Map<String, String> m = new HashMap<>();
        final Matcher p = PAIR.matcher(line);
        while (p.find()) {
            m.putIfAbsent(p.group(1), p.group(2) != null ? p.group(2).replaceAll("\\\\(.)", "$1") : p.group(3));
        }
        return m;
    }

    /* Byte by byte: what comes after the line is the site's */
    private static String line(InputStream in) throws IOException {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0) {
                throw new EOFException("the I2P router hung up");
            }
            if (b.size() >= MAX_LINE) {
                throw new IOException("the SAM bridge gives an answer that is too long");
            }
            b.write(c);
        }
        return b.toString(StandardCharsets.UTF_8).stripTrailing();
    }

    private static byte[] random(int n) {
        final byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    @Override
    public void close() throws IOException {
        control.close();
    }
}
