package org.mhatta.hokorobi.http;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.Transport;

/**
 * A plain HTTP/1.1 client: GET only, one connection for each request, no
 * cookies, no redirects followed.  It is this small on purpose: the checks
 * need the headers as sent, a Host header of their choice, and the certainty
 * that nothing connects anywhere but to the target.
 */
public final class HttpClient {
    /** Generic: it names neither the tool's user nor the site. */
    public static final String USER_AGENT = "site-check/1.0";
    private static final int MAX_HEADER_BYTES = 64 * 1024;
    private static final int MIN_COMPRESSED = 16 * 1024;
    private static final int MAX_REST = 64 * 1024;
    private static final String IDENTITY = "Accept-Encoding: identity\r\n";

    private final Transport transport;
    private final int port;
    private final boolean tls;
    private final String authority;
    private final int timeoutMillis;
    /* Few: a server that hangs up on everything should not take twice the time */
    private int repeats = 5;
    /* The connection of the last request, if it is still open and all of the answer was read */
    private Connection kept;
    /* How often in a row that was of no use */
    private int notKept;

    /**
     * @param hostName the name for the Host header and for the URLs, or null for the transport's host
     */
    public HttpClient(Transport transport, int port, boolean tls, String hostName, int timeoutMillis) {
        this.transport = transport;
        this.port = port;
        this.tls = tls;
        if (hostName != null) {
            this.authority = hostName;
        } else {
            this.authority = port == (tls ? 443 : 80) ? transport.host() : transport.host() + ":" + port;
        }
        this.timeoutMillis = timeoutMillis;
    }

    /** The site's root. */
    public URI base() {
        return URI.create((tls ? "https://" : "http://") + authority + "/");
    }

    public boolean isTls() {
        return tls;
    }

    public Response get(String rawPathAndQuery, int maxBody) throws IOException {
        return get(rawPathAndQuery, maxBody, authority);
    }

    /**
     * With another Host header.  What breaks off is asked for a second time,
     * within limits: a GET may be repeated, and Tor's circuits do break.
     */
    public Response get(String rawPathAndQuery, int maxBody, String hostHeader) throws IOException {
        return get(rawPathAndQuery, maxBody, " HTTP/1.1\r\nHost: " + hostHeader + "\r\n", IDENTITY);
    }

    /** Lets the server compress the answer: what it writes into the header of gzip data is in {@link Response#gzipTime()}. */
    public Response getCompressed(String rawPathAndQuery, int maxBody) throws IOException {
        return get(rawPathAndQuery, maxBody, " HTTP/1.1\r\nHost: " + authority + "\r\n", "Accept-Encoding: gzip\r\n");
    }

    /** As clients did before there was a Host header: a server that needs a name then uses its own. */
    public Response getWithoutHost(String rawPathAndQuery, int maxBody) throws IOException {
        return get(rawPathAndQuery, maxBody, " HTTP/1.0\r\n", IDENTITY);
    }

    /** The last bytes of a file.  A server that does not know ranges sends the beginning, with status 200. */
    public Response getEnd(String rawPathAndQuery, int bytes) throws IOException {
        return get(rawPathAndQuery, bytes, " HTTP/1.1\r\nHost: " + authority + "\r\n", IDENTITY + "Range: bytes=-" + bytes + "\r\n");
    }

    /** With more headers, whose names and values must be of the caller's own making. */
    public Response get(String rawPathAndQuery, int maxBody, Map<String, String> headers) throws IOException {
        final StringBuilder more = new StringBuilder(IDENTITY);
        headers.forEach((k, v) -> {
            if (!(k + v).matches("[\\x21-\\x7E]+")) {
                throw new IllegalArgumentException("not a header");
            }
            more.append(k).append(": ").append(v).append("\r\n");
        });
        return get(rawPathAndQuery, maxBody, " HTTP/1.1\r\nHost: " + authority + "\r\n", more.toString());
    }

    private Response get(String rawPathAndQuery, int maxBody, String protocolAndHost, String more) throws IOException {
        try {
            final Response r = getOnce(rawPathAndQuery, maxBody, protocolAndHost, more);
            if (!r.broken() || repeats <= 0) {
                return r;
            }
        } catch (Transport.ConnectFailure e) {
            throw e; // the transport has its own way to repeat
        } catch (IOException e) {
            if (repeats <= 0) {
                throw e;
            }
        }
        repeats--;
        return getOnce(rawPathAndQuery, maxBody, protocolAndHost, more);
    }

    /** A connection, which may serve for more than one request. */
    private record Connection(Socket raw, Socket socket, InputStream in) {
        void close() {
            try {
                raw.close();
            } catch (IOException e) {
                // as good as closed
            }
        }
    }

    /** The answer ends where the connection does, and this one may stay open. */
    private static final class NoEndException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    /** Nothing came, not a byte: the other side had closed the connection. */
    private static final class ClosedException extends IOException {
        private static final long serialVersionUID = 1L;

        ClosedException(IOException e) {
            super(e.getMessage(), e);
        }
    }

    private Response getOnce(String rawPathAndQuery, int maxBody, String protocolAndHost, String more) throws IOException {
        final String path = target(rawPathAndQuery);
        final URI url = URI.create((tls ? "https://" : "http://") + authority + path);
        final String request = "GET " + path + protocolAndHost
                + "User-Agent: " + USER_AGENT + "\r\n"
                + "Accept: */*\r\n"
                + more;
        final boolean keep = transport.keepsConnections() && notKept < 3 && protocolAndHost.startsWith(" HTTP/1.1");
        final Connection last = kept;
        kept = null;
        if (last != null && keep) {
            try {
                final Response r = ask(last, url, request, maxBody, true);
                notKept = 0;
                return r;
            } catch (ClosedException e) {
                notKept++;
            } catch (NoEndException e) {
                notKept++;
                return ask(null, url, request, maxBody, false);
            }
        } else if (last != null) {
            last.close();
        }
        if (keep) {
            try {
                return ask(null, url, request, maxBody, true);
            } catch (NoEndException e) {
                notKept++;
            }
        }
        return ask(null, url, request, maxBody, false);
    }

    /* Over a connection that is there, or a new one if it is null */
    private Response ask(Connection last, URI url, String request, int maxBody, boolean keep) throws IOException {
        final Socket raw = last != null ? last.raw() : transport.connect(port, Transport.Channel.WEB, timeoutMillis);
        boolean open = false;
        // A TLS handshake is one more answer to wait for
        try (Watchdog w = new Watchdog(raw, transport.timeLeft(tls && last == null ? 2L * timeoutMillis : timeoutMillis))) {
            try {
                raw.setSoTimeout(timeoutMillis);
                final Socket s = last != null ? last.socket() : tls ? Tls.wrap(raw, transport.host(), port, timeoutMillis) : raw;
                final InputStream in = last != null ? last.in() : new BufferedInputStream(s.getInputStream());
                final long sent = System.currentTimeMillis();
                try {
                    s.getOutputStream().write((request + "Connection: " + (keep ? "keep-alive" : "close") + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                    s.getOutputStream().flush();
                    if (last != null) {
                        in.mark(1);
                        if (in.read() < 0) {
                            throw new EOFException("the server closed the connection");
                        }
                        in.reset();
                    }
                } catch (IOException e) {
                    // Too late is no sign that it was closed
                    throw last == null || w.fired() || e instanceof SocketTimeoutException ? e : new ClosedException(e);
                }
                final boolean[] whole = new boolean[1];
                final Response r = read(url, in, maxBody, sent, keep ? whole : null);
                // What a tunnel passes on of the server's "close" is not about itself; within TLS it is the server that speaks
                open = whole[0] && in.available() == 0 && !w.fired() && !(tls && r.headers("Connection").stream().anyMatch(c -> Text.lower(c).contains("close")));
                if (open) {
                    kept = new Connection(raw, s, in);
                }
                return r;
            } catch (IOException e) {
                if (w.fired()) {
                    throw new SocketTimeoutException("the answer took too long");
                }
                throw e;
            }
        } finally {
            if (!open) {
                raw.close();
            }
        }
    }

    private static String target(String p) {
        final String s = p.isEmpty() ? "/" : p;
        if (s.charAt(0) != '/') {
            throw new IllegalArgumentException("not a path");
        }
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) <= ' ' || s.charAt(i) >= 0x7F) {
                throw new IllegalArgumentException("not an encoded path");
            }
        }
        return s;
    }

    static Response read(URI url, InputStream in, int maxBody) throws IOException {
        return read(url, in, maxBody, 0, null);
    }

    /* @param whole for a connection that is to be used again, and null for others: set if nothing of this answer is left in it */
    private static Response read(URI url, InputStream in, int maxBody, long sent, boolean[] whole) throws IOException {
        final int[] budget = {MAX_HEADER_BYTES};
        int status;
        List<Map.Entry<String, String>> headers;
        do {
            status = status(line(in, budget));
            headers = headers(in, budget);
        } while (status >= 100 && status < 200);

        final Response head = new Response(url, status, headers, new byte[0], Response.Cut.NO, null);
        head.time(sent, System.currentTimeMillis());
        if (status == 204 || status == 304) {
            if (whole != null) {
                whole[0] = true;
            }
            return head;
        }
        final String te = head.header("Transfer-Encoding");
        final boolean isChunked = te != null && Text.lower(te).contains("chunked");
        final long length = length(head.header("Content-Length"));
        if (whole != null && !isChunked && length < 0) {
            throw new NoEndException();
        }
        final ByteArrayOutputStream body = new ByteArrayOutputStream();
        // The first bytes of compressed data give nothing: read enough of them
        final int maxRead = isCompressed(head) ? Math.max(maxBody, MIN_COMPRESSED) : maxBody;
        Response.Cut cut;
        try {
            // Of an error page, the rest is read and forgotten where that saves a connection
            final int rest = whole != null && status >= 400 ? Math.max(maxRead, MAX_REST) : maxRead;
            cut = isChunked ? chunked(in, body, rest, whole != null)
                    : copy(in, body, length < 0 ? Long.MAX_VALUE : length, rest, length >= 0);
            if (whole != null) {
                whole[0] = cut == Response.Cut.NO;
            }
            if (body.size() > maxRead) {
                final byte[] all = body.toByteArray();
                body.reset();
                body.write(all, 0, maxRead);
                cut = Response.Cut.AT_LIMIT;
            }
        } catch (IOException e) {
            // What came before the connection broke is still worth a look
            if (body.size() == 0) {
                throw e;
            }
            cut = Response.Cut.BROKEN;
        }
        return decoded(head, body.toByteArray(), cut, maxBody);
    }

    private static boolean isCompressed(Response head) {
        final String e = head.header("Content-Encoding");
        return e != null && !e.isBlank() && !e.equalsIgnoreCase("identity");
    }

    /* Told to send no compressed body, some servers do all the same */
    private static Response decoded(Response head, byte[] body, Response.Cut cut, int max) {
        if (!isCompressed(head) || body.length == 0) {
            return head.with(body, cut, null);
        }
        final String encoding = Text.lower(head.header("Content-Encoding"));
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        Response.Cut c = cut;
        try (InputStream in = switch (encoding) {
            case "gzip", "x-gzip" -> new GZIPInputStream(new ByteArrayInputStream(body));
            case "deflate" -> new InflaterInputStream(new ByteArrayInputStream(body));
            default -> throw new IOException("unknown compression");
        }) {
            if (copy(in, out, Long.MAX_VALUE, max, false) == Response.Cut.AT_LIMIT) {
                c = Response.Cut.AT_LIMIT;
            }
        } catch (IOException | StackOverflowError e) {
            // GZIPInputStream calls itself for each part of a file made of thousands.
            // Of a body that was cut, the beginning is still good
            if (out.size() == 0 || cut == Response.Cut.NO) {
                return head.with(body, cut, encoding);
            }
        }
        final Response r = head.with(out.toByteArray(), c, null);
        if (encoding.endsWith("gzip") && body.length > 8) {
            r.gzipTime((body[4] & 0xFFL) | (body[5] & 0xFFL) << 8 | (body[6] & 0xFFL) << 16 | (body[7] & 0xFFL) << 24);
        }
        return r;
    }

    private static int status(String line) throws IOException {
        if (!line.startsWith("HTTP/")) {
            throw new IOException("the answer is not HTTP");
        }
        final int sp = line.indexOf(' ');
        try {
            return Integer.parseInt(line.substring(sp + 1, Math.min(line.length(), sp + 4)));
        } catch (RuntimeException e) {
            throw new IOException("malformed HTTP status line");
        }
    }

    private static List<Map.Entry<String, String>> headers(InputStream in, int[] budget) throws IOException {
        final List<Map.Entry<String, String>> l = new ArrayList<>();
        for (String s = line(in, budget); !s.isEmpty(); s = line(in, budget)) {
            final int colon = s.indexOf(':');
            if (colon > 0) {
                l.add(Map.entry(s.substring(0, colon).strip(), s.substring(colon + 1).strip()));
            }
        }
        return l;
    }

    private static long length(String s) {
        try {
            return s == null ? -1 : Long.parseLong(s.strip());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String line(InputStream in, int[] budget) throws IOException {
        final StringBuilder b = new StringBuilder();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0) {
                throw new EOFException("the server closed the connection");
            }
            if (--budget[0] < 0) {
                throw new IOException("the HTTP headers are too long");
            }
            b.append((char) c);
        }
        if (b.length() > 0 && b.charAt(b.length() - 1) == '\r') {
            b.setLength(b.length() - 1);
        }
        return b.toString();
    }

    private static Response.Cut copy(InputStream in, ByteArrayOutputStream out, long n, int max, boolean exact)
            throws IOException {
        final byte[] buf = new byte[8192];
        long left = n;
        while (left > 0) {
            final int room = max - out.size();
            if (room <= 0) {
                return exact || in.read() >= 0 ? Response.Cut.AT_LIMIT : Response.Cut.NO;
            }
            final int got = in.read(buf, 0, (int) Math.min(Math.min(buf.length, room), left));
            if (got < 0) {
                return exact ? Response.Cut.BROKEN : Response.Cut.NO;
            }
            out.write(buf, 0, got);
            left -= got;
        }
        return Response.Cut.NO;
    }

    private static Response.Cut chunked(InputStream in, ByteArrayOutputStream out, int max, boolean toTheEnd) throws IOException {
        while (true) {
            final String l = line(in, new int[] {1024});
            final int semi = l.indexOf(';');
            final long size;
            try {
                size = Long.parseLong((semi < 0 ? l : l.substring(0, semi)).strip(), 16);
            } catch (NumberFormatException e) {
                throw new IOException("malformed chunk");
            }
            if (size <= 0) {
                final int[] budget = {MAX_HEADER_BYTES};
                while (toTheEnd && !line(in, budget).isEmpty()) {
                    // a header after the body
                }
                return Response.Cut.NO;
            }
            final Response.Cut cut = copy(in, out, size, max, true);
            if (cut != Response.Cut.NO) {
                return cut;
            }
            line(in, new int[] {16});
        }
    }
}
