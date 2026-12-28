package org.mhatta.hokorobi.http;

import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Text;

/** An answer to a GET. */
public final class Response {
    private static final Pattern META_CHARSET = Pattern.compile("(?i)<meta[^>]{1,200}charset=[\"']?([\\w.:-]{1,40})");
    private static final Pattern HTML = Pattern.compile("(?i)^(?:\u00EF\u00BB\u00BF)?\\s{0,500}<(?:!doctype html|!--|(?:html|head|title|body|meta|link"
            + "|script|style|iframe|h[1-6]|div|p|a|b|br|img|table|ul|center|font)[\\s>/])");
    private static final Pattern CHARSET = Pattern.compile("charset=[\"']?([A-Za-z0-9._:-]{1,40})");

    /** Whether the whole body was read. */
    enum Cut { NO, AT_LIMIT, BROKEN }

    private final URI url;
    private final int status;
    private final List<Map.Entry<String, String>> headers;
    private final byte[] body;
    private final Cut cut;
    private final String unreadable;
    private long sent;
    private long received;
    private long gzipTime;

    Response(URI url, int status, List<Map.Entry<String, String>> headers, byte[] body, Cut cut, String unreadable) {
        this.url = url;
        this.status = status;
        this.headers = List.copyOf(headers);
        this.body = body;
        this.cut = cut;
        this.unreadable = unreadable;
    }

    Response with(byte[] newBody, Cut newCut, String newUnreadable) {
        final Response r = new Response(url, status, headers, newBody, newCut, newUnreadable);
        r.time(sent, received);
        return r;
    }

    void time(long whenSent, long whenReceived) {
        sent = whenSent;
        received = whenReceived;
    }

    void gzipTime(long seconds) {
        gzipTime = seconds;
    }

    /** When the request was sent, by this machine's clock (milliseconds since 1970), or 0. */
    public long sent() {
        return sent;
    }

    /** When the headers were there, by this machine's clock. */
    public long received() {
        return received;
    }

    /** The time in the header of gzip data (seconds since 1970), or 0 if there is none. */
    public long gzipTime() {
        return gzipTime;
    }

    public URI url() {
        return url;
    }

    public int status() {
        return status;
    }

    /** Name (as sent) and value, in the order sent, repeated ones included. */
    public List<Map.Entry<String, String>> headers() {
        return headers;
    }

    /** The first value of a header, or null. */
    public String header(String name) {
        final List<String> l = headers(name);
        return l.isEmpty() ? null : l.get(0);
    }

    public List<String> headers(String name) {
        final List<String> l = new ArrayList<>();
        for (Map.Entry<String, String> h : headers) {
            if (h.getKey().equalsIgnoreCase(name)) {
                l.add(h.getValue());
            }
        }
        return l;
    }

    public byte[] body() {
        return body;
    }

    /** Whether there was more of the body than was asked for. */
    public boolean truncated() {
        return cut == Cut.AT_LIMIT;
    }

    /** Whether the connection broke before the end of the body. */
    public boolean broken() {
        return cut == Cut.BROKEN;
    }

    /** The compression that could not be undone, or null: the body is then not what the server meant. */
    public String unreadable() {
        return unreadable;
    }

    public boolean isRedirect() {
        return status >= 300 && status < 400 && header("Location") != null;
    }

    /** The media type in lower case without parameters, or "". */
    public String mediaType() {
        final String t = header("Content-Type");
        if (t == null) {
            return "";
        }
        final int semi = t.indexOf(';');
        return Text.lower(semi < 0 ? t : t.substring(0, semi)).strip();
    }

    public boolean isHtml() {
        final String t = mediaType();
        // Without a type, browsers go by the look
        return t.isEmpty() ? HTML.matcher(beginning()).find() : t.equals("text/html") || t.equals("application/xhtml+xml");
    }

    private String beginning() {
        return new String(body, 0, Math.min(body.length, 1024), StandardCharsets.ISO_8859_1);
    }

    /** Whether the body is text, by its type, or by its look if it has none. */
    public boolean isText() {
        final String t = mediaType();
        if (t.isEmpty()) {
            for (int i = 0; i < Math.min(body.length, 512); i++) {
                if (body[i] == 0) {
                    return false;
                }
            }
            return true;
        }
        return t.startsWith("text/") || t.endsWith("json") || t.endsWith("xml") || t.endsWith("javascript");
    }

    /**
     * The text, without its last word if the rest was not read: that may be
     * the first half of a secret, which no one would recognize as one.
     */
    public String words() {
        final String s = text();
        if (cut == Cut.NO) {
            return s;
        }
        int end = s.length();
        while (end > 0 && !Character.isWhitespace(s.charAt(end - 1)) && "<>\"'".indexOf(s.charAt(end - 1)) < 0) {
            end--;
        }
        return s.substring(0, end);
    }

    public String text() {
        Charset cs = StandardCharsets.UTF_8;
        final String t = header("Content-Type");
        Matcher m = CHARSET.matcher(t == null ? "" : Text.lower(t));
        boolean named = m.find();
        if (!named && isHtml()) {
            m = META_CHARSET.matcher(beginning());
            named = m.find();
        }
        if (named) {
            try {
                cs = Charset.forName(m.group(1));
            } catch (IllegalArgumentException e) {
                // not one Java knows
            }
        }
        return new String(body, cs);
    }
}
