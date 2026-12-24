package org.mhatta.hokorobi;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Small helpers for text that a server sent. */
public final class Text {
    private Text() {}

    /**
     * {@code s} fit for a terminal and a log: control characters, and the
     * characters that reorder text, become '?', and it is cut at {@code max}.
     */
    public static String clean(String s, int max) {
        if (s == null) {
            return "";
        }
        final StringBuilder b = new StringBuilder(Math.min(s.length(), max));
        for (int i = 0; i < s.length(); i++) {
            if (b.length() >= max) {
                return b.append("...").toString();
            }
            final char c = s.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                b.append(' ');
            } else if (Character.isISOControl(c) || Character.getType(c) == Character.FORMAT
                    || c == 0x2028 || c == 0x2029) {
                b.append('?');
            } else {
                b.append(c);
            }
        }
        return b.toString().strip();
    }

    /** One char for each byte, so that text can be searched whatever its encoding. */
    public static String latin1(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    public static String lower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }
}
