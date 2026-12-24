package org.mhatta.hokorobi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Reads JSON: Map, List, String, Double, Boolean or null. */
final class Json {
    private static final int MAX_DEPTH = 30;

    private final String s;
    private int at;

    private Json(String s) {
        this.s = s;
    }

    /**
     * @throws IllegalArgumentException if it is not JSON
     */
    static Object parse(String s) {
        final Json j = new Json(s);
        final Object o = j.value(0);
        j.space();
        if (j.at != s.length()) {
            throw j.bad();
        }
        return o;
    }

    private IllegalArgumentException bad() {
        return new IllegalArgumentException("not JSON, at character " + at);
    }

    private void space() {
        while (at < s.length() && " \t\r\n".indexOf(s.charAt(at)) >= 0) {
            at++;
        }
    }

    private char next() {
        if (at >= s.length()) {
            throw bad();
        }
        return s.charAt(at++);
    }

    private boolean take(char c) {
        space();
        if (at < s.length() && s.charAt(at) == c) {
            at++;
            return true;
        }
        return false;
    }

    private void need(char c) {
        if (!take(c)) {
            throw bad();
        }
    }

    private Object word(String w, Object value) {
        if (!s.startsWith(w, at)) {
            throw bad();
        }
        at += w.length();
        return value;
    }

    private Object value(int depth) {
        if (depth > MAX_DEPTH) {
            throw bad();
        }
        space();
        if (at >= s.length()) {
            throw bad();
        }
        switch (s.charAt(at)) {
            case '{': {
                at++;
                final Map<String, Object> m = new LinkedHashMap<>();
                if (take('}')) {
                    return m;
                }
                do {
                    space();
                    final String k = string();
                    need(':');
                    m.put(k, value(depth + 1));
                } while (take(','));
                need('}');
                return m;
            }
            case '[': {
                at++;
                final List<Object> l = new ArrayList<>();
                if (take(']')) {
                    return l;
                }
                do {
                    l.add(value(depth + 1));
                } while (take(','));
                need(']');
                return l;
            }
            case '"':
                return string();
            case 't':
                return word("true", Boolean.TRUE);
            case 'f':
                return word("false", Boolean.FALSE);
            case 'n':
                return word("null", null);
            default:
                final int from = at;
                while (at < s.length() && "+-.eE0123456789".indexOf(s.charAt(at)) >= 0) {
                    at++;
                }
                try {
                    return Double.valueOf(s.substring(from, at));
                } catch (NumberFormatException e) {
                    throw bad();
                }
        }
    }

    private String string() {
        if (next() != '"') {
            throw bad();
        }
        final StringBuilder b = new StringBuilder();
        for (char c = next(); c != '"'; c = next()) {
            if (c != '\\') {
                b.append(c);
                continue;
            }
            final char e = next();
            final int i = "\"\\/bfnrt".indexOf(e);
            if (i >= 0) {
                b.append("\"\\/\b\f\n\r\t".charAt(i));
            } else if (e == 'u' && at + 4 <= s.length()) {
                try {
                    b.append((char) Integer.parseInt(s.substring(at, at + 4), 16));
                } catch (NumberFormatException x) {
                    throw bad();
                }
                at += 4;
            } else {
                throw bad();
            }
        }
        return b.toString();
    }
}
