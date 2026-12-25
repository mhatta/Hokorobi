package org.mhatta.hokorobi.audit;

import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Text;

/**
 * Someone who asks a server for a page, as the server sees them.  What a rule
 * is worth shows in comparing two: a visitor of the onion service, who comes
 * from the machine itself, and anyone else.
 *
 * @param text    the address in the server's spelling; "unix:" for a Unix socket
 * @param address its bytes, or null for a Unix socket
 * @param own     whether the server has the same address, as both are this machine
 */
record Client(String text, byte[] address, boolean own) {
    /** Anyone: an address that no one has. */
    static final Client OUTSIDE = of("198.51.100.77", false);
    static final Client UNIX = new Client("unix:", null, true);

    private static final int MAX_PATTERN = 300;
    private static final int MAX_STEPS = 20_000;

    /** @return null if it is no address */
    static Client of(String s, boolean own) {
        final byte[] b = bytes(s);
        return b == null ? null : new Client(s, b, own);
    }

    boolean isLoopback() {
        return address != null && Address.range(text) == Address.Range.LOOPBACK;
    }

    private static byte[] bytes(String s) {
        final String[] p;
        final byte[] b;
        if (s.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            p = s.split("\\.");
            b = new byte[4];
            for (int i = 0; i < 4; i++) {
                final int n = Integer.parseInt(p[i]);
                if (n > 255) {
                    return null;
                }
                b[i] = (byte) n;
            }
            return b;
        }
        if (Text.lower(s).matches("::ffff:\\d{1,3}(\\.\\d{1,3}){3}")) {
            return bytes(s.substring(7));
        }
        final String six = Hosts.ipv6(s);
        if (six == null) {
            return null;
        }
        p = six.replaceFirst("%.*", "").split(":");
        b = new byte[16];
        for (int i = 0; i < 8; i++) {
            final int n = Integer.parseInt(p[i], 16);
            b[2 * i] = (byte) (n >> 8);
            b[2 * i + 1] = (byte) n;
        }
        return b;
    }

    /** How many bits of a network's address fit this client; -1 if it is not in it. */
    int bitsIn(String network) {
        if (address == null) {
            return network.equals("unix:") ? 0 : -1;
        }
        final int slash = network.indexOf('/');
        String net = slash < 0 ? network : network.substring(0, slash);
        int bits = -1;
        // Apache takes "127" and "192.168." too
        if (net.matches("\\d{1,3}(\\.\\d{1,3}){0,2}\\.?")) {
            net = net.replaceFirst("\\.$", "");
            final int given = net.split("\\.").length;
            bits = 8 * given;
            net = net + ".0".repeat(4 - given);
        }
        final byte[] n = bytes(net);
        if (n == null || n.length != address.length) {
            return -1;
        }
        if (slash >= 0) {
            final String m = network.substring(slash + 1);
            if (m.matches("\\d{1,3}")) {
                bits = Integer.parseInt(m);
            } else {
                final byte[] mask = bytes(m);
                if (mask == null || mask.length != 4) {
                    return -1;
                }
                bits = Integer.bitCount((mask[0] & 0xFF) << 24 | (mask[1] & 0xFF) << 16 | (mask[2] & 0xFF) << 8 | mask[3] & 0xFF);
            }
        } else if (bits < 0) {
            bits = 8 * n.length;
        }
        if (bits > 8 * n.length) {
            return -1;
        }
        for (int i = 0; i < bits; i++) {
            if (((n[i / 8] ^ address[i / 8]) >> 7 - i % 8 & 1) != 0) {
                return -1;
            }
        }
        return bits;
    }

    boolean isIn(String network) {
        return bitsIn(network) >= 0;
    }

    /** Whether a regular expression of a setting is found in the address; unknown if it cannot be told. */
    Truth matches(String pattern, boolean anyCase) {
        if (pattern.length() > MAX_PATTERN) {
            return Truth.UNKNOWN;
        }
        try {
            return Truth.of(Pattern.compile(pattern, anyCase ? Pattern.CASE_INSENSITIVE : 0).matcher(new Bounded(text, new int[1])).find());
        } catch (PatternSyntaxException | TooSlowException | StackOverflowError e) {
            return Truth.UNKNOWN;
        }
    }

    private static final class TooSlowException extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    /* An .htaccess file may be anyone's, and its pattern may be built to take for ever */
    private record Bounded(CharSequence s, int[] steps) implements CharSequence {
        @Override
        public char charAt(int i) {
            if (++steps[0] > MAX_STEPS) {
                throw new TooSlowException();
            }
            return s.charAt(i);
        }

        @Override
        public int length() {
            return s.length();
        }

        @Override
        public CharSequence subSequence(int from, int to) {
            return new Bounded(s.subSequence(from, to), steps);
        }

        @Override
        public String toString() {
            return s.toString();
        }
    }
}
