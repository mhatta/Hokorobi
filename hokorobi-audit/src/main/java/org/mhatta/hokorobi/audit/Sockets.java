package org.mhatta.hokorobi.audit;

import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** The TCP sockets of the machine at the moment, from {@code /proc/net}. */
final class Sockets {
    private static final int LISTEN = 0x0A;
    private static final int ESTABLISHED = 0x01;
    private static final int SYN_SENT = 0x02;

    record Socket(Address local, Address remote, int uid) {}

    final List<Socket> listening = new ArrayList<>();
    /** Connections that this machine opened. */
    final List<Socket> outgoing = new ArrayList<>();
    /** Whether there was anything to read. */
    final boolean known;

    Sockets(Machine machine) {
        final String four = machine.readQuietly("/proc/net/tcp");
        final String six = machine.readQuietly("/proc/net/tcp6");
        known = four != null;
        final List<Socket> open = new ArrayList<>();
        for (String s : ((four == null ? "" : four) + "\n" + (six == null ? "" : six)).split("\n")) {
            final String[] p = s.strip().split("\\s+");
            if (p.length < 8 || !p[0].matches("\\d+:")) {
                continue;
            }
            try {
                final Socket k = new Socket(address(p[1]), address(p[2]), Integer.parseInt(p[7]));
                final int state = Integer.parseInt(p[3], 16);
                if (state == LISTEN) {
                    listening.add(k);
                } else if (state == ESTABLISHED || state == SYN_SENT) {
                    open.add(k);
                }
            } catch (IllegalArgumentException | StringIndexOutOfBoundsException e) {
                continue; // no line of a table
            }
        }
        for (Socket k : open) {
            // To a port that something here listens on, the other side connected
            if (listening.stream().noneMatch(l -> l.local().port() == k.local().port())) {
                outgoing.add(k);
            }
        }
    }

    /* "0100007F:1F90": words of 32 bits in the order of the machine */
    static Address address(String s) {
        final int colon = s.indexOf(':');
        final String h = s.substring(0, colon);
        if (h.length() != 8 && h.length() != 32) {
            throw new IllegalArgumentException(s);
        }
        final int[] b = new int[h.length() / 2];
        for (int i = 0; i < b.length; i++) {
            final int j = ByteOrder.nativeOrder() == ByteOrder.LITTLE_ENDIAN ? i / 4 * 4 + 3 - i % 4 : i;
            b[j] = Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        }
        final int port = Integer.parseInt(s.substring(colon + 1), 16);
        boolean mapped = b.length == 16 && b[10] == 0xFF && b[11] == 0xFF;
        for (int i = 0; i < 10 && mapped; i++) {
            mapped = b[i] == 0;
        }
        if (b.length == 4 || mapped) {
            final int o = b.length - 4;
            return new Address(b[o] + "." + b[o + 1] + "." + b[o + 2] + "." + b[o + 3], port);
        }
        final StringBuilder t = new StringBuilder();
        for (int i = 0; i < 16; i += 2) {
            t.append(i == 0 ? "" : ":").append(Integer.toHexString(b[i] << 8 | b[i + 1]));
        }
        return new Address(t.toString(), port);
    }
}
