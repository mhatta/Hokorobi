package org.mhatta.hokorobi.audit;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** The users of the machine, from {@code /etc/passwd}. */
final class Users {
    /* As distributions name the user that tor runs as */
    private static final Set<String> TOR = Set.of("debian-tor", "tor", "_tor", "toranon");

    private static final Set<String> I2P = Set.of("i2psvc", "i2pd", "_i2pd", "i2p");

    private final Map<Integer, String> names = new HashMap<>();

    Users(Machine machine) {
        final String text = machine.read("/etc/passwd");
        for (String s : (text == null ? "" : text).split("\n")) {
            final String[] p = s.split(":");
            if (p.length > 2 && p[2].matches("\\d{1,9}")) {
                names.putIfAbsent(Integer.parseInt(p[2]), p[0]);
            }
        }
    }

    /** The name, or the number if there is none. */
    String name(int uid) {
        return names.getOrDefault(uid, String.valueOf(uid));
    }

    /** Whether this is a user that a distribution made for an I2P router. */
    boolean isI2ps(int uid) {
        return I2P.contains(name(uid));
    }

    /** Whether this is a user for tor.  Debian makes one for each instance: "_tor-NAME". */
    boolean isTors(int uid) {
        return TOR.contains(name(uid)) || name(uid).startsWith("_tor-");
    }
}
