package org.mhatta.hokorobi.audit;

import java.util.Set;
import java.util.TreeSet;

/**
 * What a visitor of the onion services gets to: the ports and Unix sockets
 * that tor connects to, and those that a server there passes requests on to.
 */
final class Reach {
    final Set<Integer> ports = new TreeSet<>();
    final Set<String> sockets = new TreeSet<>();
    /** Visitors come from the machine's own address, so rules for local clients let them in. */
    boolean local;
    /** Visitors come from an address of a private network. */
    boolean privateNetwork;

    void add(Torrc.Target t) {
        if (t.socket() != null) {
            sockets.add(t.socket());
            local = true;
            return;
        }
        switch (t.address().range()) {
            case LOOPBACK, ALL -> {
                ports.add(t.address().port());
                local = true;
            }
            case PRIVATE -> {
                // Perhaps this machine by its other address, perhaps another one
                ports.add(t.address().port());
                local = true;
                privateNetwork = true;
            }
            default -> { }
        }
    }

    boolean has(Address a, String socket) {
        return socket != null ? sockets.contains(socket) : a != null && ports.contains(a.port());
    }

    int size() {
        return ports.size() + sockets.size();
    }

    /** Whether a rule that lets in this address or network lets in visitors of the service. */
    boolean isLetInBy(String address) {
        final Address.Range r = Address.range(address);
        return local && (r == Address.Range.LOOPBACK || address.equals("unix:")) || privateNetwork && r == Address.Range.PRIVATE;
    }

    /** Adds the server that a web server passes requests on to, if it is on this machine. */
    void addBackend(String url) {
        final String u = url.replaceFirst("^(https?|h2c?|ajp|balancer|fcgi|uwsgi|ws|wss)://", "");
        if (u.startsWith("unix:")) {
            sockets.add(u.substring(5).replaceFirst("[|:].*", ""));
            return;
        }
        final Address a = Address.parse(u.replaceFirst("/.*", ""), url.startsWith("https") ? 443 : 80);
        if (a != null && a.range() == Address.Range.LOOPBACK) {
            ports.add(a.port());
        }
    }

    /** The host of an address on the Internet that a web server passes requests on to, or null. */
    static String elsewhere(String url) {
        if (!url.matches("(https?|h2c?|ajp|fcgi|wss?)://[^/$%]+(/.*)?")) {
            return null;
        }
        final Address a = Address.parse(url.replaceFirst("^[a-z0-9]+://", "").replaceFirst("/.*", ""), 80);
        if (a == null || a.host().endsWith(".onion")) {
            return null;
        }
        // A name without a dot is one of a container or an upstream
        return a.range() == Address.Range.PUBLIC || a.range() == Address.Range.NAME && a.host().contains(".")
                && !a.host().matches(".*\\.(local|internal|lan|home\\.arpa|i2p)") ? a.host() : null;
    }
}
