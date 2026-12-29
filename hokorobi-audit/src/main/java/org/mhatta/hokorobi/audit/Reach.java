package org.mhatta.hokorobi.audit;

import java.util.Collection;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * What a visitor of the onion services and I2P sites gets to: the ports and
 * Unix sockets that tor and the I2P router connect to, and those that a server there passes requests on to.
 */
final class Reach {
    /* Any that an I2P router might take */
    private static final String UNIQUE = "127.83.142.71";

    final Set<Integer> ports = new TreeSet<>();
    final Set<String> sockets = new TreeSet<>();
    /** Visitors come from an address of a private network, which is not known. */
    boolean privateNetwork;
    /* As the servers see them */
    private final Map<String, Client> visitors = new TreeMap<>();

    /* The names that tunnels ask for at a port, whatever the visitor wrote; null for the visitor's own */
    private final Map<Integer, Set<String>> hosts = new TreeMap<>();

    /**
     * Where an I2P tunnel leads to.
     *
     * @param uniqueLocal whether it connects from an address of 127.0.0.0/8 that is another for each visitor
     * @param host        the name that it asks for, or null for the visitor's own
     */
    void add(Torrc.Target t, boolean uniqueLocal, String host) {
        final int port = t.address().port();
        if (uniqueLocal && t.address().range() == Address.Range.LOOPBACK && !t.address().host().contains(":")) {
            ports.add(port);
            visitors.put(UNIQUE, Client.of(UNIQUE, false));
        } else {
            put(t);
        }
        hosts.computeIfAbsent(port, p -> new HashSet<>()).add(host);
    }

    void add(Torrc.Target t) {
        put(t);
        if (t.address() != null) {
            hosts.computeIfAbsent(t.address().port(), p -> new HashSet<>()).add(null);
        }
    }

    /** The names that visitors get at a port, if the tunnels decide on them; null if a visitor can ask for any. */
    Set<String> hosts(int port) {
        final Set<String> l = hosts.get(port);
        return l == null || l.contains(null) ? null : l;
    }

    private void put(Torrc.Target t) {
        if (t.socket() != null) {
            sockets.add(t.socket());
            visitors.put("unix:", Client.UNIX);
            return;
        }
        switch (t.address().range()) {
            case LOOPBACK, ALL -> {
                ports.add(t.address().port());
                from(t.address().host());
            }
            case PRIVATE -> {
                // Perhaps this machine by its other address, perhaps another one
                ports.add(t.address().port());
                privateNetwork = true;
                final Client c = Client.of(t.address().host(), true);
                if (c != null) {
                    visitors.put(c.text(), c);
                }
            }
            default -> { }
        }
    }

    boolean has(Address a, String socket) {
        return socket != null ? sockets.contains(socket) : a != null && ports.contains(a.port());
    }

    int size() {
        return ports.size() + sockets.size() + visitors.size();
    }

    /* Linux connects to 127.0.0.2 from 127.0.0.1 too */
    private void from(String host) {
        if (!host.equals("::1") && !host.startsWith("0:")) {
            visitors.put("127.0.0.1", Client.of("127.0.0.1", true));
        }
        if (!host.startsWith("127.")) {
            visitors.put("::1", Client.of("::1", true));
        }
    }

    /**
     * Visitors of the service as a server sees them.  If tor runs on another
     * machine, its address is taken to be any that the rules name.
     */
    Collection<Client> visitors(Directive block) {
        if (!privateNetwork) {
            return visitors.values();
        }
        final Map<String, Client> all = new TreeMap<>(visitors);
        block.walk(d -> d.args().forEach(a -> addNamed(all, a)));
        return all.values();
    }

    private static void addNamed(Map<String, Client> to, String network) {
        if (Address.range(network) == Address.Range.PRIVATE) {
            String s = network.replaceFirst("/.*", "").replaceFirst("\\.$", "");
            while (s.matches("\\d+(\\.\\d+){0,2}")) {
                s += ".0";
            }
            final Client c = Client.of(s, false);
            if (c != null && to.size() < 50) {
                to.put(s, c);
            }
        }
    }

    /** Whether a list of addresses has that of a visitor. */
    boolean isIn(Collection<String> networks) {
        final Map<String, Client> all = new TreeMap<>(visitors);
        if (privateNetwork) {
            networks.forEach(n -> addNamed(all, n));
        }
        return all.values().stream().anyMatch(c -> networks.stream().anyMatch(n -> c.isIn(n) || n.equals("localhost") && c.isLoopback()));
    }

    /** Adds the server that a web server passes requests on to, if it is on this machine. */
    void addBackend(String url) {
        if (url.contains("fcgi:") || url.contains("uwsgi:")) {
            return; // an application, not a server with rules of its own
        }
        final String u = url.replaceFirst("^(https?|h2c?|ajp|balancer|fcgi|uwsgi|ws|wss)://", "");
        if (u.startsWith("unix:")) {
            sockets.add(u.substring(5).replaceFirst("[|:].*", ""));
            visitors.put("unix:", Client.UNIX);
            return;
        }
        final Address a = Address.parse(u.replaceFirst("/.*", ""), url.startsWith("https") ? 443 : 80);
        if (a != null && a.range() == Address.Range.LOOPBACK) {
            ports.add(a.port());
            // A web server may pass the visitor's name on
            hosts.computeIfAbsent(a.port(), p -> new HashSet<>()).add(null);
            from(a.host());
        }
    }

    /** The host of an address on the Internet that a web server passes requests on to, or null. */
    static String elsewhere(String url) {
        if (!url.matches("(https?|h2c?|ajp|fcgi|wss?)://[^/$%]+(/.*)?")) {
            return null;
        }
        final Address a = Address.parse(url.replaceFirst("^[a-z0-9]+://", "").replaceFirst("/.*", "").replaceFirst("^.*@", ""), 80);
        if (a == null || a.host().endsWith(".onion")) {
            return null;
        }
        // A name without a dot is one of a container or an upstream
        return a.range() == Address.Range.PUBLIC || a.range() == Address.Range.NAME && a.host().contains(".")
                && !a.host().matches(".*\\.(local|internal|lan|home\\.arpa|i2p)") ? a.host() : null;
    }
}
