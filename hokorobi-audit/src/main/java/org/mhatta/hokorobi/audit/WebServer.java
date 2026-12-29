package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** What Apache and nginx have in common: sites that share addresses, told apart by the Host header. */
abstract class WebServer {
    /** An address that a site or the server listens on; {@code socket} for a Unix socket. */
    record Listen(Address address, String socket, boolean isDefault) {
        boolean matches(int port) {
            return address != null && address.port() == port;
        }

        boolean isWildcard() {
            return address != null && address.range() == Address.Range.ALL;
        }
    }

    record Site(Directive block, List<Listen> listens, List<String> names) {}

    final Machine machine;
    final Report report;
    final List<Site> sites = new ArrayList<>();
    /** The user that the server runs as, or null. */
    String user;

    WebServer(Machine machine, Report report) {
        this.machine = machine;
        this.report = report;
    }

    /** The part of the names of findings before the dot. */
    abstract String id();

    abstract String title();

    /** Where the server listens by its own settings. */
    abstract List<Listen> listens();

    boolean isReached(Reach r) {
        return listens().stream().anyMatch(l -> r.has(l.address(), l.socket()));
    }

    /**
     * The sites that a visitor of the service may ask for at a port.  A site
     * bound to the address itself goes before those bound to all of them.
     */
    List<Site> sitesAt(int port) {
        final List<Site> bound = sites.stream().filter(s -> s.listens().stream()
                .anyMatch(l -> l.matches(port) && l.address().range() == Address.Range.LOOPBACK)).toList();
        return !bound.isEmpty() ? bound
                : sites.stream().filter(s -> s.listens().stream().anyMatch(l -> l.matches(port) && !isPublicOnly(l))).toList();
    }

    /* As above.  An I2P tunnel may ask for the same name whatever the visitor wrote: then there is only the site with that name, or the first */
    private List<Site> sitesAt(int port, Reach r) {
        final List<Site> all = sitesAt(port);
        final Set<String> asked = r.hosts(port);
        if (asked == null || all.size() < 2 || all.stream().flatMap(s -> s.names().stream()).anyMatch(n -> !n.matches("[A-Za-z0-9._-]*"))) {
            return all;
        }
        final Set<Site> l = new LinkedHashSet<>();
        for (String host : asked) {
            l.add(all.stream().filter(s -> s.names().stream().anyMatch(host::equalsIgnoreCase)).findFirst()
                    .orElseGet(() -> first(all, port)));
        }
        return List.copyOf(l);
    }

    private static Site first(List<Site> at, int port) {
        return at.stream().filter(s -> s.listens().stream().anyMatch(l -> l.matches(port) && l.isDefault())).findFirst().orElse(at.get(0));
    }

    private static boolean isPublicOnly(Listen l) {
        return l.address().range() == Address.Range.PUBLIC;
    }

    /** All sites that a visitor may ask for. */
    Set<Site> reached(Reach r) {
        final Set<Site> l = new LinkedHashSet<>();
        r.ports.forEach(p -> l.addAll(sitesAt(p, r)));
        for (Site s : sites) {
            if (s.listens().stream().anyMatch(x -> x.socket() != null && r.sockets.contains(x.socket()))) {
                l.add(s);
            }
        }
        return l;
    }

    /** Whether what a visitor of the service gets at a port is there for the machine's other addresses too. */
    boolean isBoundToLoopback(int port) {
        final List<Site> l = sitesAt(port);
        return !l.isEmpty() && l.stream().allMatch(s -> s.listens().stream().filter(x -> x.matches(port))
                .allMatch(x -> x.address().range() == Address.Range.LOOPBACK));
    }

    /** Passes on what is behind the server. */
    abstract void follow(Reach r);

    abstract void check(Reach r);

    static boolean isClearnetName(String name) {
        return name.contains(".") && !name.endsWith(".onion") && !name.endsWith(".i2p") && Address.range(name) == Address.Range.NAME
                && !name.matches(".*\\.(localhost|localdomain|local|internal|lan|invalid|test)");
    }

    void checkSharedPorts(Reach r) {
        for (int port : r.ports) {
            final List<Site> at = sitesAt(port, r);
            final List<String> names = at.stream().flatMap(s -> s.names().stream()).filter(WebServer::isClearnetName).distinct().toList();
            if (names.isEmpty()) {
                continue;
            }
            final Site first = first(at, port);
            final boolean isFirst = first.names().stream().anyMatch(WebServer::isClearnetName);
            final String seen = "port " + port + ": " + String.join(", ", names.subList(0, Math.min(5, names.size())))
                    + (names.size() > 5 ? " and " + (names.size() - 5) + " more" : "");
            final String advice = "Give the onion service a port of its own on 127.0.0.1, with no other site on it, and let"
                    + " HiddenServicePort lead there.  Better still, keep clearnet sites on another machine.";
            report.add(new Finding(id() + ".shared-port", isFirst ? Severity.HIGH : Severity.MEDIUM,
                    isFirst ? "A clearnet site answers visitors of the service who ask for an unknown name"
                            : "Visitors of the service can ask for a clearnet site by its name",
                    first.block().file(), seen, advice));
        }
    }

    void localAccess(Verdict v, Severity severity, String file, String seen) {
        if (v == Verdict.LETS_IN) {
            report.add(new Finding(id() + ".local-access", severity, "What is meant for local clients is open to every visitor of the service",
                    file, seen, "Tor connects from the machine itself, so this rule lets everyone in.  Turn the page off, or ask for"
                            + " a password, or serve it at a port that no HiddenServicePort leads to."));
        } else {
            report.add(new Finding(id() + ".local-access", Severity.LOW, "A rule goes by the address of the client, and is not understood",
                    file, seen, "See for yourself whether it lets in what comes from the machine itself, as all visitors of the service do."));
        }
    }

    void fetches(String file, String host) {
        report.add(new Finding("outbound.proxy", Severity.MEDIUM, "The web server passes requests on to a host on the Internet, past Tor",
                file, host, "That host, and whoever is on the way, learns the server's address each time.  Serve the content"
                        + " from this machine, or let the connection go through tor's SocksPort."));
    }

    void stapling(String file) {
        report.add(new Finding("outbound.stapling", Severity.LOW, "The web server asks the certificate's issuer for its status, past Tor",
                file, "", "Turn OCSP stapling off for the onion service: the issuer learns the server's address."));
    }
}
