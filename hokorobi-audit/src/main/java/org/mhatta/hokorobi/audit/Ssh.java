package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** SSH servers: whether one that the service leads to shows the host key of one that others can reach. */
final class Ssh {
    private static final String FILE = "/etc/ssh/sshd_config";
    private static final int MAX_DEPTH = 16; // sshd's own

    private static final class Server {
        final Set<Integer> ports = new TreeSet<>();
        final List<Address> addresses = new ArrayList<>();
        final Set<String> keys = new LinkedHashSet<>();
        String file;
        boolean inMatch;
    }

    private final Machine machine;
    private final Report report;
    private final Sockets sockets;
    private final List<Server> servers = new ArrayList<>();

    Ssh(Machine machine, Report report, Processes processes, Sockets sockets) {
        this.machine = machine;
        this.report = report;
        this.sockets = sockets;
        final Set<String> files = new LinkedHashSet<>();
        files.add(FILE);
        for (Processes.Process p : processes.named("sshd")) {
            if (p.isRoots() && p.after("-f") != null && p.after("-f").startsWith("/")) {
                files.add(p.after("-f"));
            }
        }
        for (String f : files) {
            if (!machine.isFile(f)) {
                continue;
            }
            final Server s = new Server();
            s.file = f;
            read(f, s, 0);
            if (s.ports.isEmpty()) {
                s.ports.add(22);
            }
            if (s.keys.isEmpty()) {
                s.keys.addAll(List.of("/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key"));
            }
            s.addresses.stream().filter(a -> a.port() > 0).forEach(a -> s.ports.add(a.port()));
            servers.add(s);
        }
    }

    private void read(String file, Server s, int depth) {
        final String text = depth > MAX_DEPTH ? null : machine.read(file);
        if (text == null) {
            return;
        }
        // A Match block of an included file ends with it
        final boolean before = s.inMatch;
        for (String line : text.split("\r?\n")) {
            final String[] w = line.strip().replaceFirst("\\s#.*", "").split("\\s*=\\s*|\\s+");
            if (w.length < 2 || w[0].startsWith("#")) {
                continue;
            }
            final String v = w[1].replace("\"", "");
            switch (Text.lower(w[0])) {
                case "match" -> s.inMatch = !Text.lower(v).equals("all");
                case "include" -> {
                    for (int i = 1; i < w.length; i++) {
                        final String p = w[i].replace("\"", "");
                        machine.glob(p.startsWith("/") ? p : "/etc/ssh/" + p).forEach(f -> read(f, s, depth + 1));
                    }
                }
                case "port" -> {
                    if (!s.inMatch && v.matches("\\d{1,5}")) {
                        s.ports.add(Integer.parseInt(v));
                    }
                }
                case "listenaddress" -> {
                    final Address a = Address.parse(v, 0);
                    if (!s.inMatch && a != null) {
                        s.addresses.add(a);
                    }
                }
                case "hostkey" -> {
                    if (!s.inMatch) {
                        s.keys.add(v);
                    }
                }
                default -> { }
            }
        }
        s.inMatch = before;
    }

    /** The ports of all SSH servers. */
    Set<Integer> ports() {
        final Set<Integer> l = new HashSet<>();
        servers.forEach(s -> l.addAll(s.ports));
        return l;
    }

    private boolean isElsewhere(Server s) {
        if (sockets.known) {
            return sockets.listening.stream().map(Sockets.Socket::local).anyMatch(a -> s.ports.contains(a.port())
                    && a.range() != Address.Range.LOOPBACK);
        }
        return s.addresses.isEmpty() || s.addresses.stream().anyMatch(a -> a.range() != Address.Range.LOOPBACK);
    }

    void check(Reach r) {
        for (Server s : servers) {
            if (s.ports.stream().noneMatch(r.ports::contains)) {
                continue;
            }
            for (Server o : servers) {
                if (isElsewhere(o) && o.keys.stream().anyMatch(s.keys::contains)) {
                    report.add(new Finding("ssh.shared-host-key", Severity.HIGH,
                            "SSH over the service shows the same host key as over the machine's other addresses", s.file,
                            s == o ? "" : "shares its key with " + o.file,
                            "Search engines collect the keys of all SSH servers on the Internet, and find the machine by this one.  Let"
                                    + " sshd listen on 127.0.0.1 only, or run a second sshd for the service with HostKey files of its own."));
                    break;
                }
            }
        }
    }
}
