package org.mhatta.hokorobi.audit;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** Looks on the server itself for settings that give an onion service away. */
public final class Audit {
    /**
     * @param root         where the server's files are: "/", or a copy
     * @param torrc        the settings of tor, or none to look in the usual places
     * @param servicePorts where the service leads to, if tor runs on another machine
     * @param search       directories to look for copies of keys in besides the usual ones
     */
    public record Settings(Path root, List<String> torrc, List<Integer> servicePorts, List<String> search) {}

    /** There is nothing to audit. */
    public static final class NoServiceException extends Exception {
        private static final long serialVersionUID = 1L;

        NoServiceException(String message) {
            super(message);
        }
    }

    private static final int MAX_ROUNDS = 10;

    private final Settings settings;
    private final Report report;
    private final Machine machine;
    private final Processes processes;
    private final List<Torrc> tors = new ArrayList<>();
    private final Reach reach = new Reach();

    private Audit(Settings settings, Report report) {
        this.settings = settings;
        this.report = report;
        machine = new Machine(settings.root(), report);
        processes = new Processes(machine);
    }

    public static void run(Settings settings, Report report) throws NoServiceException {
        new Audit(settings, report).run();
    }

    private void run() throws NoServiceException {
        for (String f : torrcs()) {
            tors.add(new Torrc(f, machine, report));
        }
        final List<Torrc.Service> services = tors.stream().flatMap(t -> t.services.stream()).toList();
        if (services.isEmpty() && settings.servicePorts().isEmpty()) {
            throw new NoServiceException(report.isComplete() ? "no onion service in the torrc of this machine: name the file with"
                    + " --torrc, or if tor runs on another machine, the ports that it leads to with --service-ports"
                    : "no onion service found, but not all could be read: " + report.notChecked().get(0));
        }
        report.count("onion services", services.size());
        services.forEach(s -> s.targets.forEach(reach::add));
        for (int p : settings.servicePorts()) {
            reach.ports.add(p);
            reach.privateNetwork = true;
        }
        tor();

        final Sockets sockets = new Sockets(machine);
        if (!sockets.known) {
            report.notChecked("open ports and connections: there is no /proc/net/tcp here, so only settings were read");
        }
        final List<WebServer> webs = new ArrayList<>();
        first(Apache.FILES, "Apache", "apache2", "httpd").ifPresent(f -> webs.add(new Apache(machine, report, f)));
        first(Nginx.FILES, "nginx", "nginx").ifPresent(f -> webs.add(new Nginx(machine, report, f)));
        final Applications applications = new Applications(machine, report);
        // A server may pass requests on to another, which may pass them on again
        for (int i = 0, before = -1; i < MAX_ROUNDS && before != reach.size(); i++) {
            before = reach.size();
            webs.stream().filter(w -> w.isReached(reach)).forEach(w -> w.follow(reach));
            applications.follow(reach);
        }
        webs.removeIf(w -> !w.isReached(reach));
        webs.forEach(w -> w.check(reach));
        applications.check(reach, webs);
        final Ssh ssh = new Ssh(machine, report, processes, sockets);
        ssh.check(reach);
        listening(sockets, webs, ssh);
        new Outbound(machine, report, processes, sockets).check(tors, webs);
        keys(services, webs);
        if (webs.isEmpty()) {
            report.notChecked("the web server: no Apache or nginx found that the service leads to");
        }
        report.count("tor configurations", tors.size());
        report.count("web servers", webs.size());
    }

    private Optional<String> first(List<String> files, String title, String... programs) {
        final Optional<String> f = files.stream().filter(machine::isFile).findFirst();
        if (f.isPresent() && !processes.mayRun(programs)) {
            report.notChecked(title + ": installed, but not running, so its settings were not looked at");
            return Optional.empty();
        }
        return f;
    }

    private Set<String> torrcs() {
        final Set<String> l = new LinkedHashSet<>();
        if (!settings.torrc().isEmpty()) {
            for (String f : settings.torrc()) {
                if (machine.isFile(f)) {
                    l.add(f);
                } else {
                    report.failed(f + ": not found");
                }
            }
            return l;
        }
        for (String f : List.of("/etc/tor/torrc", "/usr/local/etc/tor/torrc", "/opt/homebrew/etc/tor/torrc")) {
            if (machine.isFile(f)) {
                l.add(f);
            }
        }
        l.addAll(machine.glob("/etc/tor/instances/*/torrc"));
        for (Processes.Process p : processes.named("tor")) {
            final String f = p.after("-f", "--torrc-file");
            if (f == null || !f.startsWith("/")) {
                continue;
            }
            if (machine.isFile(f)) {
                l.add(f);
            } else {
                report.failed("a tor that is running reads " + f + ", which is not there: in a container, run the audit inside");
            }
        }
        if (!processes.named("arti").isEmpty()) {
            report.failed("Arti is running: its settings are not understood");
        }
        return l;
    }

    private void tor() {
        for (Torrc t : tors) {
            if (t.services.isEmpty()) {
                continue;
            }
            if (t.isSingleOnion()) {
                report.add(new Finding("torrc.single-onion", Severity.HIGH, "The services of this tor are not anonymous: single onion services",
                        t.file, "HiddenServiceNonAnonymousMode", "If the location should be hidden, remove HiddenServiceSingleHopMode and"
                                + " HiddenServiceNonAnonymousMode and make a new onion address.  If the site is public anyway, this is fine."));
            } else if (t.last("HSLayer2Nodes").isEmpty() && processes.withArgument("vanguards").isEmpty()
                    && !machine.exists("/etc/tor/vanguards.conf")) {
                report.add(new Finding("torrc.no-vanguards", Severity.INFO, "Full Vanguards are not in use", t.file, "",
                        "Nothing for most services: tor protects every service with a lighter form.  For one that stays up for more than"
                                + " a month and has adversaries with means, see https://github.com/mikeperry-tor/vanguards."));
            }
            for (Torrc.Service s : t.services) {
                permissions(s);
                s.targets.forEach(x -> elsewhere(s, x));
            }
        }
        final boolean serving = tors.stream().anyMatch(t -> !t.services.isEmpty()) || !settings.servicePorts().isEmpty();
        for (Torrc t : tors) {
            if (serving && t.isRelay()) {
                report.add(new Finding("torrc.relay", Severity.MEDIUM, t.services.isEmpty() ? "Another tor on this machine is a relay"
                        : "This tor is a relay and runs an onion service", t.file, "ORPort", "The address of a relay is public, and anyone can"
                                + " watch whether it and the service are down at the same times.  Run them on different machines."));
            }
        }
    }

    private void elsewhere(Torrc.Service s, Torrc.Target t) {
        if (t.address() == null || t.address().range() == Address.Range.LOOPBACK || t.address().range() == Address.Range.ALL) {
            return;
        }
        final boolean inside = t.address().range() == Address.Range.PRIVATE;
        report.add(new Finding("torrc.port-target", inside ? Severity.LOW : Severity.MEDIUM,
                t.address().range() == Address.Range.NAME ? "tor looks up the name of the server behind the service"
                        : "The way from tor to the server leaves this machine", s.file, t.address().host() + ":" + t.address().port(),
                inside ? "Nothing encrypts this part of the way.  Use 127.0.0.1 or a Unix socket if tor and the server can share a"
                        + " machine; a network of containers on one machine is fine."
                        : "Use an address on this machine: nothing encrypts this part of the way, and a name is asked for past Tor."));
    }

    private void permissions(Torrc.Service s) {
        if (!s.dir.startsWith("/")) {
            report.notChecked("the directory of a service is not an absolute path: " + s.dir);
            return;
        }
        if (!machine.isDirectory(s.dir)) {
            return; // not there yet, or reported as unreadable
        }
        final String key = s.dir + "/hs_ed25519_secret_key";
        try {
            boolean others = true;
            boolean group = true;
            for (Path p = machine.real(s.dir); p != null && p.startsWith(machine.root()); p = p.getParent()) {
                final Set<PosixFilePermission> m = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
                others &= m.contains(PosixFilePermission.OTHERS_EXECUTE);
                group &= m.contains(PosixFilePermission.GROUP_EXECUTE) || m.contains(PosixFilePermission.OTHERS_EXECUTE);
            }
            if (!machine.isFile(key)) {
                return;
            }
            final Set<PosixFilePermission> m = Files.getPosixFilePermissions(machine.real(key), LinkOption.NOFOLLOW_LINKS);
            if (others && m.contains(PosixFilePermission.OTHERS_READ)) {
                found(s, Severity.HIGH, "Every user of this machine can read the service's secret key");
            } else if (group && m.contains(PosixFilePermission.GROUP_READ)) {
                found(s, Severity.MEDIUM, "A group of users of this machine can read the service's secret key");
            }
        } catch (UnsupportedOperationException e) {
            report.notChecked("who may read the service's directory: this system tells it in another way");
        } catch (IOException e) {
            machine.unreadable(s.dir, e);
        }
    }

    private void found(Torrc.Service s, Severity severity, String title) {
        report.add(new Finding("torrc.key-permissions", severity, title, s.dir, "",
                "chmod 700 the directory and 600 the files in it, owned by the user that tor runs as.  Whoever may have copied the key"
                        + " can stand in for the service: if that matters, make a new address."));
    }

    private void listening(Sockets sockets, List<WebServer> webs, Ssh ssh) {
        for (int port : reach.ports) {
            if (ssh.ports().contains(port) || webs.stream().anyMatch(w -> w.isBoundToLoopback(port))) {
                continue;
            }
            final List<Address> at = sockets.known
                    ? sockets.listening.stream().map(Sockets.Socket::local).filter(a -> a.port() == port).toList()
                    : webs.stream().flatMap(w -> w.listens().stream()).map(WebServer.Listen::address)
                            .filter(a -> a != null && a.port() == port).toList();
            if (at.isEmpty()) {
                report.notChecked("port " + port + ", which the service leads to: nothing " + (sockets.known ? "listens there now"
                        : "in the settings of Apache or nginx says who listens there"));
                continue;
            }
            final Set<Address.Range> ranges = new TreeSet<>(at.stream().map(Address::range).toList());
            final boolean everywhere = ranges.contains(Address.Range.ALL) || ranges.contains(Address.Range.PUBLIC);
            if (!everywhere && !ranges.contains(Address.Range.PRIVATE) || !settings.servicePorts().isEmpty() && !everywhere) {
                continue;
            }
            report.add(new Finding("listen.public", everywhere ? Severity.HIGH : Severity.MEDIUM,
                    everywhere ? "The server behind the service answers on the machine's other addresses too"
                            : "The server behind the service answers in the local network too",
                    "port " + port, ranges.contains(Address.Range.ALL) ? "listens on all addresses" : "",
                    "Let it listen on 127.0.0.1 or a Unix socket only.  Whoever tries the service's name at every address of the"
                            + " Internet finds the server, unless a firewall is before it."));
        }
    }

    private void keys(List<Torrc.Service> services, List<WebServer> webs) {
        final Set<String> roots = new LinkedHashSet<>();
        for (WebServer w : webs) {
            roots.addAll(w instanceof Apache a ? a.roots(reach) : ((Nginx) w).roots(reach));
        }
        final Set<String> own = new LinkedHashSet<>();
        services.forEach(s -> own.add(s.dir));
        new Copies(machine, report, own, roots, settings.search(), reach).check();
    }
}
