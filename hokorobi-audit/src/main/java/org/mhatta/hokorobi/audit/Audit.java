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
import java.util.function.Function;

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
    private final Users users;
    private final List<Torrc> tors = new ArrayList<>();
    private final Reach reach = new Reach();

    private Audit(Settings settings, Report report) {
        this.settings = settings;
        this.report = report;
        machine = new Machine(settings.root(), report);
        processes = new Processes(machine);
        users = new Users(machine);
    }

    public static void run(Settings settings, Report report) throws NoServiceException {
        new Audit(settings, report).run();
    }

    private void run() throws NoServiceException {
        for (String f : torrcs()) {
            tors.add(new Torrc(f, defaults(f), machine, report));
        }
        final List<Torrc.Service> services = tors.stream().flatMap(t -> t.services.stream()).toList();
        if (services.isEmpty() && settings.servicePorts().isEmpty()) {
            throw new NoServiceException(report.notChecked().isEmpty() ? "no onion service in the torrc of this machine: name the file with"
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
        settings("Apache", Apache.FILES, List.of("apache2", "httpd"), this::apacheFile).forEach(f -> webs.add(new Apache(machine, report, f)));
        settings("nginx", Nginx.FILES, List.of("nginx"), this::nginxFile).forEach(f -> webs.add(new Nginx(machine, report, f)));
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
        unknown(sockets, webs, applications, ssh);
        new Outbound(machine, report, users, sockets).check(tors, webs);
        keys(services, webs);
        if (webs.isEmpty()) {
            report.notChecked("the web server: no Apache or nginx found that the service leads to");
        }
        report.count("tor configurations", tors.size());
        report.count("web servers", webs.size());
    }

    /*
     * The settings that a web server runs with: those that it was started
     * with, or the usual ones.  Without a list of programs, the usual ones.
     */
    private Set<String> settings(String title, List<String> usual, List<String> programs, Function<Processes.Process, String> file) {
        final Set<String> l = new LinkedHashSet<>();
        final Optional<String> first = usual.stream().filter(machine::isFile).findFirst();
        final List<Processes.Process> running = programs.stream().flatMap(p -> processes.named(p).stream()).toList();
        if (running.isEmpty()) {
            if (first.isPresent() && !processes.mayRun(programs.toArray(new String[0]))) {
                report.notChecked(title + ": installed, but not running, so its settings were not looked at");
            } else {
                first.ifPresent(l::add);
            }
            return l;
        }
        final Set<String> others = new LinkedHashSet<>();
        for (Processes.Process p : running) {
            final String f = file.apply(p);
            if (f == null) {
                if (p.isRoots()) {
                    first.ifPresentOrElse(l::add, () -> report.failed(title + " is running, and its settings are not in a usual place"));
                }
            } else if (!p.isRoots()) {
                others.add(f); // perhaps a worker of root's
            } else if (f.startsWith("/") && machine.isFile(f)) {
                l.add(f);
            } else {
                report.failed(title + " is running with the settings " + f + ", which " + (f.startsWith("/") ? "are not there: in a container,"
                        + " run the audit inside" : "cannot be found without its working directory"));
            }
        }
        if (l.isEmpty() && others.isEmpty()) {
            first.ifPresent(l::add);
        }
        others.stream().filter(f -> !l.contains(f)).forEach(f -> report.notChecked("settings of a program called like " + title
                + " that not root started: " + f));
        return l;
    }

    /* The file that Apache was told to read, or null */
    private String apacheFile(Processes.Process p) {
        final String dir = p.after("-d");
        final String f = p.after("-f");
        if (f != null) {
            return f.startsWith("/") || dir == null ? f : dir + "/" + f;
        }
        return dir == null ? null : List.of("/apache2.conf", "/conf/httpd.conf", "/httpd.conf").stream().map(n -> dir + n)
                .filter(machine::isFile).findFirst().orElse(dir + "/apache2.conf");
    }

    /* The same for nginx.  Its workers do not show it, and are left out by the name of the process */
    private String nginxFile(Processes.Process p) {
        final String dir = p.after("-p");
        final String f = p.after("-c");
        if (f != null) {
            return f.startsWith("/") || dir == null ? f : dir + "/" + f;
        }
        return dir == null ? null : List.of("/conf/nginx.conf", "/nginx.conf").stream().map(n -> dir + n)
                .filter(machine::isFile).findFirst().orElse(dir + "/conf/nginx.conf");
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
            if (f == null || !f.startsWith("/") || l.contains(f)) {
                continue;
            }
            if (!isTors(p)) {
                // Anyone can call a program tor, and write its settings
                report.notChecked("a program called tor that neither root nor a user for tor started reads " + f + ": if it is yours,"
                        + " audit it with --torrc");
            } else if (machine.isFile(f)) {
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

    /* The file that distributions put before their users' own, or null */
    private String defaults(String torrc) {
        for (Processes.Process p : processes.named("tor")) {
            if (isTors(p) && torrc.equals(p.after("-f", "--torrc-file"))) {
                final String f = p.after("--defaults-torrc");
                return f != null && f.startsWith("/") && machine.isFile(f) ? f : null;
            }
        }
        // Not running, or hidden: as Debian starts it
        final String f = torrc.equals("/etc/tor/torrc") ? "/usr/share/tor/tor-service-defaults-torrc"
                : torrc.startsWith("/etc/tor/instances/") ? "/usr/share/tor/tor-service-defaults-torrc-instances" : null;
        return f != null && machine.isFile(f) ? f : null;
    }

    private boolean isTors(Processes.Process p) {
        return p.isRoots() || users.isTors(p.uid());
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
            } else if (t.last("HSLayer2Nodes").isEmpty() && processes.withArgument("vanguards").stream().noneMatch(this::isTors)
                    && !machine.exists("/etc/tor/vanguards.conf")) {
                report.add(new Finding("torrc.no-vanguards", Severity.INFO, "Full Vanguards are not in use", t.file, "",
                        "Nothing for most services: tor protects every service with a lighter form.  For one that stays up for more than"
                                + " a month and has adversaries with means, see https://github.com/mikeperry-tor/vanguards."));
            }
            if (t.hasOpenControlPort()) {
                report.add(new Finding("torrc.control-port", Severity.MEDIUM, "Every program on this machine can control tor", t.file, "ControlPort",
                        "Set CookieAuthentication 1, or a HashedControlPassword, or use ControlSocket.  Whoever finds a way to make the"
                                + " site connect to an address of its own machine could ask tor for the server's address, or have it"
                                + " run other services."));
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

    /* Says which of the servers behind the service are none that the audit knows */
    private void unknown(Sockets sockets, List<WebServer> webs, Applications applications, Ssh ssh) {
        final String title = "its server is none whose settings are known (Apache, nginx, HAProxy, Grafana, OpenSSH).  See for yourself"
                + " whether it takes visitors of the service, who come from the machine itself, for local ones";
        for (int port : reach.ports) {
            final boolean used = !sockets.known || sockets.listening.stream().anyMatch(s -> s.local().port() == port);
            if (used && !ssh.ports().contains(port) && !applications.isAt(port)
                    && webs.stream().noneMatch(w -> w.listens().stream().anyMatch(l -> l.matches(port)))) {
                report.notChecked("port " + port + ": " + title);
            }
        }
        for (String s : reach.sockets) {
            if (!applications.isAt(s) && webs.stream().noneMatch(w -> w.listens().stream().anyMatch(l -> s.equals(l.socket())))) {
                report.notChecked(s + ": " + title);
            }
        }
    }

    private void keys(List<Torrc.Service> services, List<WebServer> webs) {
        final Set<String> roots = new LinkedHashSet<>();
        for (WebServer w : webs) {
            roots.addAll(w instanceof Apache a ? a.roots(reach) : ((Nginx) w).roots(reach));
        }
        final Set<String> own = new LinkedHashSet<>();
        services.forEach(s -> own.add(s.dir));
        new Copies(machine, report, own, roots, settings.search(),
                webs.stream().filter(w -> w instanceof Apache).map(w -> (Apache) w).findFirst().orElse(null), reach).check();
    }
}
