package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** The I2P routers of the machine, Java I2P and i2pd: the tunnels to its sites, and who gets to the routers themselves. */
final class I2p {
    private static final String JAVA = "/var/lib/i2p/i2p-config";
    private static final String I2PD = "/etc/i2pd";
    private static final String I2PD_DATA = "/var/lib/i2pd";
    private static final String CONSOLE = "the router console";
    /* As the routers write the names of the tunnels that lead to a server; those for UDP have no part in a web site */
    private static final Set<String> SERVERS = Set.of("server", "httpserver", "httpbidirserver", "ircserver", "http", "irc");
    private static final Set<String> HTTP = Set.of("httpserver", "httpbidirserver", "http");
    /* 7658: the web server that comes with Java I2P */
    private static final Set<Integer> WEB = Set.of(80, 8000, 8080, 7658);
    private static final Pattern NUMBERED = Pattern.compile("(tunnel|clientApp)\\.(\\d+)\\.(.+)");

    /**
     * A tunnel that leads to a server.
     *
     * @param http        whether it is one for web sites, which minds the headers
     * @param type        as the settings have it
     * @param key         the file with the private key, or null
     * @param uniqueLocal whether each visitor comes from another address of 127.0.0.0/8
     * @param host        the Host header that every request gets, or null for the visitor's own
     */
    record Tunnel(String name, String file, boolean http, String type, List<Torrc.Target> targets, String key, boolean uniqueLocal, String host) {}

    /** Where a router takes orders or passes on what others ask for. */
    private record Entrance(String what, String file, Address address, boolean password) {}

    private final Machine machine;
    private final Report report;
    private final List<Tunnel> tunnels = new ArrayList<>();
    private final List<Entrance> entrances = new ArrayList<>();
    private final Set<Integer> users = new LinkedHashSet<>();
    private int routers;

    /** @param dirs where the settings are, or none for the usual places */
    I2p(Machine machine, Report report, Processes processes, List<String> dirs) {
        this.machine = machine;
        this.report = report;
        if (!dirs.isEmpty()) {
            for (String d : dirs) {
                if (isI2pd(d)) {
                    i2pd(d, d, null);
                } else if (isJava(d)) {
                    java(d);
                } else {
                    report.failed(d + ": no settings of an I2P router there");
                }
            }
            return;
        }
        final Set<String> java = new LinkedHashSet<>(List.of(JAVA, "/var/lib/i2p", "/root/.i2p"));
        java.addAll(machine.glob("/home/*/.i2p"));
        for (Processes.Process p : processes.named("java")) {
            p.args().stream().filter(a -> a.startsWith("-Di2p.dir.config=/")).forEach(a -> java.add(a.substring(a.indexOf('=') + 1)));
        }
        java.stream().filter(this::isJava).forEach(this::java);

        boolean named = false;
        for (Processes.Process p : processes.named("i2pd")) {
            final String conf = option(p, "conf");
            if (conf != null && conf.startsWith("/") && machine.isFile(conf)) {
                final String data = option(p, "datadir");
                i2pd(conf.replaceFirst("/[^/]*$", ""), data != null ? data : conf.startsWith(I2PD) ? I2PD_DATA : null, p);
                named |= conf.startsWith(I2PD);
            }
        }
        if (!named && isI2pd(I2PD)) {
            i2pd(I2PD, I2PD_DATA, null);
        }
        final Set<String> own = new LinkedHashSet<>(List.of("/root/.i2pd"));
        own.addAll(machine.glob("/home/*/.i2pd"));
        own.stream().filter(this::isI2pd).forEach(d -> i2pd(d, d, null));
    }

    private boolean isJava(String dir) {
        return List.of("i2ptunnel.config", "i2ptunnel.config.d", "clients.config", "clients.config.d", "router.config").stream()
                .anyMatch(f -> machine.exists(dir + "/" + f));
    }

    private boolean isI2pd(String dir) {
        return machine.isFile(dir + "/i2pd.conf") || machine.isFile(dir + "/tunnels.conf");
    }

    /* "--conf=FILE" or "--conf FILE" */
    private static String option(Processes.Process p, String name) {
        return p.args().stream().filter(a -> a.startsWith("--" + name + "=")).findFirst().map(a -> a.substring(name.length() + 3))
                .orElseGet(() -> p.after("--" + name));
    }

    private void java(String dir) {
        routers++;
        users.add(machine.owner(dir));
        // Since 0.9.42 a file for each; the single one is then no longer read
        final boolean split = machine.isDirectory(dir + "/i2ptunnel.config.d");
        for (String f : split ? machine.glob(dir + "/i2ptunnel.config.d/*.config") : List.of(dir + "/i2ptunnel.config")) {
            numbered(f, "tunnel").values().forEach(m -> javaTunnel(m, f, dir));
        }
        final Map<String, String> router = properties(dir + "/router.config");
        final boolean password = router.getOrDefault("routerconsole.auth.enable", "").equals("true");
        for (String f : machine.isDirectory(dir + "/clients.config.d") ? machine.glob(dir + "/clients.config.d/*.config") : List.of(dir + "/clients.config")) {
            for (Map<String, String> m : numbered(f, "clientApp").values()) {
                if (m.getOrDefault("startOnLoad", "true").equals("false")) {
                    continue;
                }
                final String main = m.getOrDefault("main", "");
                final List<String> args = List.of(m.getOrDefault("args", "").replace("\"", "").strip().split("[ ,]+"));
                if (main.endsWith(".RouterConsoleRunner")) {
                    listeners(args).forEach(a -> entrances.add(new Entrance(CONSOLE, f, a, password)));
                } else if (main.endsWith(".SAMBridge")) {
                    final List<String> l = args.stream().filter(a -> !a.contains("=")).toList();
                    final String host = l.size() > 2 ? l.get(l.size() - 2) : "127.0.0.1";
                    entrance("the SAM bridge", f, host, l.size() > 1 ? l.get(l.size() - 1) : "7656", args.contains("sam.auth=true"));
                }
            }
        }
        entrance("the I2CP interface", dir + "/router.config", router.getOrDefault("i2cp.tcp.bindAllInterfaces", "").equals("true") ? "0.0.0.0"
                : router.getOrDefault("i2cp.hostname", "127.0.0.1"), router.getOrDefault("i2cp.port", "7654"),
                router.getOrDefault("i2cp.auth", "").equals("true"));
    }

    /* "7657 ::1,127.0.0.1 -s 7667 ::1,127.0.0.1 ./webapps/": a port, then where it is open */
    private static List<Address> listeners(List<String> args) {
        final List<Address> l = new ArrayList<>();
        String port = null;
        boolean hosts = true;
        for (String a : args) {
            if (a.matches("\\d{1,5}")) {
                if (!hosts) {
                    l.add(Address.parse("127.0.0.1:" + port, -1));
                }
                port = a;
                hosts = false;
            } else if (port != null && !a.startsWith("-") && !a.contains("/")) {
                l.add(Address.parse(bracket(a) + ":" + port, -1));
                hosts = true;
            }
        }
        if (!hosts) {
            l.add(Address.parse("127.0.0.1:" + port, -1));
        }
        l.removeIf(a -> a == null);
        return l;
    }

    private static String bracket(String host) {
        return host.indexOf(':') >= 0 && !host.startsWith("[") ? "[" + host + "]" : host;
    }

    private void entrance(String what, String file, String host, String port, boolean password) {
        final Address a = port.matches("\\d{1,5}") ? Address.parse(bracket(host) + ":" + port, -1) : null;
        if (a != null) {
            entrances.add(new Entrance(what, file, a, password));
        }
    }

    private void javaTunnel(Map<String, String> m, String file, String dir) {
        final String type = m.getOrDefault("type", "");
        final String name = m.getOrDefault("name", "without a name");
        if (!SERVERS.contains(type)) {
            if (type.matches("(http|connect|irc)?client|socks(irc)?tunnel") && !m.getOrDefault("startOnLoad", "true").equals("false")) {
                entrance("the client tunnel \"" + name + "\"", file, m.getOrDefault("interface", "127.0.0.1"), m.getOrDefault("listenPort", ""),
                        m.getOrDefault("option.proxyAuth", "false").matches("true|basic|digest"));
            }
            return;
        }
        final String file0 = m.getOrDefault("privKeyFile", "");
        final String key = file0.isEmpty() ? null : file0.startsWith("/") ? file0 : dir + "/" + file0;
        // The one that comes with every router, and was never started
        if (m.getOrDefault("startOnLoad", "true").equals("false") && (key == null || !machine.isFile(key))) {
            return;
        }
        final List<Torrc.Target> targets = new ArrayList<>();
        target(targets, name, file, m.getOrDefault("targetHost", ""), m.getOrDefault("targetPort", ""));
        m.forEach((k, v) -> {
            if (k.startsWith("option.targetForPort.")) {
                final Address a = Address.parse(v, -1);
                target(targets, name, file, a == null ? "" : a.host(), a == null ? "" : String.valueOf(a.port()));
            }
        });
        final String host = m.getOrDefault("spoofedHost", "");
        tunnels.add(new Tunnel(name, file, HTTP.contains(type), type, targets, key, m.getOrDefault("option.enableUniqueLocal", "").equals("true"),
                HTTP.contains(type) && !host.isEmpty() ? host : null));
    }

    private void target(List<Torrc.Target> to, String tunnel, String file, String host, String port) {
        final Address a = host.isEmpty() || !port.matches("\\d{1,5}") ? null : Address.parse(bracket(host) + ":" + port, -1);
        if (a == null) {
            report.failed(file + ": where the tunnel \"" + tunnel + "\" leads is not understood");
        } else {
            to.add(new Torrc.Target(a, null));
        }
    }

    /** @param data where relative names of files begin; null for what the settings say, or the usual */
    private void i2pd(String dir, String data, Processes.Process p) {
        routers++;
        final String conf = p != null ? option(p, "conf") : dir + "/i2pd.conf";
        final String text = machine.read(conf);
        final Map<String, Map<String, String>> ini = Ini.parse(text == null ? "" : text);
        final Map<String, String> top = ini.get("");
        final String home = data != null && p != null ? data : top.getOrDefault("datadir", data != null ? data : dir);
        users.add(machine.owner(home));
        final Set<String> files = new LinkedHashSet<>();
        final String given = p != null && option(p, "tunconf") != null ? option(p, "tunconf") : top.getOrDefault("tunconf", "");
        files.add(!given.isEmpty() ? given : machine.isFile(dir + "/tunnels.conf") ? dir + "/tunnels.conf" : home + "/tunnels.conf");
        final String more = p != null && option(p, "tunnelsdir") != null ? option(p, "tunnelsdir") : top.getOrDefault("tunnelsdir", "");
        for (String d : !more.isEmpty() ? List.of(more) : List.of(dir + "/tunnels.conf.d", dir + "/tunnels.d", home + "/tunnels.d")) {
            files.addAll(machine.glob(d + "/*.conf"));
        }
        // Debian has the same files at two places
        final Set<String> seen = new LinkedHashSet<>();
        for (String f : files) {
            final String t = seen.add(real(f)) ? machine.read(f) : null;
            if (t != null) {
                Ini.parse(t).forEach((name, m) -> i2pdTunnel(name, m, f, home));
            }
        }
        entrance(ini, conf, "http", CONSOLE, "7070", true, "auth");
        entrance(ini, conf, "httpproxy", "the HTTP proxy", "4444", true, null);
        entrance(ini, conf, "socksproxy", "the SOCKS proxy", "4447", true, null);
        entrance(ini, conf, "sam", "the SAM bridge", "7656", true, null);
        entrance(ini, conf, "bob", "the BOB interface", "2827", false, null);
        entrance(ini, conf, "i2cp", "the I2CP interface", "7654", false, null);
        entrance(ini, conf, "i2pcontrol", "I2PControl", "7650", false, null);
    }

    private String real(String f) {
        try {
            return machine.real(f).toString();
        } catch (java.io.IOException e) {
            return f; // which reading it will tell
        }
    }

    private void entrance(Map<String, Map<String, String>> ini, String file, String section, String what, String port, boolean on, String auth) {
        final Map<String, String> m = new LinkedHashMap<>(ini.getOrDefault(section, Map.of()));
        // "http.address = ..." before the first section is the same
        ini.get("").forEach((k, v) -> {
            if (k.startsWith(section + ".")) {
                m.putIfAbsent(k.substring(section.length() + 1), v);
            }
        });
        if (isTrue(m.getOrDefault("enabled", String.valueOf(on)))) {
            entrance(what, file, m.getOrDefault("address", "127.0.0.1"), m.getOrDefault("port", port), auth != null && isTrue(m.getOrDefault(auth, "")));
        }
    }

    private static boolean isTrue(String s) {
        return s.matches("(?i)true|1|yes|on");
    }

    private void i2pdTunnel(String name, Map<String, String> m, String file, String home) {
        final String type = m.getOrDefault("type", "");
        if (type.matches("client|socks|httpproxy")) {
            entrance("the client tunnel \"" + name + "\"", file, m.getOrDefault("address", "127.0.0.1"), m.getOrDefault("port", ""), false);
        }
        if (!SERVERS.contains(type)) {
            return;
        }
        final List<Torrc.Target> targets = new ArrayList<>();
        target(targets, name, file, m.getOrDefault("host", ""), m.getOrDefault("port", ""));
        final String keys = m.getOrDefault("keys", "");
        final String host = m.getOrDefault("hostoverride", "");
        tunnels.add(new Tunnel(name, file, HTTP.contains(type), type, targets,
                keys.isEmpty() || keys.startsWith("transient") || keys.equals("shareddest") ? null : keys.startsWith("/") ? keys : home + "/" + keys,
                isTrue(m.getOrDefault("enableuniquelocal", "true")), HTTP.contains(type) && !host.isEmpty() ? host : null));
    }

    /* "tunnel.0.name=..." by its number; a file for one tunnel goes without the first part */
    private Map<String, Map<String, String>> numbered(String file, String what) {
        final Map<String, Map<String, String>> all = new LinkedHashMap<>();
        properties(file).forEach((k, v) -> {
            final Matcher m = NUMBERED.matcher(k);
            final boolean numbered = m.matches() && m.group(1).equals(what);
            all.computeIfAbsent(numbered ? m.group(2) : "", n -> new LinkedHashMap<>()).put(numbered ? m.group(3) : k, v);
        });
        return all;
    }

    /* As I2P's DataHelper reads them: nothing is escaped, and a comment may follow */
    private Map<String, String> properties(String file) {
        final Map<String, String> all = new LinkedHashMap<>();
        final String text = machine.read(file);
        for (String s : (text == null ? "" : text).split("\r?\n")) {
            final String line = s.replaceFirst("#.*", "").strip();
            final int eq = line.indexOf('=');
            if (eq > 0 && !line.startsWith(";")) {
                all.put(line.substring(0, eq), line.substring(eq + 1).strip());
            }
        }
        return all;
    }

    List<Tunnel> tunnels() {
        return tunnels;
    }

    int routers() {
        return routers;
    }

    /** The files with the keys of the sites. */
    Set<String> keys() {
        final Set<String> l = new LinkedHashSet<>();
        tunnels.stream().map(Tunnel::key).filter(k -> k != null && machine.isFile(k)).forEach(l::add);
        return l;
    }

    /** The numbers of the users that the routers run as. */
    Set<Integer> users() {
        return users;
    }

    void addTo(Reach r) {
        for (Tunnel t : tunnels) {
            t.targets().forEach(x -> r.add(x, t.uniqueLocal(), t.host()));
        }
    }

    /** @param webs the web servers that visitors get to */
    void check(Reach r, List<WebServer> webs) {
        for (Tunnel t : tunnels) {
            t.targets().forEach(x -> elsewhere(t, x.address()));
            final Machine.Readers readers = t.key() == null ? Machine.Readers.OWNER : machine.readers(t.key());
            if (readers != Machine.Readers.OWNER) {
                report.add(new Finding("i2p.key-permissions", readers.severity(), readers.title(), t.key(), "",
                        "chmod 600 the file, owned by the user that the router runs as.  Whoever may have copied the key can stand in for"
                                + " the site: if that matters, make a new address."));
            }
            if (!t.http() && t.targets().stream().anyMatch(x -> isPlainWeb(x.address().port(), webs))) {
                report.add(new Finding("i2p.tunnel-type", Severity.LOW, "A web site is behind a tunnel that is not one for web sites", t.file(),
                        t.name() + ": type=" + t.type(), "Use the type httpserver (i2pd: http).  Another lets the server's version and clock out, and lets"
                                + " visitors write the X-I2P-Dest headers themselves, by which a site may tell them apart."));
            }
        }
        entrances.stream().map(Entrance::what).distinct().forEach(w -> entrances(w, r));
    }

    private static boolean isPlainWeb(int port, List<WebServer> webs) {
        return port != 443 && port != 8443 && (WEB.contains(port) || webs.stream().anyMatch(w -> w.listens().stream().anyMatch(l -> l.matches(port))));
    }

    private void elsewhere(Tunnel t, Address a) {
        final Address.Range range = a.range();
        if (range == Address.Range.LOOPBACK || range == Address.Range.ALL) {
            return;
        }
        final boolean inside = range == Address.Range.PRIVATE;
        report.add(new Finding("i2p.tunnel-target", inside ? Severity.LOW : Severity.MEDIUM,
                range == Address.Range.NAME ? "The I2P router looks up the name of the server behind the site"
                        : "The way from the I2P router to the server leaves this machine", t.file(), t.name() + ": " + a.host() + ":" + a.port(),
                inside ? "Nothing encrypts this part of the way.  Use 127.0.0.1 if the router and the server can share a machine; a network of"
                        + " containers on one machine is fine."
                        : "Use an address on this machine: nothing encrypts this part of the way, and a name is asked for past I2P."));
    }

    /* The worst for each kind: a console listens at several addresses */
    private void entrances(String what, Reach r) {
        final boolean console = what.equals(CONSOLE);
        final List<Entrance> all = entrances.stream().filter(e -> e.what().equals(what)).toList();
        final String id = console ? "i2p.console" : "i2p.interface";
        for (Entrance e : all) {
            final Address.Range range = e.address().range();
            if (r.ports.contains(e.address().port()) && range != Address.Range.PUBLIC) {
                report.add(new Finding(id, e.password() ? Severity.MEDIUM : Severity.HIGH, "Visitors of the site can reach " + what, e.file(),
                        "port " + e.address().port(), "Lead no tunnel there, nor the web server's proxy.  " + (console
                                ? "The console shows the router's IP address and controls it."
                                : "Whoever gets there can act as this router's own user.")));
            } else if (range == Address.Range.ALL || range == Address.Range.PUBLIC || range == Address.Range.PRIVATE) {
                final boolean inside = range == Address.Range.PRIVATE;
                report.add(new Finding(id, e.password() || inside ? Severity.LOW : console ? Severity.HIGH : Severity.MEDIUM,
                        "Others than this machine can reach " + what, e.file(), e.address().host() + ":" + e.address().port()
                                + (e.password() ? "" : ", no password"),
                        "Let it listen on 127.0.0.1, and use SSH to get to it from elsewhere.  Unless a firewall is before it, this shows to whoever tries the"
                                + " port that a router runs here" + (console ? ", and what sites it has." : ", and lets them use it.")));
            }
        }
    }
}
