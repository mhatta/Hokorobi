package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** HAProxy, PHP-FPM and Grafana: what they let local clients see. */
final class Applications {
    private static final String HAPROXY = "/etc/haproxy/haproxy.cfg";
    private static final String GRAFANA = "/etc/grafana/grafana.ini";
    private static final Pattern ADDRESS = Pattern.compile("[0-9a-fA-F.:]+(/\\d+)?|localhost");
    private static final Pattern SECTION = Pattern.compile("(global|defaults|frontend|backend|listen|peers|resolvers|userlist|program|cache)\\b.*");

    private final Machine machine;
    private final Report report;
    /* Of HAProxy: one list of lines for each section */
    private final List<List<String>> sections = new ArrayList<>();
    private final Map<String, Map<String, String>> grafana;
    private final int grafanaPort;

    Applications(Machine machine, Report report) {
        this.machine = machine;
        this.report = report;
        final String text = machine.read(HAPROXY);
        for (String line : (text == null ? "" : text).split("\r?\n")) {
            final String s = line.replaceFirst("#.*", "").strip();
            if (SECTION.matcher(s).matches()) {
                sections.add(new ArrayList<>());
            }
            if (!s.isEmpty() && !sections.isEmpty()) {
                sections.get(sections.size() - 1).add(s);
            }
        }
        final String ini = machine.read(GRAFANA);
        grafana = Ini.parse(ini == null ? "" : ini);
        final String port = grafana.getOrDefault("server", Map.of()).getOrDefault("http_port", "3000");
        grafanaPort = ini != null && port.matches("\\d{1,5}") ? Integer.parseInt(port) : -1;
    }

    /* Where HAProxy listens: addresses, and paths of Unix sockets */
    private List<String> binds() {
        final List<String> l = new ArrayList<>();
        for (List<String> section : sections) {
            for (String s : section) {
                final String[] w = s.split("\\s+");
                if (w[0].equals("bind") && w.length > 1) {
                    for (String a : w[1].split(",")) {
                        l.add(a.replaceFirst("^(ipv[46]|unix)@", "").replaceFirst("^:::", "[::]:"));
                    }
                }
            }
        }
        return l;
    }

    private boolean isReached(Reach r) {
        return binds().stream().anyMatch(b -> b.startsWith("/") ? r.sockets.contains(b) : r.has(Address.parse(b, -1), null));
    }

    boolean isAt(int port) {
        return port == grafanaPort || binds().stream().map(b -> Address.parse(b, -1)).anyMatch(a -> a != null && a.port() == port);
    }

    boolean isAt(String socket) {
        return binds().contains(socket);
    }

    void follow(Reach r) {
        if (!isReached(r)) {
            return;
        }
        sections.forEach(l -> l.stream().map(s -> s.split("\\s+")).filter(w -> w[0].equals("server") && w.length > 2)
                .forEach(w -> r.addBackend(w[2].startsWith("/") ? "unix:" + w[2] : "http://" + w[2])));
    }

    void check(Reach r, List<WebServer> webs) {
        if (isReached(r)) {
            haproxy(r);
        }
        if (webs.stream().anyMatch(w -> w instanceof Apache a ? a.hasPhp(r) : ((Nginx) w).hasPhp(r))) {
            php();
        }
        grafana(r);
    }

    private void haproxy(Reach r) {
        for (List<String> section : sections) {
            boolean statistics = false;
            boolean password = false;
            for (String s : section) {
                statistics |= s.matches("stats\\s+(enable|uri)\\b.*");
                password |= s.matches("stats\\s+(auth|http-request\\s+(auth|deny))\\b.*");
                final List<String> sources = sources(s);
                if (r.isIn(sources)) {
                    report.add(new Finding("haproxy.local-access", Severity.MEDIUM,
                            "HAProxy takes every visitor of the service for a local client", HAPROXY, section.get(0) + ": src " + String.join(" ", sources),
                            "Tor connects from the machine itself.  Do not decide by the address of the client what it may see."));
                }
            }
            if (statistics && !password) {
                report.add(new Finding("haproxy.stats", Severity.MEDIUM, "HAProxy shows its statistics without a password", HAPROXY, section.get(0),
                        "Add \"stats auth\", or bind the statistics to a port of 127.0.0.1 that no HiddenServicePort leads to."));
            }
        }
    }

    /* The addresses in "acl NAME src [-OPTION] ADDRESS..." or "if { src ADDRESS }" */
    private static List<String> sources(String line) {
        final List<String> l = new ArrayList<>();
        boolean source = false;
        for (String w : line.split("\\s+")) {
            if (w.equals("src")) {
                source = true;
            } else if (source && ADDRESS.matcher(w).matches()) {
                l.add(w);
            } else if (source && !w.startsWith("-")) {
                source = false;
            }
        }
        return l;
    }

    private void php() {
        final List<String> files = new ArrayList<>(machine.glob("/etc/php/*/fpm/pool.d/*.conf"));
        files.addAll(machine.glob("/etc/php-fpm.d/*.conf"));
        for (String f : files) {
            final String text = machine.read(f);
            if (text == null) {
                continue;
            }
            Ini.parse(text).forEach((pool, m) -> {
                final String path = m.getOrDefault("pm.status_path", "");
                if (!path.isEmpty()) {
                    report.add(new Finding("php.status-path", Severity.LOW, "PHP-FPM has a status page", f, "[" + pool + "] pm.status_path = " + path,
                            "See that the web server does not pass this path on, or remove the line: the page shows the addresses that are"
                                    + " being asked for."));
                }
            });
        }
    }

    private void grafana(Reach r) {
        if (!r.ports.contains(grafanaPort)) {
            return;
        }
        final Map<String, Map<String, String>> all = grafana;
        final Map<String, String> proxy = all.getOrDefault("auth.proxy", Map.of());
        final String list = proxy.getOrDefault("whitelist", "");
        if (proxy.getOrDefault("enabled", "").equals("true") && (list.isEmpty() || r.isIn(List.of(list.split("[,\\s]+"))))) {
            report.add(new Finding("grafana.auth-proxy", Severity.HIGH, "Grafana lets local clients say who they are", GRAFANA, "[auth.proxy] enabled",
                    "Visitors of the service come from the machine itself and can call themselves the administrator.  Turn auth.proxy off,"
                            + " or have the web server before it remove the header that names the user."));
        }
        if (all.getOrDefault("auth.anonymous", Map.of()).getOrDefault("enabled", "").equals("true")) {
            report.add(new Finding("grafana.anonymous", Severity.LOW, "Grafana shows its pages without a login", GRAFANA, "[auth.anonymous] enabled",
                    "Turn auth.anonymous off if the machine's own figures are not for everyone: they help to recognize it."));
        }
    }
}
