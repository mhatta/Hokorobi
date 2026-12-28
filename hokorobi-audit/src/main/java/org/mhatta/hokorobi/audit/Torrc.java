package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;

import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Text;

/** The settings of one tor. */
final class Torrc {
    private static final int MAX_DEPTH = 31; // tor's own

    /** @param name in small letters */
    record Option(String name, String value, String file) {}

    /** Where a port of a service leads: an address, or the path of a Unix socket. */
    record Target(Address address, String socket) {}

    static final class Service {
        final String dir;
        final String file;
        final List<Target> targets = new ArrayList<>();
        boolean groupReadable;

        Service(String dir, String file) {
            this.dir = dir;
            this.file = file;
        }
    }

    final String file;
    final List<Option> options = new ArrayList<>();
    final List<Service> services = new ArrayList<>();
    private final Machine machine;
    private final Report report;

    /** @param defaults the settings that come before these, as tor's option --defaults-torrc names them, or null */
    Torrc(String file, String defaults, Machine machine, Report report) {
        this.file = file;
        this.machine = machine;
        this.report = report;
        if (defaults != null) {
            read(defaults, 0);
        }
        read(file, 0);
        services();
    }

    private void read(String path, int depth) {
        if (depth > MAX_DEPTH) {
            report.failed(path + ": too many files that include each other");
            return;
        }
        final String text = machine.read(path);
        if (text == null) {
            return;
        }
        // A line that ends in a backslash goes on in the next, past comments
        final StringBuilder line = new StringBuilder();
        for (String s : text.split("\r?\n", -1)) {
            if (line.length() > 0 && s.strip().startsWith("#")) {
                continue;
            }
            if (s.endsWith("\\") && !s.strip().startsWith("#")) {
                line.append(s, 0, s.length() - 1);
                continue;
            }
            option(line.append(s).toString().strip(), path, depth);
            line.setLength(0);
        }
        option(line.toString().strip(), path, depth);
    }

    private void option(String line, String path, int depth) {
        if (line.isEmpty() || line.startsWith("#")) {
            return;
        }
        final String[] p = line.split("[ \t]+", 2);
        final String name = Text.lower(p[0]);
        final String value = value(p.length > 1 ? p[1] : "");
        if (name.equals("%include")) {
            for (String f : machine.glob(value)) {
                if (machine.isDirectory(f)) {
                    for (String n : machine.list(f)) {
                        if (!n.startsWith(".") && machine.isFile(f + "/" + n)) {
                            read(f + "/" + n, depth + 1);
                        }
                    }
                } else {
                    read(f, depth + 1);
                }
            }
            return;
        }
        if (name.startsWith("/")) {
            options.removeIf(o -> o.name().equals(name.substring(1)));
            return;
        }
        options.add(new Option(name.startsWith("+") ? name.substring(1) : name, value, path));
    }

    /* A quoted value as a whole, or all up to a comment */
    private static String value(String s) {
        if (s.startsWith("\"")) {
            final StringBuilder b = new StringBuilder();
            for (int i = 1; i < s.length() && s.charAt(i) != '"'; i++) {
                if (s.charAt(i) == '\\' && i + 1 < s.length()) {
                    i++;
                }
                b.append(s.charAt(i));
            }
            return b.toString();
        }
        final int hash = s.indexOf('#');
        return (hash < 0 ? s : s.substring(0, hash)).strip();
    }

    private void services() {
        Service at = null;
        for (Option o : options) {
            if (o.name().equals("hiddenservicedir")) {
                at = new Service(o.value().length() > 1 && o.value().endsWith("/") ? o.value().substring(0, o.value().length() - 1)
                        : o.value(), o.file());
                services.add(at);
            } else if (at != null && o.name().equals("hiddenserviceport")) {
                final Target t = target(o.value());
                if (t == null) {
                    report.failed(o.file() + ": a HiddenServicePort that is not understood: " + o.value());
                } else {
                    at.targets.add(t);
                }
            } else if (at != null && o.name().equals("hiddenservicedirgroupreadable")) {
                at.groupReadable = o.value().equals("1");
            }
        }
    }

    static Target target(String value) {
        final String[] p = value.split("[ \t]+", 2);
        if (!p[0].matches("\\d{1,5}")) {
            return null;
        }
        final String to = p.length > 1 ? p[1].strip() : p[0];
        if (to.startsWith("unix:")) {
            return new Target(null, to.substring(5).replace("\"", ""));
        }
        final Address a = Address.parse(to, Integer.parseInt(p[0]));
        if (a == null) {
            return null;
        }
        // A port alone is one of this machine
        return new Target(a.host().equals("*") ? new Address("127.0.0.1", a.port()) : a, null);
    }

    /** The last value, which is the one that counts; "" if there is none. */
    String last(String name) {
        return options.stream().filter(o -> o.name().equals(Text.lower(name))).reduce((a, b) -> b).map(Option::value).orElse("");
    }

    boolean isSingleOnion() {
        return last("HiddenServiceNonAnonymousMode").equals("1") || last("HiddenServiceSingleHopMode").equals("1");
    }

    /** Whether the control port, which tells all that tor knows, asks for no password. */
    boolean hasOpenControlPort() {
        return options.stream().anyMatch(o -> o.name().equals("controlport") && !o.value().isEmpty() && !o.value().matches("0|unix:.*"))
                && !last("CookieAuthentication").equals("1") && last("HashedControlPassword").isEmpty();
    }

    boolean isRelay() {
        return options.stream().anyMatch(o -> o.name().equals("orport") && !o.value().equals("0") && !o.value().isEmpty());
    }
}
