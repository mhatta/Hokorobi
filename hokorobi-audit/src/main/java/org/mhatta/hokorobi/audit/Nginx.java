package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;

import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** The settings of nginx. */
final class Nginx extends WebServer {
    static final List<String> FILES = List.of("/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf");
    private static final int MAX_DEPTH = 40;

    private final Directive top;
    private final String dir;

    Nginx(Machine machine, Report report, String file) {
        super(machine, report);
        dir = file.substring(0, file.lastIndexOf('/'));
        top = new Directive("", List.of(), file);
        read(file, top, 0);
        user = top.children("user").map(d -> d.arg(0)).findFirst().orElse(null);
        for (Directive s : top.children("http").flatMap(h -> h.children("server")).toList()) {
            final List<Listen> l = new ArrayList<>();
            for (Directive d : s.children("listen").toList()) {
                final boolean isDefault = d.args().contains("default_server") || d.args().contains("default");
                if (d.arg(0).startsWith("unix:")) {
                    l.add(new Listen(null, d.arg(0).substring(5), isDefault));
                } else if (Address.parse(d.arg(0), 80) != null) {
                    l.add(new Listen(Address.parse(d.arg(0), 80), null, isDefault));
                }
            }
            if (s.children("listen").findAny().isEmpty()) {
                l.add(new Listen(new Address("*", 80), null, false));
            }
            sites.add(new Site(s, l, s.children("server_name").flatMap(d -> d.args().stream()).map(Text::lower)
                    .filter(n -> !n.startsWith("~")).toList()));
        }
    }

    @Override
    String id() {
        return "nginx";
    }

    @Override
    String title() {
        return "nginx";
    }

    @Override
    List<Listen> listens() {
        return sites.stream().flatMap(s -> s.listens().stream()).toList();
    }

    private void read(String path, Directive into, int depth) {
        if (depth > MAX_DEPTH) {
            report.failed(path + ": too many files that include each other");
            return;
        }
        final String text = machine.read(path);
        if (text != null) {
            new Parser(text, path, depth).block(into, 0);
        }
    }

    private final class Parser {
        private final String s;
        private final String path;
        private final int depth;
        private int i;

        Parser(String s, String path, int depth) {
            this.s = s;
            this.path = path;
            this.depth = depth;
        }

        void block(Directive into, int level) {
            final List<String> words = new ArrayList<>();
            while (i < s.length()) {
                final char c = s.charAt(i);
                if (Character.isWhitespace(c)) {
                    i++;
                } else if (c == '#') {
                    while (i < s.length() && s.charAt(i) != '\n') {
                        i++;
                    }
                } else if (c == ';') {
                    i++;
                    end(words, into);
                    words.clear();
                } else if (c == '}') {
                    i++;
                    return;
                } else if (c == '{') {
                    i++;
                    final Directive d = new Directive(words.isEmpty() ? "" : words.get(0), words.isEmpty() ? List.of()
                            : words.subList(1, words.size()), path);
                    words.clear();
                    if (d.name().endsWith("_by_lua_block") || level > 100) {
                        skip();
                        continue;
                    }
                    into.children().add(d);
                    block(d, level + 1);
                } else {
                    words.add(word());
                }
            }
        }

        private void end(List<String> words, Directive into) {
            if (words.isEmpty()) {
                return;
            }
            if (words.get(0).equals("include") && words.size() > 1) {
                final String p = words.get(1);
                machine.glob(p.startsWith("/") ? p : dir + "/" + p).forEach(f -> read(f, into, depth + 1));
                return;
            }
            into.children().add(new Directive(words.get(0), words.subList(1, words.size()), path));
        }

        /* Another language: only its braces count */
        private void skip() {
            for (int open = 1; i < s.length() && open > 0; i++) {
                open += s.charAt(i) == '{' ? 1 : s.charAt(i) == '}' ? -1 : 0;
            }
        }

        private String word() {
            final StringBuilder b = new StringBuilder();
            final char q = s.charAt(i);
            if (q == '"' || q == '\'') {
                for (i++; i < s.length() && s.charAt(i) != q; i++) {
                    if (s.charAt(i) == '\\' && i + 1 < s.length() && s.charAt(i + 1) == q) {
                        i++;
                    }
                    b.append(s.charAt(i));
                }
                i++;
                return b.toString();
            }
            while (i < s.length() && !Character.isWhitespace(s.charAt(i)) && s.charAt(i) != ';' && s.charAt(i) != '}') {
                // "${name}" is a variable, any other brace opens a block
                if (s.charAt(i) == '{' && !(b.length() > 0 && b.charAt(b.length() - 1) == '$')) {
                    break;
                }
                if (s.charAt(i) == '{') {
                    while (i < s.length() && s.charAt(i) != '}') {
                        b.append(s.charAt(i++));
                    }
                    if (i >= s.length()) {
                        break;
                    }
                }
                b.append(s.charAt(i++));
            }
            return b.toString();
        }
    }

    @Override
    void follow(Reach r) {
        for (Site s : reached(r)) {
            s.block().walk(d -> backends(d).forEach(r::addBackend));
        }
    }

    /* With the servers of an "upstream" in place of its name */
    private List<String> backends(Directive d) {
        if (!d.is("proxy_pass", "grpc_pass")) {
            return List.of();
        }
        final String host = d.arg(0).replaceFirst("^[a-z]+://", "").replaceFirst("/.*", "");
        for (Directive u : top.children("http").flatMap(h -> h.children("upstream")).toList()) {
            if (u.arg(0).equals(host)) {
                return u.children("server").map(x -> (x.arg(0).startsWith("unix:") ? "" : "http://") + x.arg(0)).toList();
            }
        }
        return List.of(d.arg(0));
    }

    @Override
    void check(Reach r) {
        checkSharedPorts(r);
        for (Site s : reached(r)) {
            for (Directive h : top.children("http").toList()) {
                if (h.children().contains(s.block())) {
                    if (!hasOwnRules(s.block()) && !isReplaced(s.block())) {
                        access(new Rules(h, null), r, true);
                    }
                    access(new Rules(s.block(), new Rules(h, null)), r, false);
                }
            }
            s.block().walk(d -> {
                for (String url : backends(d)) {
                    if (Reach.elsewhere(url) != null) {
                        fetches(d.file(), Reach.elsewhere(url));
                    }
                }
            });
        }
        if (!reached(r).isEmpty()) {
            for (Directive h : top.children("http").toList()) {
                h.children("ssl_stapling").filter(d -> d.arg(0).equals("on")).forEach(d -> stapling(d.file()));
            }
            reached(r).forEach(s -> s.block().children("ssl_stapling").filter(d -> d.arg(0).equals("on")).forEach(d -> stapling(d.file())));
        }
    }

    private static boolean hasOwnRules(Directive d) {
        return d.children("allow", "deny").findAny().isPresent();
    }

    /* Whether every path has rules of its own, so that those of the server count nowhere */
    private static boolean isReplaced(Directive server) {
        return server.children("location").anyMatch(l -> l.args().equals(List.of("/")))
                && server.children("location").allMatch(Nginx::hasOwnRules);
    }

    /* What holds in a block: its own settings, or else those of the one around it */
    private final class Rules {
        final Directive block;
        private final List<Directive> addresses;
        private final Directive password;
        private final boolean any;

        Rules(Directive block, Rules above) {
            this.block = block;
            final List<Directive> own = block.children("allow", "deny").toList();
            addresses = own.isEmpty() && above != null ? above.addresses : own;
            password = block.children("auth_basic").reduce((a, b) -> b).orElse(above == null ? null : above.password);
            any = block.children("satisfy").map(d -> d.arg(0).equals("any")).reduce((a, b) -> b).orElse(above != null && above.any);
        }

        boolean hasOwn() {
            return block.children("allow", "deny", "auth_basic", "satisfy").findAny().isPresent();
        }

        /* The first rule that fits counts */
        private Truth byAddress(Client c) {
            for (Directive d : addresses) {
                if (d.arg(0).equals("all") || c.isIn(d.arg(0))) {
                    return Truth.of(d.is("allow"));
                }
            }
            return Truth.TRUE;
        }

        Truth passes(Client c) {
            Truth open = Truth.TRUE;
            if (password != null) {
                final String realm = value(password.arg(0), c, 0);
                open = realm == null ? Truth.UNKNOWN : Truth.of(realm.equals("off"));
            }
            return any && password != null && !addresses.isEmpty() ? open.or(byAddress(c)) : open.and(byAddress(c));
        }

        /* The first line that tells a visitor of the service from others */
        String shown(Reach r) {
            for (Client c : r.visitors(block)) {
                for (Directive d : addresses) {
                    if (c.isIn(d.arg(0)) && !Client.OUTSIDE.isIn(d.arg(0))) {
                        return d.text();
                    }
                }
            }
            return password == null ? "" : password.text();
        }
    }

    /**
     * What a variable, or a value with one, is for a client: by "geo" and
     * "map", from the address of the client.  Null if it cannot be told.
     */
    private String value(String s, Client c, int depth) {
        if (!s.contains("$")) {
            return s;
        }
        final String name = s.replaceFirst("^\\$\\{(\\w+)}$", "\\$$1");
        if (name.equals("$remote_addr") || name.equals("$realip_remote_addr")) {
            return c.text();
        }
        if (depth > 5) {
            return null;
        }
        for (Directive h : top.children("http").toList()) {
            for (Directive d : h.children("geo").toList()) {
                if (d.arg(d.args().size() - 1).equals(name) && (d.args().size() == 1 || d.arg(0).equals("$remote_addr"))) {
                    return geo(d, c);
                }
            }
            for (Directive d : h.children("map").toList()) {
                if (d.arg(1).equals(name)) {
                    final String key = value(d.arg(0), c, depth + 1);
                    final String v = key == null ? null : map(d, key);
                    return v == null ? null : value(v, c, depth + 1);
                }
            }
        }
        return null;
    }

    private static String geo(Directive geo, Client c) {
        String found = "";
        int bits = -1;
        for (Directive d : geo.children()) {
            if (d.is("ranges", "include")) {
                return null;
            }
            final int n = d.is("default") ? 0 : c.bitsIn(d.written());
            if (n > bits || n == bits && n >= 0 && !d.is("default")) {
                bits = n;
                found = d.arg(0);
            }
        }
        return found;
    }

    private static String map(Directive map, String key) {
        String other = "";
        String fits = null;
        for (Directive d : map.children()) {
            final String k = d.written();
            if (k.equals("include")) {
                return null;
            }
            if (k.equals("default")) {
                other = d.arg(0);
            } else if (k.startsWith("~")) {
                final boolean anyCase = k.startsWith("~*");
                final Truth t = new Client(key, null, false).matches(k.substring(anyCase ? 2 : 1), anyCase);
                if (t == Truth.UNKNOWN) {
                    return null;
                }
                fits = fits == null && t == Truth.TRUE ? d.arg(0) : fits;
            } else if (k.equalsIgnoreCase(key)) {
                return d.arg(0); // before any pattern
            }
        }
        return fits != null ? fits : other;
    }

    /* "if ($a)", "if ($a = x)", "if ($a !~* x)" */
    private Truth condition(Directive d, Client c) {
        final String s = String.join(" ", d.args()).strip().replaceFirst("^\\(", "").replaceFirst("\\)$", "").strip();
        final String[] w = s.split("\\s+", 3);
        final String v = value(w[0], c, 0);
        if (!w[0].startsWith("$") || v == null) {
            return Truth.UNKNOWN;
        }
        if (w.length == 1) {
            return Truth.of(!v.isEmpty() && !v.equals("0"));
        }
        final String x = w.length > 2 ? w[2] : "";
        return switch (w[1]) {
            case "=", "!=" -> Truth.of(x.equals(v)).not(w[1].startsWith("!"));
            case "~", "~*", "!~", "!~*" -> new Client(v, null, false).matches(x, w[1].endsWith("*")).not(w[1].startsWith("!"));
            default -> Truth.UNKNOWN;
        };
    }

    private boolean isByAddress(String s, int depth) {
        if (s.contains("remote_addr")) {
            return true;
        }
        return depth < 5 && top.children("http").flatMap(h -> h.children("geo", "map")).anyMatch(d -> {
            final String name = d.arg(d.args().size() - 1);
            return !name.isEmpty() && s.contains(name) && (d.is("geo") || isByAddress(d.arg(0), depth + 1));
        });
    }

    private void access(Rules rules, Reach r, boolean alone) {
        final Directive d = rules.block;
        if (rules.hasOwn() && !(d.is("server") && isReplaced(d))) {
            final Verdict v = Verdict.of(r.visitors(d), rules::passes, rules.password != null && isByAddress(rules.password.arg(0), 0));
            if (v != Verdict.SAME) {
                localAccess(v, Severity.MEDIUM, d.file(), place(d) + rules.shown(r));
            }
        }
        if (alone) {
            return;
        }
        for (Directive x : d.children()) {
            if (x.is("if")) {
                final Verdict v = branch(x, r);
                if (v != Verdict.SAME) {
                    localAccess(v, Severity.MEDIUM, x.file(), place(d) + x.text());
                }
            } else if (!x.children().isEmpty()) {
                access(new Rules(x, rules), r, false);
            }
        }
    }

    /* Whether those are turned away for whom the condition holds, or all others */
    private Verdict branch(Directive d, Reach r) {
        final boolean away = d.children("return").anyMatch(x -> x.arg(0).matches("[345]\\d\\d|https?://.*")) || d.children("deny").findAny().isPresent();
        final boolean served = d.children("return").anyMatch(x -> x.arg(0).matches("2\\d\\d"))
                || d.children("proxy_pass", "fastcgi_pass", "uwsgi_pass").findAny().isPresent();
        if (away || served) {
            return Verdict.of(r.visitors(d), c -> condition(d, c).not(away), isByAddress(String.join(" ", d.args()), 0));
        }
        // "set" and the like: what comes of it stands elsewhere
        return r.visitors(d).stream().anyMatch(c -> condition(d, c) != condition(d, Client.OUTSIDE)
                || condition(d, c) == Truth.UNKNOWN && isByAddress(String.join(" ", d.args()), 0)) ? Verdict.UNCLEAR : Verdict.SAME;
    }

    private static String place(Directive d) {
        return d.is("server") ? "" : d.text() + ": ";
    }

    /** The directories that the sites serve. */
    List<String> roots(Reach r) {
        final List<String> l = new ArrayList<>();
        for (Site s : reached(r)) {
            s.block().all("root", "alias").forEach(d -> l.add(d.arg(0)));
        }
        top.children("http").flatMap(h -> h.children("root")).forEach(d -> l.add(d.arg(0)));
        return l.stream().filter(p -> p.startsWith("/") && !p.contains("$")).toList();
    }

    boolean hasPhp(Reach r) {
        return reached(r).stream().anyMatch(s -> !s.block().all("fastcgi_pass").isEmpty());
    }
}
