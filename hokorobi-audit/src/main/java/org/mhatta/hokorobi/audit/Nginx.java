package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** The settings of nginx. */
final class Nginx extends WebServer {
    static final List<String> FILES = List.of("/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf");
    private static final int MAX_DEPTH = 40;
    private static final Pattern LOCAL_IF = Pattern.compile("(?s).*\\$remote_addr.*(127\\\\?\\.0|::1).*");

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
                    access(h, r, false, true);
                }
            }
            access(s.block(), r, hasPassword(top.children("http").findFirst().orElse(top), false), false);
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

    private static boolean hasPassword(Directive d, boolean above) {
        return d.children("auth_basic").map(x -> !x.arg(0).equals("off")).reduce((a, b) -> b).orElse(above);
    }

    private void access(Directive d, Reach r, boolean passwordAbove, boolean alone) {
        final boolean password = hasPassword(d, passwordAbove);
        final boolean any = d.children("satisfy").anyMatch(x -> x.arg(0).equals("any"));
        final Directive allow = d.children("allow").filter(x -> r.isLetInBy(x.arg(0))).findFirst().orElse(null);
        if (allow != null && d.children("deny").findAny().isPresent() && (!password || any)) {
            localAccess(Severity.MEDIUM, allow.file(), place(d) + allow.text());
        }
        if (d.is("if") && r.local && LOCAL_IF.matcher(String.join(" ", d.args())).matches()) {
            localAccess(Severity.MEDIUM, d.file(), d.text());
        }
        if (!alone) {
            d.children().forEach(c -> access(c, r, password, false));
        }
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
