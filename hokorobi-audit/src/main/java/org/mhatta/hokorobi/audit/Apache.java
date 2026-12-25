package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** The settings of the Apache web server. */
final class Apache extends WebServer {
    static final List<String> FILES = List.of("/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf",
            "/usr/local/apache2/conf/httpd.conf", "/usr/local/etc/apache24/httpd.conf");
    private static final int MAX_DEPTH = 40;
    private static final int MAX_BLOCKS = 100;
    private static final int MAX_LINE = 100_000;
    private static final int MAX_HTACCESS_LINE = 8192;
    private static final String[] SET = {"setenvif", "setenvifnocase", "setenvifexpr", "browsermatch", "browsermatchnocase"};
    private static final Pattern VARIABLE = Pattern.compile("\\$\\{([A-Za-z0-9_]+)}");
    /* Often built in: that no LoadModule names them says nothing */
    private static final Set<String> BUILT_IN = Set.of("core", "so", "http", "unixd", "log_config", "logio", "version", "watchdog",
            "mpm_event", "mpm_worker", "mpm_prefork");
    /* The same on every machine with the package */
    private static final Pattern HARMLESS_ALIAS = Pattern.compile("/(icons|error|manual|javascript)\\b.*|/\\.well-known/acme-challenge.*");
    private static final Set<String> PATHS = Set.of("location", "locationmatch", "directory", "directorymatch", "files", "filesmatch");

    private final Map<String, String> variables = new HashMap<>();
    private final Set<String> modules = new HashSet<>();
    private final Directive top;
    private String serverRoot;
    /* For the values of variables, which can double with each line */
    private int room = 4_000_000;

    Apache(Machine machine, Report report, String file) {
        super(machine, report);
        serverRoot = file.substring(0, file.lastIndexOf('/'));
        environment(serverRoot + "/envvars");
        top = new Directive("", List.of(), file);
        read(file, new ArrayList<>(List.of(top)), 0);
        user = top.children("user").map(d -> d.arg(0)).reduce((a, b) -> b).orElse(null);
        for (Directive v : top.all("virtualhost")) {
            final List<Listen> l = new ArrayList<>();
            for (String s : v.args()) {
                final Address a = Address.parse(s, -1);
                if (a != null) {
                    // Without a port: every one
                    if (a.port() < 0) {
                        for (Listen x : listens()) {
                            if (x.address() != null) {
                                l.add(new Listen(new Address(a.host(), x.address().port()), null, false));
                            }
                        }
                    } else {
                        l.add(new Listen(a, null, false));
                    }
                }
            }
            final List<String> names = new ArrayList<>();
            v.children("servername").forEach(d -> names.add(name(d.arg(0))));
            v.children("serveralias").forEach(d -> d.args().forEach(s -> names.add(name(s))));
            sites.add(new Site(v, l, names));
        }
    }

    private static String name(String s) {
        return Text.lower(s.replaceFirst("^https?://", "").replaceFirst(":\\d+$", ""));
    }

    @Override
    String id() {
        return "apache";
    }

    @Override
    String title() {
        return "Apache";
    }

    @Override
    List<Listen> listens() {
        final List<Listen> l = new ArrayList<>();
        for (Directive d : top.all("listen")) {
            final Address a = Address.parse(d.arg(0), 80);
            if (a != null) {
                l.add(new Listen(a, null, false));
            }
        }
        return l;
    }

    /* Debian's "export APACHE_LOG_DIR=/var/log/apache2$SUFFIX" */
    private void environment(String file) {
        final String text = machine.read(file);
        if (text == null) {
            return;
        }
        for (String s : text.split("\r?\n")) {
            final Matcher m = Pattern.compile("\\s*export\\s+([A-Za-z0-9_]+)=(\\S*).*").matcher(s);
            if (m.matches()) {
                variables.put(m.group(1), m.group(2).replaceAll("\\$\\{?SUFFIX}?|[\"']", ""));
            }
        }
    }

    private void read(String path, List<Directive> open, int depth) {
        if (depth > MAX_DEPTH) {
            report.failed(path + ": too many files that include each other");
            return;
        }
        final String text = machine.read(path);
        if (text == null) {
            return;
        }
        parse(text, path, open, depth);
    }

    /* @param depth of files that include each other, or -1 for a file of a site, which may set less */
    private void parse(String text, String path, List<Directive> open, int depth) {
        final int base = open.size();
        final StringBuilder line = new StringBuilder();
        for (String s : text.split("\r?\n", -1)) {
            if (s.endsWith("\\")) {
                line.append(s, 0, s.length() - 1);
                continue;
            }
            line(line.append(s).toString().strip(), path, open, base, depth);
            line.setLength(0);
        }
        // A block that a file leaves open is an error to Apache
        while (open.size() > base) {
            open.remove(open.size() - 1);
        }
    }

    private void line(String s, String path, List<Directive> open, int base, int depth) {
        if (s.isEmpty() || s.startsWith("#")) {
            return;
        }
        if (s.startsWith("</")) {
            if (open.size() > base) {
                open.remove(open.size() - 1);
            }
            return;
        }
        // Apache takes no longer line either
        if (depth < 0 && s.length() > MAX_HTACCESS_LINE) {
            return;
        }
        final boolean block = s.startsWith("<");
        final String t = replace(block ? s.substring(1).replaceFirst(">\\s*$", "") : s);
        final List<String> words = words(t);
        if (words.isEmpty()) {
            return;
        }
        final Directive at = open.get(open.size() - 1);
        final Directive d = new Directive(words.get(0), words.subList(1, words.size()), path);
        if (block && open.size() >= MAX_BLOCKS) {
            // Kept in the count, to find the ends
            report.failed(path + ": more than " + MAX_BLOCKS + " blocks in each other");
            open.add(new Directive("(off)", List.of(), path));
            return;
        }
        if (block) {
            // What does not apply is read as well, to find its end, and then hangs nowhere;
            // a condition that does goes for its content
            final boolean condition = d.is("ifmodule", "ifdefine", "ifversion", "iffile", "ifdirective", "ifsection");
            if (at.is("(off)") || condition && !applies(d)) {
                open.add(new Directive("(off)", List.of(), path));
            } else if (d.is("limit", "limitexcept") && d.args().stream().anyMatch(m -> m.equalsIgnoreCase("GET")) != d.is("limit")) {
                open.add(new Directive("(off)", List.of(), path)); // other requests than those to read
            } else if (condition || d.is("limit", "limitexcept", "macro")) {
                open.add(new Directive(at.name(), at.written(), at.args(), at.children(), at.file()));
            } else {
                at.children().add(d);
                open.add(d);
            }
            return;
        }
        if (at.is("(off)")) {
            return;
        }
        if (depth < 0) {
            at.children().add(d);
            return;
        }
        switch (d.name()) {
            case "define" -> define(d.arg(0), d.arg(1), path);
            case "undefine" -> variables.remove(d.arg(0));
            case "loadmodule" -> modules.add(d.arg(0).replaceFirst("_module$", ""));
            case "serverroot" -> serverRoot = d.arg(0);
            case "include", "includeoptional" -> {
                final String p = absolute(d.arg(0));
                for (String f : machine.glob(p)) {
                    if (machine.isDirectory(f)) {
                        machine.list(f).forEach(n -> read(f + "/" + n, open, depth + 1));
                    } else {
                        read(f, open, depth + 1);
                    }
                }
                return;
            }
            default -> { }
        }
        at.children().add(d);
    }

    /* Separated by blanks, or in quotes, in which a backslash goes before a quote */
    static List<String> words(String s) {
        final List<String> l = new ArrayList<>();
        int i = 0;
        while (i < s.length()) {
            final char c = s.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            final StringBuilder b = new StringBuilder();
            if (c == '"' || c == '\'') {
                for (i++; i < s.length() && s.charAt(i) != c; i++) {
                    if (s.charAt(i) == '\\' && i + 1 < s.length() && s.charAt(i + 1) == c) {
                        i++;
                    }
                    b.append(s.charAt(i));
                }
                i++;
            } else {
                while (i < s.length() && !Character.isWhitespace(s.charAt(i))) {
                    b.append(s.charAt(i++));
                }
            }
            l.add(b.toString());
        }
        return l;
    }

    private String absolute(String p) {
        return p.startsWith("/") ? p : serverRoot + "/" + p;
    }

    private void define(String name, String value, String path) {
        room -= value.length();
        if (room < 0) {
            report.failed(path + ": variables that grow too long");
            return;
        }
        variables.put(name, value);
    }

    private String replace(String s) {
        final Matcher m = VARIABLE.matcher(s);
        final StringBuilder b = new StringBuilder();
        int at = 0;
        while (m.find()) {
            b.append(s, at, m.start()).append(variables.getOrDefault(m.group(1), m.group()));
            at = m.end();
            if (b.length() > MAX_LINE) {
                report.failed("a line that variables make too long");
                break;
            }
        }
        return at == 0 ? s : b.append(s, at, s.length()).toString();
    }

    private boolean applies(Directive d) {
        final boolean not = d.arg(0).startsWith("!");
        final String name = not ? d.arg(0).substring(1) : d.arg(0);
        return switch (d.name()) {
            case "ifmodule" -> {
                final String m = name.replaceFirst("^mod_", "").replaceFirst("(\\.c|_module)$", "").replaceFirst("^(event|worker|prefork)$", "mpm_$1");
                // If no module is loaded by name, they are all built in
                yield (modules.contains(m) || BUILT_IN.contains(m) || modules.isEmpty()) != not;
            }
            case "ifdefine" -> variables.containsKey(name) != not;
            case "iffile" -> machine.exists(absolute(name)) != not;
            default -> true;
        };
    }

    @Override
    void follow(Reach r) {
        for (Directive d : applying(r)) {
            d.walk(x -> {
                for (String url : backends(x)) {
                    r.addBackend(url);
                }
            });
        }
    }

    private static List<String> backends(Directive d) {
        return switch (d.name()) {
            case "proxypass" -> d.args().stream().filter(s -> s.matches("[a-z0-9]+:.*")).limit(1).toList();
            case "proxypassmatch", "balancermember" -> d.args().stream().filter(s -> s.matches("(unix|[a-z0-9]+):.*")).limit(1).toList();
            case "rewriterule" -> d.arg(2).matches("(?i)\\[(.*,)?(P|proxy)(,.*)?]") ? List.of(d.arg(1)) : List.of();
            default -> List.of();
        };
    }

    /* What stands outside of all sites, and the sites a visitor may ask for */
    private List<Directive> applying(Reach r) {
        final List<Directive> l = new ArrayList<>(top.children().stream().filter(d -> !d.is("virtualhost")).toList());
        reached(r).forEach(s -> l.add(s.block()));
        return l;
    }

    @Override
    void check(Reach r) {
        checkSharedPorts(r);
        final Set<Site> reached = reached(r);
        final List<Directive> all = applying(r);
        final List<String> served = new ArrayList<>();
        for (Directive d : all) {
            d.walk(x -> {
                if (x.is("documentroot")) {
                    served.add(absolute(x.arg(0)));
                } else if (x.is("alias", "scriptalias", "aliasmatch", "scriptaliasmatch")) {
                    served.add(absolute(x.arg(x.args().size() - 1)));
                }
            });
        }
        final ApacheAccess rules = new ApacheAccess(variables(r), true);
        // What stands in no block.  RewriteRule there is not for the sites
        final Directive outside = new Directive("", List.of(), top.file());
        top.children().stream().filter(d -> !PATHS.contains(d.name()) && !d.is("virtualhost")).forEach(outside.children()::add);
        access(outside, r, new ApacheAccess(variables(r), sites.isEmpty()), served, Set.of());
        for (Directive d : all) {
            if (PATHS.contains(d.name()) || d.is("virtualhost")) {
                access(d, r, rules, served, reached.stream().noneMatch(s -> s.block() == d) ? reached : Set.of());
            }
            d.walk(x -> {
                for (String url : backends(x)) {
                    if (Reach.elsewhere(url) != null) {
                        fetches(x.file(), Reach.elsewhere(url));
                    }
                }
                if (x.is("sslusestapling") && x.arg(0).equalsIgnoreCase("on")) {
                    stapling(x.file());
                }
            });
        }
        // Where there are no sites, all is for the one
        if (!sites.isEmpty()) {
            final Map<String, List<String>> paths = new TreeMap<>();
            top.children("alias", "aliasmatch", "scriptalias", "scriptaliasmatch").filter(d -> !HARMLESS_ALIAS.matcher(d.arg(0)).matches())
                    .filter(d -> !d.arg(0).startsWith("/cgi-bin") || !machine.list(absolute(d.arg(1))).isEmpty())
                    .forEach(d -> paths.computeIfAbsent(d.file(), k -> new ArrayList<>()).add(d.arg(0)));
            paths.forEach(this::alias);
        }
    }

    private void alias(String file, List<String> paths) {
        final boolean cgi = paths.stream().allMatch(p -> p.startsWith("/cgi-bin"));
        report.add(new Finding("apache.global-alias", cgi ? Severity.LOW : Severity.MEDIUM, "Paths are served on all sites, the onion service too",
                file, String.join(", ", paths), "Move the Alias into the VirtualHost of the site that needs it (Debian: a2disconf, and"
                        + " include the file there)."));
    }

    private void access(Directive d, Reach r, ApacheAccess rules, List<String> served, Set<Site> overriding) {
        d.walk(x -> {
            if (!PATHS.contains(x.name()) && !x.is("virtualhost", "")) {
                return;
            }
            final Verdict v = rules.verdict(x, r);
            if (v == Verdict.SAME || !isServed(x, served)
                    || !overriding.isEmpty() && overriding.stream().allMatch(s -> replaces(s.block(), x, r, rules))) {
                return;
            }
            final boolean status = x.children("sethandler").anyMatch(h -> h.arg(0).matches("server-status|server-info|ldap-status|balancer-manager"));
            final String rule = rules.shown(x, r);
            localAccess(v, status ? Severity.HIGH : Severity.MEDIUM, x.file(),
                    ((x.name().isEmpty() ? "" : "<" + x.text() + "> ") + (rule == null ? "" : rule)).strip());
        });
    }

    /* A directory counts if a visitor may get into it */
    private static boolean isServed(Directive d, List<String> served) {
        if (!d.is("directory") || d.arg(0).matches(".*[*?\\[~].*")) {
            return true;
        }
        final String dir = d.arg(0).replaceFirst("/+$", "") + "/";
        return served.stream().map(s -> s.replaceFirst("/+$", "") + "/").anyMatch(s -> s.startsWith(dir) || dir.startsWith(s))
                || served.stream().anyMatch(s -> s.contains("$"));
    }

    /* What a site says of the same place goes before what stands outside of it */
    private static boolean replaces(Directive site, Directive global, Reach r, ApacheAccess rules) {
        return site.children(global.name()).filter(d -> d.args().equals(global.args())).anyMatch(d ->
                r.visitors(d).stream().anyMatch(c -> rules.passes(d, c) != null)
                        || d.children("sethandler").anyMatch(h -> h.arg(0).equalsIgnoreCase("none")));
    }

    /** Checks an {@code .htaccess} file in a directory of the site, which may be written by anyone. */
    void htaccess(String text, String file, Reach r) {
        final Directive block = new Directive("directory", List.of(), file);
        parse(text, file, new ArrayList<>(List.of(block)), -1);
        final List<Directive> env = variables(r);
        env.addAll(block.all(SET));
        final ApacheAccess rules = new ApacheAccess(env, true);
        for (Directive d : block.all("directory", "files", "filesmatch")) {
            final Verdict v = rules.verdict(d, r);
            if (v != Verdict.SAME) {
                final String rule = rules.shown(d, r);
                localAccess(v, Severity.MEDIUM, file, rule == null ? "" : rule);
            }
        }
    }

    private List<Directive> variables(Reach r) {
        final List<Directive> l = new ArrayList<>();
        applying(r).forEach(d -> l.addAll(d.all(SET)));
        return l;
    }

    /** The directories that the sites serve. */
    List<String> roots(Reach r) {
        final List<String> l = new ArrayList<>();
        for (Directive d : applying(r)) {
            d.all("documentroot").forEach(x -> l.add(absolute(x.arg(0))));
        }
        return l;
    }

    boolean hasPhp(Reach r) {
        return modules.stream().anyMatch(m -> m.startsWith("php")) || applying(r).stream().anyMatch(d ->
                d.all("sethandler", "proxypassmatch").stream().anyMatch(x -> String.join(" ", x.args()).contains("fcgi:")));
    }
}
