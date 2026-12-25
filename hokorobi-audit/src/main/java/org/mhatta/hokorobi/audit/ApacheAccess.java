package org.mhatta.hokorobi.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Text;

/**
 * Whom a block of Apache's settings lets in: works out its rules for a client
 * who has no password.
 */
final class ApacheAccess {
    private static final Pattern COMPARISON = Pattern.compile(
            "%\\{(?:CONN_)?REMOTE_ADDR}\\s*(==|=~|=|!=|!~|-eq|eq|-ne|ne|-ipmatch|-strmatch|-strcmatch|-in|in)\\s*(.*)", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern NETWORK = Pattern.compile("-R\\s+(.*)", Pattern.DOTALL);
    private static final Pattern REGEX = Pattern.compile("(?:m(\\W)|(/))(.*)(?:\\1|\\2)(i?)", Pattern.DOTALL);
    private static final Pattern BY_ADDRESS = Pattern.compile("(?i).*(remote_addr|(^|[\\s!(])-R\\s|-ipmatch).*", Pattern.DOTALL);
    /* A pattern for a path that every path fits */
    private static final Pattern EVERYTHING = Pattern.compile("\\^|\\$|\\.|\\.\\*|\\.\\?|\\^\\.\\*\\$?|\\^\\(\\.\\*\\)\\$?|\\(\\.\\*\\)|\\^/\\?");

    private final List<Directive> variables;
    private final boolean withRewriting;

    /**
     * @param variables     every SetEnvIf that applies
     * @param withRewriting whether RewriteRule counts
     */
    ApacheAccess(List<Directive> variables, boolean withRewriting) {
        this.variables = variables;
        this.withRewriting = withRewriting;
    }

    Verdict verdict(Directive block, Reach r) {
        return Verdict.of(r.visitors(block), c -> passes(block, c), isByAddress(block));
    }

    private boolean isByAddress(Directive block) {
        final boolean[] b = new boolean[1];
        block.walk(d -> b[0] |= BY_ADDRESS.matcher(d.text()).matches() || d.is("require", "allow")
                && d.args().stream().anyMatch(a -> variables.stream().anyMatch(v -> BY_ADDRESS.matcher(v.text()).matches()
                        && v.args().stream().anyMatch(x -> x.replaceFirst("=.*", "").equals(a.replaceFirst("^env=", ""))))));
        return b[0];
    }

    /** What to show of a block: the first rule that tells the two apart. */
    String shown(Directive block, Reach r) {
        for (Directive d : block.children()) {
            if (d.is("requireany", "requireall", "requirenone")) {
                final String s = shown(d, r);
                if (s != null) {
                    return s;
                }
            } else if (d.is("require", "allow", "if", "elseif", "rewritecond")) {
                for (Client c : r.visitors(block)) {
                    if (single(d, c) != single(d, Client.OUTSIDE)) {
                        return d.is("if", "elseif") ? "<" + d.text() + ">" : d.text();
                    }
                }
            }
        }
        return null;
    }

    private Truth single(Directive d, Client c) {
        return switch (d.name()) {
            case "require" -> require(d, c);
            case "allow" -> from(d, c);
            case "rewritecond" -> condition(d, c);
            default -> expression(String.join(" ", d.args()), c);
        };
    }

    /** Whether a client passes; null if the block has no rule. */
    Truth passes(Directive block, Client c) {
        Truth t = null;
        for (Directive d : block.children()) {
            final Truth one = d.is("require", "requireany", "requireall", "requirenone") ? authorization(d, c) : null;
            t = one == null ? t : t == null ? one : t.or(one);
        }
        final Truth old = orderAllowDeny(block, c);
        if (old != null) {
            t = t == null ? old : block.children("satisfy").anyMatch(d -> d.arg(0).equalsIgnoreCase("any")) ? t.or(old) : t.and(old);
        }
        // Read after all others, in turn, and replaces what they say
        Truth before = Truth.FALSE;
        for (Directive d : block.children()) {
            if (!d.is("if", "elseif", "else")) {
                continue;
            }
            before = d.is("if") ? Truth.FALSE : before;
            final Truth holds = before.not().and(d.is("else") ? Truth.TRUE : expression(String.join(" ", d.args()), c));
            before = before.or(holds);
            final Truth inside = passes(d, c);
            if (inside != null && holds == Truth.TRUE) {
                t = inside;
            } else if (inside != null && holds == Truth.UNKNOWN && inside != t) {
                t = Truth.UNKNOWN;
            }
        }
        final Truth sent = withRewriting ? rewriting(block, c) : null;
        return sent == null ? t : t == null ? sent : t.and(sent);
    }

    private Truth authorization(Directive d, Client c) {
        if (d.is("require")) {
            return require(d, c);
        }
        Truth t = null;
        for (Directive x : d.children()) {
            if (!x.is("require", "requireany", "requireall", "requirenone")) {
                continue;
            }
            // "not" can only keep someone out
            final boolean not = x.is("requirenone") || x.is("require") && x.arg(0).equalsIgnoreCase("not");
            final Truth one = authorization(x, c);
            if (one == null || not && !d.is("requireall")) {
                continue;
            }
            t = t == null ? one : d.is("requireall") ? t.and(one) : t.or(one);
        }
        return t == null ? null : t.not(d.is("requirenone"));
    }

    private Truth require(Directive d, Client c) {
        final boolean not = d.arg(0).equalsIgnoreCase("not");
        final List<String> a = d.args().subList(Math.min(not ? 1 : 0, d.args().size()), d.args().size());
        final List<String> rest = a.isEmpty() ? a : a.subList(1, a.size());
        final Truth t = switch (a.isEmpty() ? "" : Text.lower(a.get(0))) {
            case "all" -> Truth.of(!rest.isEmpty() && rest.get(0).equalsIgnoreCase("granted"));
            case "local" -> Truth.of(c.isLoopback() || c.own());
            case "ip" -> Truth.of(rest.stream().anyMatch(c::isIn));
            case "host", "forward-dns" -> Truth.of(rest.stream().anyMatch(h -> isLocalName(h) && c.isLoopback()));
            case "env" -> rest.stream().map(v -> variable(v, c)).reduce(Truth.FALSE, Truth::or);
            case "method" -> Truth.of(rest.stream().anyMatch(m -> m.equalsIgnoreCase("GET")));
            case "expr" -> expression(String.join(" ", rest), c);
            // A user, a group, a certificate: this client has none
            default -> Truth.FALSE;
        };
        return t.not(not);
    }

    private static boolean isLocalName(String h) {
        return Address.range(h) == Address.Range.LOOPBACK && !h.matches("[0-9.:]+");
    }

    /* As Apache 2.2 had it, and mod_access_compat has it still */
    private Truth orderAllowDeny(Directive block, Client c) {
        if (block.children("allow", "deny").findAny().isEmpty()) {
            return null;
        }
        final Truth allowed = block.children("allow").map(d -> from(d, c)).reduce(Truth.FALSE, Truth::or);
        final Truth denied = block.children("deny").map(d -> from(d, c)).reduce(Truth.FALSE, Truth::or);
        final String order = block.children("order").map(d -> Text.lower(String.join("", d.args()))).reduce((a, b) -> b).orElse("deny,allow");
        return order.startsWith("allow") || order.startsWith("mutual") ? allowed.and(denied.not()) : allowed.or(denied.not());
    }

    private Truth from(Directive d, Client c) {
        Truth t = Truth.FALSE;
        for (String s : d.args().subList(Math.min(1, d.args().size()), d.args().size())) {
            t = t.or(s.equalsIgnoreCase("all") ? Truth.TRUE : s.startsWith("env=!") ? variable(s.substring(5), c).not()
                    : s.startsWith("env=") ? variable(s.substring(4), c) : Truth.of(c.isIn(s) || isLocalName(s) && c.isLoopback()));
        }
        return t;
    }

    /* Whether SetEnvIf sets a variable */
    private Truth variable(String name, Client c) {
        Truth t = Truth.FALSE;
        for (Directive d : variables) {
            final int first = d.is("setenvifexpr") ? 1 : d.is("browsermatch", "browsermatchnocase") ? 1 : 2;
            for (int i = first; i < d.args().size(); i++) {
                final String v = d.arg(i);
                final boolean unset = v.startsWith("!");
                if (!(unset ? v.substring(1) : v.replaceFirst("=.*", "")).equals(name)) {
                    continue;
                }
                final Truth set = d.is("setenvifexpr") ? expression(d.arg(0), c)
                        : first == 2 && d.arg(0).equalsIgnoreCase("Remote_Addr") ? c.matches(d.arg(1), d.is("setenvifnocase")) : Truth.UNKNOWN;
                t = unset ? t.and(set.not()) : t.or(set);
            }
        }
        return t;
    }

    /** Works out an expression, if it is a simple one. */
    Truth expression(String e, Client c) {
        return expression(e, c, 0);
    }

    private static Truth expression(String e, Client c, int depth) {
        if (depth > 20) {
            return Truth.UNKNOWN;
        }
        final String s = e.strip();
        final Matcher m = COMPARISON.matcher(s);
        final boolean plain = !s.contains("&&") && !s.contains("||");
        if (plain && m.matches()) {
            return compare(Text.lower(m.group(1)), m.group(2).strip(), c);
        }
        final Matcher n = NETWORK.matcher(s);
        if (plain && n.matches()) {
            return Truth.of(c.isIn(unquoted(n.group(1))));
        }
        if (s.startsWith("!") && plain) {
            return expression(inner(s.substring(1)), c, depth + 1).not();
        }
        if (s.contains("(")) {
            final String i = inner(s);
            return i.equals(s) ? Truth.UNKNOWN : expression(i, c, depth + 1);
        }
        for (String operator : new String[] {"||", "&&"}) {
            if (s.contains(operator)) {
                Truth t = null;
                for (String part : s.split(Pattern.quote(operator))) {
                    final Truth one = expression(part, c, depth + 1);
                    t = t == null ? one : operator.equals("||") ? t.or(one) : t.and(one);
                }
                return t == null ? Truth.UNKNOWN : t;
            }
        }
        return s.equalsIgnoreCase("true") ? Truth.TRUE : s.equalsIgnoreCase("false") ? Truth.FALSE : Truth.UNKNOWN;
    }

    /* Without the parentheses around it, if there are no others */
    private static String inner(String s) {
        final String t = s.strip();
        return t.startsWith("(") && t.endsWith(")") && t.lastIndexOf('(') == 0 && t.indexOf(')') == t.length() - 1
                ? t.substring(1, t.length() - 1).strip() : t;
    }

    private static String unquoted(String s) {
        return s.strip().replaceAll("^['\"]|['\"]$", "");
    }

    private static Truth compare(String operator, String value, Client c) {
        final String v = unquoted(value);
        switch (operator) {
            case "==", "=", "eq", "-eq":
                return Truth.of(v.equals(c.text()));
            case "!=", "ne", "-ne":
                return Truth.of(!v.equals(c.text()));
            case "-ipmatch":
                return Truth.of(c.isIn(v));
            case "-strmatch", "-strcmatch":
                return c.matches("^" + Pattern.quote(v).replace("*", "\\E.*\\Q").replace("?", "\\E.\\Q") + "$", true);
            case "-in", "in":
                final List<String> l = new ArrayList<>();
                for (String p : value.replaceAll("[{}]", "").split(",")) {
                    l.add(unquoted(p));
                }
                return Truth.of(l.contains(c.text()));
            default:
                final Matcher m = REGEX.matcher(value);
                return m.matches() ? c.matches(m.group(3), !m.group(4).isEmpty()).not(operator.equals("!~")) : Truth.UNKNOWN;
        }
    }

    /*
     * Whether a RewriteRule turns the client away.  What it says of the path or
     * the browser is taken to hold: there is a request for which it does.
     */
    private Truth rewriting(Directive block, Client c) {
        if (block.children("rewriteengine").anyMatch(d -> d.arg(0).equalsIgnoreCase("off"))) {
            return null;
        }
        Truth out = null;
        Truth all = Truth.TRUE;
        Truth or = Truth.FALSE;
        int byAddress = 0;
        int others = 0;
        for (Directive d : block.children()) {
            if (d.is("rewritecond")) {
                if (d.arg(0).toUpperCase(java.util.Locale.ROOT).contains("REMOTE_ADDR") || BY_ADDRESS.matcher(d.text()).matches()) {
                    byAddress++;
                } else {
                    others++;
                }
                or = or.or(condition(d, c));
                if (!has(d.arg(2), "OR|ornext")) {
                    all = all.and(or);
                    or = Truth.FALSE;
                }
            } else if (d.is("rewriterule")) {
                final String flags = d.arg(2);
                final boolean broad = EVERYTHING.matcher(d.arg(0)).matches();
                final boolean denies = has(flags, "F|forbidden|G|gone|R=4\\d\\d|redirect=4\\d\\d");
                final boolean away = has(flags, "(R|redirect)(=3\\d\\d|=\\w+)?") || d.arg(1).matches("https?://.*") && !has(flags, "P|proxy");
                if (denies && (byAddress > 0 || others == 0 && broad) || away && byAddress > 0) {
                    out = out == null ? all : out.or(all);
                    if (all == Truth.TRUE) {
                        break;
                    }
                } else if (!denies && broad && byAddress > 0 && others == 0 && has(flags, "L|last|END") && all == Truth.TRUE) {
                    out = out == null ? Truth.FALSE : out;
                    break;
                }
                all = Truth.TRUE;
                or = Truth.FALSE;
                byAddress = 0;
                others = 0;
            }
        }
        return out == null ? null : out.not();
    }

    private static boolean has(String flags, String names) {
        return flags.matches("(?i)\\[(.*,)?\\s*(" + names + ")\\s*(,.*)?]");
    }

    private Truth condition(Directive d, Client c) {
        String test = d.arg(0);
        String p = d.arg(1);
        if (test.equalsIgnoreCase("expr")) {
            return BY_ADDRESS.matcher(p).matches() ? expression(p, c) : Truth.TRUE;
        }
        if (!test.equalsIgnoreCase("%{REMOTE_ADDR}") && !test.equalsIgnoreCase("%{CONN_REMOTE_ADDR}")) {
            return test.toUpperCase(java.util.Locale.ROOT).contains("REMOTE_ADDR") ? Truth.UNKNOWN : Truth.TRUE;
        }
        final boolean not = p.startsWith("!");
        p = not ? p.substring(1) : p;
        return (p.startsWith("=") ? Truth.of(p.substring(1).equals(c.text())) : c.matches(p, has(d.arg(2), "NC|nocase"))).not(not);
    }
}
