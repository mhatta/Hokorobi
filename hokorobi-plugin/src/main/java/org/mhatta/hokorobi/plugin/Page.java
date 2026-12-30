package org.mhatta.hokorobi.plugin;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.SavedReport;
import org.mhatta.hokorobi.Severity;

import net.i2p.util.SystemVersion;

/** The page of the plugin, in HTML without scripts. */
final class Page {
    private static final int MAX_PLACES = 5;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.ROOT);

    private final StringBuilder b = new StringBuilder();
    private final String nonce;
    private final Checker checker;

    private Page(Checker checker, String nonce) {
        this.checker = checker;
        this.nonce = nonce;
    }

    /**
     * @param base     the path of the plugin in the console, with a '/' at its end
     * @param problems what kept a tunnel from the list
     */
    static String of(String base, List<Site> sites, List<String> problems, Checker checker, String nonce, String version) {
        final Page p = new Page(checker, nonce);
        p.all(base, sites, problems, version);
        return p.b.toString();
    }

    private void all(String base, List<Site> sites, List<String> problems, String version) {
        b.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Hokorobi</title>\n")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
                .append("<link rel=\"stylesheet\" href=\"").append(escape(base)).append("resources/hokorobi.css\">\n</head>\n<body>\n")
                .append("<h1>Hokorobi</h1>\n<p>Looks for mistakes that give away who or where the I2P sites of this router are.")
                .append(" Each site is visited over I2P, as anyone would, and only read. This looks for known mistakes only:")
                .append(" it cannot show that a site is anonymous.</p>\n");
        progress();
        table(sites);
        list("Tunnels that are not in the list", problems);
        for (Site s : sites) {
            section(s.key(), s.name(), s.host(), checker.result(s.key()));
        }
        if (Checker.canAudit()) {
            section(Checker.AUDIT, "Settings of this router", null, checker.result(Checker.AUDIT));
        }
        b.append("<p class=\"note\">Hokorobi ").append(escape(version))
                .append(". The last report of each site is kept in the directory of the plugin.")
                .append(" Reports tell what is wrong with your sites, and tie them to each other: keep them to yourself.</p>\n</body>\n</html>\n");
    }

    private void progress() {
        if (!checker.isBusy()) {
            return;
        }
        final Checker.Progress p = checker.progress();
        b.append("<div class=\"box\"><p>");
        if (p.name() != null) {
            b.append("Checking <b>").append(escape(p.name())).append("</b>: ").append(escape(p.step()));
        }
        if (p.waiting() > 0) {
            b.append(". Waiting: ").append(p.waiting());
        }
        b.append("</p>\n<p class=\"note\">A site takes some minutes, more if it has many pages. You can leave this page.</p>\n");
        form("stop", null, "Stop");
        b.append("</div>\n");
    }

    private void table(List<Site> sites) {
        b.append("<h2>Your sites</h2>\n");
        if (sites.isEmpty()) {
            b.append("<p>This router has no tunnel to a web site. They are made in the Hidden Services Manager.</p>\n");
        } else {
            b.append("<div class=\"scroll\"><table>\n<tr><th>Tunnel</th><th>Last check</th><th>Found</th><th></th></tr>\n");
            for (Site s : sites) {
                b.append("<tr><td>").append(escape(s.name())).append(s.startsLater() ? " <span class=\"note\">(not started with the router)</span>" : "")
                        .append("<br><span class=\"address\">").append(escape(s.host())).append("</span></td>");
                cells(s.key());
                b.append("<td>");
                form("check", s.key(), "Check");
                b.append("</td></tr>\n");
            }
            b.append("</table></div>\n");
            form("all", null, "Check all sites");
        }
        if (Checker.canAudit() && !sites.isEmpty()) {
            form("audit", null, "Check the settings of this router");
            b.append("<p class=\"note\">The settings are those of the router, its tunnels and the servers behind them, on this machine:")
                    .append(" files are read, and nothing is connected to. Run by the router, this cannot read all:")
                    .append(" <code>sudo hokorobi audit</code>, from the release of Hokorobi for the command line, can.</p>\n");
        }
    }

    private void cells(String key) {
        final Checker.Result r = checker.result(key);
        if (r == null) {
            b.append("<td>never</td><td></td>");
            return;
        }
        b.append("<td>").append(time(r.time())).append("</td><td><a href=\"#").append(escape(key)).append("\">");
        if (r.report() == null) {
            b.append("not checked");
        } else {
            summary(r.report());
        }
        b.append("</a></td>");
    }

    private void summary(SavedReport r) {
        boolean any = false;
        for (Severity s : List.of(Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)) {
            final long n = r.findings().stream().filter(f -> f.finding().severity() == s).count();
            if (n > 0) {
                severity(s, n + " ");
                any = true;
            }
        }
        if (!any) {
            b.append("nothing");
        }
        if (!r.complete()) {
            b.append(" (not complete)");
        }
    }

    private void severity(Severity s, String before) {
        final String name = s.name().toLowerCase(Locale.ROOT);
        b.append("<span class=\"severity ").append(name).append("\">").append(before).append(name).append("</span>");
    }

    private void section(String key, String name, String host, Checker.Result r) {
        if (r == null) {
            return;
        }
        b.append("<h2 id=\"").append(escape(key)).append("\">").append(escape(name)).append("</h2>\n<p class=\"note\">")
                .append(host == null ? "" : "<span class=\"address\">" + escape(host) + "</span>, ").append(time(r.time())).append("</p>\n");
        if (r.report() == null) {
            b.append("<div class=\"box\">Not checked: ").append(escape(r.failure())).append("</div>\n");
            return;
        }
        final SavedReport s = r.report();
        if (!s.complete()) {
            b.append("<div class=\"box\">This check is not complete: see what was not checked.</div>\n");
        }
        if (s.findings().isEmpty()) {
            b.append("<p>Nothing found").append(s.complete() ? "." : " in what could be checked.").append("</p>\n");
        }
        s.findings().forEach(this::finding);
        list(s.complete() ? "No longer found" : "Not found this time", s.gone());
        list("Not checked", s.notChecked());
    }

    private void finding(SavedReport.Item i) {
        b.append("<div class=\"finding\"><h3>");
        severity(i.finding().severity(), "");
        b.append(escape(i.finding().title())).append("</h3>\n<p class=\"note\"><code>").append(escape(i.finding().id())).append("</code>")
                .append(i.status() == Known.Status.KNOWN ? ", found before" : "").append("</p>\n");
        if (!i.finding().evidence().isEmpty()) {
            b.append("<p>Seen: <code>").append(escape(i.finding().evidence())).append("</code></p>\n");
        }
        if (i.finding().id().equals("own-secret")) {
            b.append("<p class=\"note\">The list has the public addresses of this machine and its router, and nothing else.</p>\n");
        }
        b.append("<ul>\n");
        i.places().stream().limit(MAX_PLACES).forEach(p -> b.append("<li><code>").append(escape(p)).append("</code></li>\n"));
        final int more = i.more() + Math.max(0, i.places().size() - MAX_PLACES);
        b.append(more > 0 ? "<li>and " + more + " more</li>\n" : "").append("</ul>\n<p>").append(escape(i.finding().advice())).append("</p></div>\n");
    }

    private void list(String title, List<String> lines) {
        if (!lines.isEmpty()) {
            b.append("<h3>").append(title).append("</h3>\n<ul>\n");
            lines.forEach(l -> b.append("<li>").append(escape(l)).append("</li>\n"));
            b.append("</ul>\n");
        }
    }

    private void form(String action, String site, String label) {
        b.append("<form method=\"post\"><input type=\"hidden\" name=\"nonce\" value=\"").append(escape(nonce)).append("\">")
                .append(site == null ? "" : "<input type=\"hidden\" name=\"site\" value=\"" + escape(site) + "\">")
                .append("<button name=\"action\" value=\"").append(action).append("\">").append(label).append("</button></form>\n");
    }

    /* The router sets Java's own time zone to UTC */
    private static String time(Instant t) {
        return TIME.format(t.atZone(SystemVersion.getSystemTimeZone().toZoneId()));
    }

    static String escape(String s) {
        return String.valueOf(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }
}
