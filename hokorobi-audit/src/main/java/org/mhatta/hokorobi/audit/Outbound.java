package org.mhatta.hokorobi.audit;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** Ways out of the machine past Tor: open connections, mail, and whether a firewall is in the way. */
final class Outbound {
    private static final Set<String> WEB_USERS = Set.of("www-data", "apache", "nginx", "http", "httpd", "wwwrun", "www", "php-fpm", "haproxy", "grafana");
    /* A chain at the hook "output" that drops something: all that no rule lets through, or for a user.
       Packets that belong to nothing are dropped everywhere, which keeps no one in */
    private static final Pattern NFT = Pattern.compile("(?s)hook\\s+output\\b[^}]*?\\b(drop|reject)\\b");
    private static final Pattern NFT_SET = Pattern.compile("\\{(?![^{}\n]*\\bhook\\b)[^{}\n]*}");
    /* Nor does a rule against one address */
    private static final Pattern OF_NO_USE = Pattern.compile("(?mi)^.*\\b(invalid\\b.*\\bdrop|daddr\\s+(?!!=).*\\b(drop|reject)|OUTPUT\\b.*(?<!! )(-d|--destination)\\s.*(DROP|REJECT))\\b.*$");
    private static final Pattern IPTABLES = Pattern.compile("(?m)^(:OUTPUT\\s+(DROP|REJECT)\\b|-A\\s+OUTPUT\\b.*-j\\s+(DROP|REJECT)\\b)");

    private final Machine machine;
    private final Report report;
    private final Sockets sockets;
    private final Users users;

    Outbound(Machine machine, Report report, Users users, Sockets sockets) {
        this.machine = machine;
        this.report = report;
        this.users = users;
        this.sockets = sockets;
    }

    void check(List<Torrc> tors, I2p i2p, List<WebServer> webs) {
        connections(tors, i2p, webs);
        mail();
        firewall(webs);
    }

    private void connections(List<Torrc> tors, I2p i2p, List<WebServer> webs) {
        // By the settings and who owns the keys, not by the name of a program, which anyone can choose.
        // tor as root would be root's: not left out, as that is seldom only tor
        final Set<Integer> tor = new HashSet<>();
        final Set<String> torUsers = new HashSet<>();
        for (Torrc t : tors) {
            torUsers.add(t.last("User"));
            t.services.stream().map(x -> machine.owner(x.dir)).filter(u -> u > 0).forEach(tor::add);
        }
        final Set<String> webUsers = new HashSet<>(WEB_USERS);
        webs.forEach(w -> webUsers.add(String.valueOf(w.user)));
        // One place for each user: with every port one of its own, a report would never be the same as the last
        final Map<String, Boolean> found = new LinkedHashMap<>();
        for (Sockets.Socket s : sockets.outgoing) {
            final Address.Range to = s.remote().range();
            final String user = users.name(s.uid());
            if (to != Address.Range.PUBLIC || tor.contains(s.uid()) || users.isTors(s.uid()) || torUsers.contains(user)
                    || users.isI2ps(s.uid())) {
                continue;
            }
            // A router that someone runs under their own name
            if (i2p.users().contains(s.uid())) {
                report.notChecked("connections of the user " + user + ", who also runs the I2P router");
                continue;
            }
            found.put(user, webUsers.contains(user) || webUsers.contains(String.valueOf(s.uid())));
        }
        found.forEach((user, web) -> report.add(new Finding("outbound.connection", web ? Severity.MEDIUM : Severity.LOW,
                    web ? "The web server or an application of it has a connection to the Internet past Tor"
                            : "A program has a connection to the Internet past Tor",
                    "user " + user, "",
                    "See what it is (as root: ss -tnp).  An application that fetches something for a visitor, such as a preview of a link,"
                            + " shows the server's address to whoever chose it.  Let it use tor's SocksPort, or forbid it to connect.")));
        if (sockets.known) {
            report.notChecked("connections that were not open at the moment, and all that is not TCP, such as DNS and NTP");
        }
    }

    private void mail() {
        final String postfix = machine.read("/etc/postfix/main.cf");
        if (postfix != null) {
            String transport = "";
            for (String s : postfix.split("\r?\n")) {
                if (s.matches("default_transport\\s*=.*")) {
                    transport = s.substring(s.indexOf('=') + 1).strip();
                }
            }
            if (!transport.matches("(error|discard|local)\\b.*")) {
                mail("/etc/postfix/main.cf");
            }
        }
        final String exim = machine.read("/etc/exim4/update-exim4.conf.conf");
        if (exim != null && exim.matches("(?s).*dc_eximconfig_configtype=['\"]?(internet|smarthost|satellite).*")) {
            mail("/etc/exim4/update-exim4.conf.conf");
        }
        final String msmtp = machine.read("/etc/msmtprc");
        if (msmtp != null && !msmtp.matches("(?s).*\\bproxy_host\\s+\\S.*")) {
            mail("/etc/msmtprc");
        }
    }

    private void mail(String file) {
        report.add(new Finding("outbound.mail", Severity.MEDIUM, "Mail from this machine goes out past Tor", file, "",
                "Every mail that the site sends, such as a new password, shows the server's address in its headers.  Send none, or"
                        + " deliver on this machine only (postfix: default_transport = error), or send through Tor."));
    }

    private void firewall(List<WebServer> webs) {
        final StringBuilder nft = new StringBuilder();
        for (String f : List.of("/etc/nftables.conf", "/etc/sysconfig/nftables.conf")) {
            final String s = machine.read(f);
            nft.append(s == null ? "" : s.replaceAll("(?m)#.*$", "")).append("\n");
        }
        for (String f : machine.glob("/etc/nftables.d/*")) {
            final String s = machine.read(f);
            nft.append(s == null ? "" : s.replaceAll("(?m)#.*$", "")).append("\n");
        }
        final boolean loaded = !machine.isDirectory("/etc/systemd/system") || !machine.glob("/etc/systemd/system/*.wants/nftables.service").isEmpty();
        final boolean both = loaded && NFT.matcher(NFT_SET.matcher(OF_NO_USE.matcher(nft).replaceAll("")).replaceAll("")).find() || ufw() || units(webs);
        final boolean four = iptables("/etc/iptables/rules.v4", "/etc/sysconfig/iptables", "/etc/iptables/iptables.rules");
        final boolean six = iptables("/etc/iptables/rules.v6", "/etc/sysconfig/ip6tables", "/etc/iptables/ip6tables.rules");
        if (both || four && six) {
            report.notChecked("whether the firewall's rules are in force: only the files with them were read");
            return;
        }
        report.add(new Finding("outbound.no-firewall", Severity.LOW, four ? "The firewall keeps programs from connecting past Tor over IPv4, not IPv6"
                : "No firewall rule that keeps programs from connecting past Tor", "this server", "",
                "One request that an application makes by itself gives the server's address away.  Let only tor's user connect to the"
                        + " outside (nftables: a chain at the hook output with \"meta skuid\"), or give the web server's unit"
                        + " IPAddressDeny=any and IPAddressAllow=localhost.  Rules that are not in the usual files are not seen."));
    }

    private boolean iptables(String... files) {
        for (String f : files) {
            final String s = machine.read(f);
            if (s != null && IPTABLES.matcher(OF_NO_USE.matcher(s).replaceAll("")).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean ufw() {
        final String on = machine.read("/etc/ufw/ufw.conf");
        final String policy = machine.read("/etc/default/ufw");
        return on != null && policy != null && on.matches("(?s).*(^|\\n)ENABLED=yes.*")
                && policy.matches("(?s).*(^|\\n)DEFAULT_OUTPUT_POLICY=\"?(DROP|REJECT).*");
    }

    /* The web server's unit of systemd.  An application of its own would need the same, which is not looked at */
    private boolean units(List<WebServer> webs) {
        if (webs.isEmpty()) {
            return false;
        }
        for (WebServer w : webs) {
            boolean denied = false;
            for (String name : w instanceof Apache ? List.of("apache2", "httpd") : List.of("nginx")) {
                for (String f : machine.glob("/etc/systemd/system/" + name + ".service.d/*.conf")) {
                    denied |= Text.lower(String.valueOf(machine.read(f))).matches("(?s).*(^|\\n)ipaddressdeny\\s*=\\s*any.*");
                }
                denied |= Text.lower(String.valueOf(machine.read("/etc/systemd/system/" + name + ".service"))).matches("(?s).*(^|\\n)ipaddressdeny\\s*=\\s*any.*");
            }
            if (!denied) {
                return false;
            }
        }
        return true;
    }
}
