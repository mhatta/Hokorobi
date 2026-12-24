package org.mhatta.hokorobi.check;

import java.io.IOException;
import java.io.InputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.Transport.ConnectFailure;

/**
 * Other ports of the service.  Hokorobi listens to what a server says first
 * and says nothing itself: no login is tried.
 */
public final class Ports implements Check {
    private static final int BANNER_MILLIS = 8_000;

    private record Known(String name, Severity severity, String advice) {}

    private static final String NOT_FOR_VISITORS =
            "Take the port out of the service's configuration (HiddenServicePort), or put it on an onion service of its"
                    + " own with client authorization.";
    private static final Map<Integer, Known> KNOWN = Map.ofEntries(
            Map.entry(21, new Known("FTP", Severity.MEDIUM, NOT_FOR_VISITORS)),
            Map.entry(22, new Known("SSH", Severity.MEDIUM, NOT_FOR_VISITORS
                    + "  The host key is the same on every address of the machine: whoever scans the clearnet for it finds"
                    + " the server.")),
            Map.entry(25, new Known("SMTP", Severity.MEDIUM, NOT_FOR_VISITORS)),
            Map.entry(3306, new Known("MySQL", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(5432, new Known("PostgreSQL", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(5900, new Known("VNC", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(6379, new Known("Redis", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(7657, new Known("the I2P router console", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(9051, new Known("Tor's control port", Severity.HIGH, NOT_FOR_VISITORS)),
            Map.entry(27017, new Known("MongoDB", Severity.HIGH, NOT_FOR_VISITORS)));

    /* A greeting of FTP or SMTP: 220 mail.example.org ESMTP */
    private static final Pattern GREETING = Pattern.compile("^220[ -]([A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){1,8})\\b");

    @Override
    public void run(Context c) {
        int unreachable = 0;
        for (int port : c.options().ports()) {
            final String where = "port " + port;
            try (Socket s = c.transport().connect(port, Transport.Channel.PORTS, c.options().timeoutMillis())) {
                open(c, port, where, banner(s));
            } catch (ConnectFailure e) {
                switch (e.kind()) {
                    case CLOSED -> { }
                    case SERVER_DOWN -> serverDown(c.report(), port);
                    default -> {
                        unreachable++;
                        c.report().failed(where + ": " + e.getMessage());
                    }
                }
            } catch (IOException e) {
                unreachable++;
                c.report().failed(where + ": " + e.getMessage());
            }
        }
        c.report().count("ports tried", c.options().ports().size() - unreachable);
    }

    /** The service has the port, and nothing answers behind it. */
    public static void serverDown(Report report, int port) {
        report.add(new Finding("port.server-down", Severity.INFO, "A port of the service has no server behind it",
                "port " + port, "",
                "Remove the port if it is no longer used: whatever listens there next is published."));
    }

    private static void open(Context c, int port, String where, String banner) {
        final Known k = KNOWN.get(port);
        // The first line; what follows may be binary
        final String first = Text.clean(banner.lines().findFirst().orElse(""), 100);
        if (k != null) {
            c.report().add(new Finding("port.open", k.severity(), "Visitors can reach " + k.name(), where, first, k.advice()));
        } else {
            c.report().add(new Finding("port.open", Severity.INFO, "Another port is open", where, first,
                    "Make sure that it is meant for every visitor.  If it is a web server, scan it as well."));
        }
        final Matcher m = GREETING.matcher(banner);
        if (m.find() && !c.site().isOwnHost(m.group(1)) && Site.isClearnetHost(m.group(1))) {
            c.report().add(new Finding("port.banner-host-name", Severity.HIGH, "A server greets with another host name",
                    where, m.group(1), "Set the name in the greeting (Postfix: smtpd_banner) to the onion address."));
        }
        Secrets.own(c, banner, where, "in the greeting");
    }

    private static String banner(Socket s) throws IOException {
        s.setSoTimeout(BANNER_MILLIS);
        final byte[] b = new byte[512];
        try {
            final InputStream in = s.getInputStream();
            final int n = in.read(b);
            return n <= 0 ? "" : Text.latin1(java.util.Arrays.copyOf(b, n));
        } catch (SocketTimeoutException e) {
            return ""; // it waits for the client
        } catch (IOException e) {
            return ""; // open, and closed at once
        }
    }
}
