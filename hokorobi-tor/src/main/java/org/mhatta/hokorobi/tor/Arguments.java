package org.mhatta.hokorobi.tor;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Options;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;

/** The command line. */
final class Arguments {
    static final String USAGE = """
            Usage: hokorobi token ADDRESS.onion
                   hokorobi scan [options] ADDRESS.onion
                   hokorobi scan [options] http://127.0.0.1:PORT
                   hokorobi --version

            Looks for mistakes that give away who or where an onion service is.  For the
            services you run: "token" prints a file to put on the site, and "scan" checks
            for it before anything else.  A server on this machine is reached directly,
            without Tor and without the file.

              --host NAME              the Host header for a server on this machine
              --secrets-file FILE      strings that must not show up anywhere, one a line:
                                       the server's IP address and host name, your name
              --client-auth-file FILE  the key for a service with client authorization
                                       (an .auth_private file as tor's)
              --ports N,N,...          the ports to try besides the web, or "none"
              --max-pages N            pages to read at most (40)
              --max-images N           images to read at most (20)
              --timeout SECONDS        for each connection and each answer (60)
              --format text|json       (text)
              --fail-on SEVERITY       exit with 1 for findings from this severity on:
                                       info, low, medium (the default), high
              --data-dir DIR           where Tor's state and the token's secret are kept
              --without-token          scan an onion service that has no token: only one you
                                       run, or whose operator agreed; the report says so
              --verbose                show Tor's log

            Exit status: 0 nothing found from --fail-on on, 1 something found, 2 no scan.
            """;

    static final class UsageException extends Exception {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }

    enum Command { HELP, VERSION, TOKEN, SCAN }

    /* "ADDR:descriptor:x25519:KEY", as in tor's ClientOnionAuthDir */
    private static final Pattern AUTH = Pattern.compile("([a-z2-7]{56}):descriptor:x25519:([A-Za-z2-7]{52})");

    Command command = Command.HELP;
    /** An onion address, or null for a server on this machine. */
    String onion;
    URI local;
    String hostHeader;
    String clientAuthKey;
    Options options;
    boolean json;
    boolean verbose;
    boolean withoutToken;
    Severity failOn = Severity.MEDIUM;
    Path dataDir;

    static Arguments parse(String[] args, Path defaultDataDir) throws UsageException {
        final Arguments a = new Arguments();
        a.dataDir = defaultDataDir;
        if (args.length == 0 || List.of(args).contains("--help") || List.of(args).contains("-h")) {
            return a;
        }
        if (args[0].equals("--version")) {
            a.command = Command.VERSION;
            return a;
        }
        a.command = switch (args[0]) {
            case "token" -> Command.TOKEN;
            case "scan" -> Command.SCAN;
            default -> throw new UsageException("unknown command: " + args[0]);
        };
        final Options d = Options.defaults();
        int pages = d.maxPages();
        int images = d.maxImages();
        int timeout = d.timeoutMillis();
        List<Integer> ports = d.ports();
        List<String> secrets = d.secrets();
        Path authFile = null;
        String target = null;
        for (int i = 1; i < args.length; i++) {
            final String o = args[i];
            if (!o.startsWith("--")) {
                if (target != null) {
                    throw new UsageException("one address at a time");
                }
                target = o;
                continue;
            }
            if (o.equals("--without-token")) {
                a.withoutToken = true;
                continue;
            }
            if (o.equals("--verbose")) {
                a.verbose = true;
                continue;
            }
            if (i + 1 >= args.length) {
                throw new UsageException(o + " needs a value");
            }
            final String v = args[++i];
            switch (o) {
                case "--host" -> a.hostHeader = host(v);
                case "--secrets-file" -> secrets = secrets(Path.of(v));
                case "--client-auth-file" -> authFile = Path.of(v);
                case "--ports" -> ports = ports(v);
                case "--max-pages" -> pages = number(o, v, 1, 10_000);
                case "--max-images" -> images = number(o, v, 0, 10_000);
                case "--timeout" -> timeout = 1000 * number(o, v, 1, 600);
                case "--format" -> {
                    if (!v.equals("text") && !v.equals("json")) {
                        throw new UsageException("--format is text or json");
                    }
                    a.json = v.equals("json");
                }
                case "--fail-on" -> {
                    try {
                        a.failOn = Severity.valueOf(v.toUpperCase(java.util.Locale.ROOT));
                    } catch (IllegalArgumentException e) {
                        throw new UsageException("--fail-on is info, low, medium or high");
                    }
                }
                case "--data-dir" -> a.dataDir = Path.of(v);
                default -> throw new UsageException("unknown option: " + o);
            }
        }
        if (target == null) {
            throw new UsageException("an address is missing");
        }
        a.target(target);
        if (authFile != null) {
            a.clientAuthKey = clientAuthKey(authFile, a.onion);
        }
        a.options = new Options(pages, images, timeout, ports, secrets);
        return a;
    }

    private void target(String t) throws UsageException {
        String s = Text.lower(t);
        if (s.startsWith("http://") && s.endsWith(".onion/")) {
            s = s.substring(7, s.length() - 1);
        } else if (s.startsWith("http://") && s.endsWith(".onion")) {
            s = s.substring(7);
        }
        if (OrchidTransport.isOnion(s)) {
            if (hostHeader != null) {
                throw new UsageException("--host is for a server on this machine");
            }
            onion = s;
            return;
        }
        if (s.matches("[a-z2-7]{16}\\.onion")) {
            throw new UsageException("version 2 onion services no longer exist");
        }
        if (command == Command.SCAN && s.matches("https?://(127\\.0\\.0\\.1|localhost|\\[::1])(:\\d{1,5})?/?")) {
            local = URI.create(s);
            if (local.getPort() > 65535) {
                throw new UsageException("no such port: " + local.getPort());
            }
            return;
        }
        throw new UsageException("not a version 3 onion address, nor a server on this machine: " + Text.clean(t, 100));
    }

    private static String host(String v) throws UsageException {
        if (!v.matches("[A-Za-z0-9.-]{1,253}")) {
            throw new UsageException("--host is a host name");
        }
        return Text.lower(v);
    }

    private static int number(String option, String v, int min, int max) throws UsageException {
        try {
            final int n = Integer.parseInt(v);
            if (n >= min && n <= max) {
                return n;
            }
        } catch (NumberFormatException e) {
            // below
        }
        throw new UsageException(option + " is a number from " + min + " to " + max);
    }

    private static List<Integer> ports(String v) throws UsageException {
        final List<Integer> l = new ArrayList<>();
        if (!v.equals("none")) {
            for (String p : v.split(",")) {
                l.add(number("--ports", p.strip(), 1, 65535));
            }
        }
        return l;
    }

    private static List<String> lines(Path file) throws UsageException {
        try {
            return Files.readAllLines(file);
        } catch (IOException e) {
            throw new UsageException("cannot read " + file + " as UTF-8 text");
        }
    }

    private static List<String> secrets(Path file) throws UsageException {
        final List<String> l = new ArrayList<>();
        for (String s : lines(file)) {
            final String t = s.strip();
            if (t.isEmpty()) {
                continue;
            }
            // Two letters are found on any page
            if (t.length() < 4) {
                throw new UsageException("an entry of the secrets file is shorter than 4 characters");
            }
            l.add(t);
        }
        return l;
    }

    private static String clientAuthKey(Path file, String onion) throws UsageException {
        for (String s : lines(file)) {
            final Matcher m = AUTH.matcher(s.strip());
            if (m.matches() && onion != null && onion.endsWith(m.group(1) + ".onion")) {
                return m.group(2);
            }
        }
        throw new UsageException(file + " has no key for this address");
    }
}
