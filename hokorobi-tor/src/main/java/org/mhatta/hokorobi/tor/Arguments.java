package org.mhatta.hokorobi.tor;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.subgraph.orchid.config.TorConfigBridgeLine;

import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Options;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.audit.Audit;
import org.mhatta.hokorobi.i2p.SamTransport;

/** The command line. */
final class Arguments {
    static final String USAGE = """
            Usage: hokorobi token [--path] ADDRESS.onion | ADDRESS.i2p
                   hokorobi scan [options] ADDRESS.onion | ADDRESS.i2p
                   hokorobi scan [options] http://127.0.0.1:PORT
                   hokorobi audit [options]
                   hokorobi compare [options] ADDRESS.onion www.example.org
                   hokorobi --version

            Looks for mistakes that give away who or where an onion service or an I2P site is.
            For the services you run: "token" prints a file to put on the site, and "scan"
            checks for it before anything else.  A server on this machine is reached directly,
            without Tor and without the file.  An I2P site is reached through an I2P router that
            is running.  "audit" runs on the server, best as root, and
            reads its settings: it finds what no visitor can see, and connects to nothing.
            "compare" reads two sites of yours, and tells what ties them together.  Both must
            have their token; the clearnet site is reached over Tor as well.  Its token goes to
            a place that only you know, which "token --path" prints.

            The address
              --address-file FILE      read the address from a file, or with "-" from standard
                                       input: it is then not in the list of processes, nor in
                                       the shell's history
              --host NAME              the Host header for a server on this machine
              --key-dir DIR            in place of the token: the service's directory on its
                                       server (HiddenServiceDir), of which only the file
                                       "hostname" is read.  The address may then be left out
              --without-token          scan a service that has no token: only one you run, or
                                       whose operator agreed; the report says so
              --client-auth-file FILE  the key for a service with client authorization
                                       (an .auth_private file as tor's)

            What to look at
              --secrets-file FILE      strings that must not show up anywhere, one a line:
                                       the server's IP address and host name, your name
              --ports N,N,...          the ports to try besides the web, or "none"; for
                                       "compare", those of SSH (22)
              --max-pages N            pages to read at most (40)
              --max-files N            images and documents to read at most (20)
              --timeout SECONDS        for each connection and each answer (60)
              --max-minutes N          for the whole scan, without the start of Tor (60)

            For an I2P site
              --sam ADDRESS:PORT       the SAM bridge of the I2P router (127.0.0.1:7656)

            For the audit
              --torrc FILE             tor's settings, if not in the usual place; may be repeated
              --i2p-dir DIR            the settings of an I2P router (Java I2P or i2pd), if not
                                       in the usual place; may be repeated
              --service-ports N,N,...  if tor or the I2P router runs on another machine: the
                                       ports of this one that the service leads to
              --search DIR             look for copies of the service's key here too; may be
                                       repeated
              --root DIR               audit a copy of a server's files under this directory
              --secrets-file and the options for the report work as for a scan

            The report
              --format text|json       (text)
              --save FILE              also write the report as JSON to a file
              --baseline FILE          an earlier report in JSON: tell what is new since.  With
                                       the same file as --save, it need not exist yet
              --accept-file FILE       findings to leave alone, one a line: ID, or ID PLACE; a
                                       "*" at the end of PLACE stands for any rest
              --fail-on SEVERITY       exit with 1 for new findings from this severity on:
                                       info, low, medium (the default), high
              --allow-incomplete       exit with 0, not 3, if something could not be checked

            Tor
              --bridges-file FILE      connect through bridges, one a line as from
                                       bridges.torproject.org
              --data-dir DIR           where Tor's state and the token's secret are kept
              --verbose                show Tor's log

            Exit status: 0 nothing new found from --fail-on on; 1 something found; 2 no scan;
            3 nothing found, but something that should have been checked could not be, or
            there were too many findings of a kind to list them all.
            """;

    static final class UsageException extends Exception {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }

    enum Command { HELP, VERSION, TOKEN, SCAN, AUDIT, COMPARE }

    private static final Set<String> FOR_AUDIT_ONLY = Set.of("--torrc", "--i2p-dir", "--service-ports", "--search", "--root");
    private static final Set<String> FOR_AUDIT = Set.of("--torrc", "--i2p-dir", "--service-ports", "--search", "--root", "--secrets-file", "--format",
            "--save", "--baseline", "--accept-file", "--fail-on", "--allow-incomplete");

    /* "ADDR:descriptor:x25519:KEY", as in tor's ClientOnionAuthDir */
    private static final Pattern AUTH = Pattern.compile("([a-z2-7]{56}):descriptor:x25519:([A-Za-z2-7]{52})");

    Command command = Command.HELP;
    /** An onion address, or null for a server on this machine and a clearnet site. */
    String onion;
    /** The address of an I2P site, or null. */
    String i2p;
    /** Where the router to it listens. */
    InetSocketAddress sam = new InetSocketAddress(InetAddress.getLoopbackAddress(), SamTransport.DEFAULT_PORT);
    URI local;
    /** The name of a clearnet site, or null. */
    String clearnet;
    /** For a comparison: the other site.  Its options are those of this one. */
    Arguments other;
    List<Integer> sshPorts = List.of(22);
    String hostHeader;
    String clientAuthKey;
    Options options;
    boolean json;
    boolean verbose;
    boolean withoutToken;
    /** Whether "token" is to print where the file goes, and not what is in it. */
    boolean pathOnly;
    boolean allowIncomplete;
    /** Whether the service's own directory was shown. */
    boolean keyDir;
    Known known = new Known();
    Path save;
    List<String> bridges = List.of();
    Severity failOn = Severity.MEDIUM;
    Path dataDir;
    /** For the audit. */
    Audit.Settings audit;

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
            case "audit" -> Command.AUDIT;
            case "compare" -> Command.COMPARE;
            default -> throw new UsageException("unknown command: " + args[0]);
        };
        final Options d = Options.defaults();
        int pages = d.maxPages();
        int files = d.maxFiles();
        int minutes = d.maxMinutes();
        Path baseline = null;
        Path keyDir = null;
        List<Known.Accepted> accepted = List.of();
        int timeout = d.timeoutMillis();
        List<Integer> ports = d.ports();
        List<String> secrets = d.secrets();
        Path authFile = null;
        final List<String> targets = new ArrayList<>();
        Path root = Path.of("/");
        final List<String> torrc = new ArrayList<>();
        final List<String> search = new ArrayList<>();
        final List<String> i2pDirs = new ArrayList<>();
        final Set<String> given = new HashSet<>();
        List<Integer> servicePorts = List.of();
        for (int i = 1; i < args.length; i++) {
            final String o = args[i];
            if (!o.startsWith("--")) {
                if (a.command == Command.AUDIT) {
                    throw new UsageException("an audit takes no address: it looks at the machine that it runs on");
                }
                targets.add(o);
                continue;
            }
            given.add(o);
            if (a.command == Command.AUDIT ? !FOR_AUDIT.contains(o) : FOR_AUDIT_ONLY.contains(o)) {
                throw new UsageException(o + " is no option for " + args[0]);
            }
            if (a.command == Command.COMPARE && (o.equals("--without-token") || o.equals("--host"))) {
                throw new UsageException(o + " is no option for compare"
                        + (o.equals("--host") ? "" : ": it is for sites that are both yours, and only the tokens show that"));
            }
            if (o.equals("--without-token")) {
                a.withoutToken = true;
                continue;
            }
            if (o.equals("--path")) {
                if (a.command != Command.TOKEN) {
                    throw new UsageException("--path is for token");
                }
                a.pathOnly = true;
                continue;
            }
            if (o.equals("--allow-incomplete")) {
                a.allowIncomplete = true;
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
                case "--ports" -> a.sshPorts = ports = ports(v);
                case "--max-pages" -> pages = number(o, v, 1, 10_000);
                // --max-images: its name in 0.1.0
                case "--max-files", "--max-images" -> files = number(o, v, 0, 10_000);
                case "--max-minutes" -> minutes = number(o, v, 1, 10_000);
                case "--address-file" -> targets.addAll(addresses(v, a.command == Command.COMPARE ? 2 : 1));
                case "--key-dir" -> keyDir = Path.of(v);
                case "--baseline" -> baseline = Path.of(v);
                case "--save" -> a.save = Path.of(v);
                case "--accept-file" -> accepted = accepted(Path.of(v));
                case "--bridges-file" -> a.bridges = bridges(Path.of(v));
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
                case "--torrc" -> torrc.add(absolute(o, v));
                case "--i2p-dir" -> i2pDirs.add(absolute(o, v).replaceFirst("(?<=.)/+$", ""));
                case "--sam" -> a.sam = sam(v);
                case "--search" -> search.add(absolute(o, v));
                case "--service-ports" -> servicePorts = ports(v);
                case "--root" -> {
                    root = Path.of(v);
                    if (!Files.isDirectory(root)) {
                        throw new UsageException("no such directory: " + v);
                    }
                }
                case "--data-dir" -> a.dataDir = Path.of(v);
                default -> throw new UsageException("unknown option: " + o);
            }
        }
        if (a.command == Command.AUDIT) {
            a.audit = new Audit.Settings(root, torrc, servicePorts, search, i2pDirs);
            a.options = new Options(pages, files, timeout, minutes, ports, secrets);
            writable(a.save);
            a.known = known(baseline, accepted, a.save, a.name());
            return a;
        }
        final boolean compare = a.command == Command.COMPARE;
        if (targets.size() > (compare ? 2 : 1)) {
            throw new UsageException(compare ? "two addresses at a time" : "one address at a time");
        }
        if (keyDir != null && !compare) {
            keyDir(keyDir, targets.isEmpty() ? null : targets.get(0), targets);
            a.keyDir = true;
        }
        if (targets.size() < (compare ? 2 : 1)) {
            throw new UsageException(compare ? "two addresses are needed" : "an address is missing");
        }
        a.target(targets.get(0));
        if (compare) {
            a.other = new Arguments();
            a.other.command = a.command;
            a.other.target(targets.get(1));
            if (a.clearnet != null && a.other.onion != null) {
                // The onion service first, whatever the order: the report reads better, and is the same as the last
                a.onion = a.other.onion;
                a.other.clearnet = a.clearnet;
                a.clearnet = null;
                a.other.onion = null;
            }
            if (a.clearnet != null && a.other.clearnet != null) {
                throw new UsageException("one of the two must be an onion service, or a server on this machine");
            }
            if (a.site().replaceFirst("/$", "").equals(a.other.site().replaceFirst("/$", ""))) {
                throw new UsageException("the two addresses are the same");
            }
            if (keyDir != null) {
                if (a.onion == null || a.other.onion != null) {
                    throw new UsageException("--key-dir is for the onion service, and with \"compare\" there may be only one");
                }
                keyDir(keyDir, a.onion, targets);
                a.keyDir = true;
            }
        }
        if (a.i2p == null && given.contains("--sam")) {
            throw new UsageException("--sam is for I2P sites");
        }
        if (a.i2p != null) {
            for (String o : List.of("--ports", "--client-auth-file", "--bridges-file", "--key-dir")) {
                if (given.contains(o)) {
                    throw new UsageException(o + " is not for I2P sites");
                }
            }
        }
        if (authFile != null) {
            a.clientAuthKey = clientAuthKey(authFile, a.onion);
        }
        if (a.keyDir && a.onion == null) {
            throw new UsageException("--key-dir is for an onion service");
        }
        writable(a.save);
        a.options = new Options(pages, files, timeout, minutes, ports, secrets);
        a.known = known(baseline, accepted, a.save, a.name());
        return a;
    }

    /* Asked before the scan, not only after an hour */
    private static void writable(Path save) throws UsageException {
        final Path dir = save == null ? null : save.toAbsolutePath().getParent();
        if (save != null && (dir == null || !Files.isDirectory(dir) || !Files.isWritable(dir) || Files.isDirectory(save))) {
            throw new UsageException("cannot write a file at " + save);
        }
    }

    private static String absolute(String option, String v) throws UsageException {
        if (!v.startsWith("/")) {
            throw new UsageException(option + " needs a path that begins with /");
        }
        return v;
    }

    /** How a report names the target. */
    String name() {
        if (audit != null) {
            // Not its host name, which the report had better not show
            return audit.root().equals(Path.of("/")) ? "audit of this server" : "audit of the files under " + audit.root();
        }
        return other == null ? site() : site() + " and " + other.site();
    }

    /** The address of the one site. */
    String site() {
        return onion != null ? onion : i2p != null ? i2p : clearnet != null ? clearnet : hostHeader == null ? local.toString() : local + " as " + hostHeader;
    }

    private static String address(String file) throws UsageException {
        return addresses(file, 1).get(0);
    }

    private static List<String> addresses(String file, int max) throws UsageException {
        final List<String> l;
        if (file.equals("-")) {
            try {
                l = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).lines().limit(100).toList();
            } catch (UncheckedIOException e) {
                throw new UsageException("cannot read the address from standard input");
            }
        } else {
            l = lines(Path.of(file));
        }
        final List<String> addresses = l.stream().map(String::strip).filter(s -> !s.isEmpty()).toList();
        if (addresses.isEmpty() || addresses.size() > max) {
            throw new UsageException("the address file must hold one address" + (max == 1 ? "" : " or two") + ", and holds " + addresses.size());
        }
        return addresses;
    }

    /* Only who may read tor's files on the server can do this.  The secret key is never opened. */
    private static void keyDir(Path dir, String target, List<String> targets) throws UsageException {
        final String host = Text.lower(address(dir.resolve("hostname").toString()));
        if (!OrchidTransport.isOnion(host)) {
            throw new UsageException(dir + " is not the directory of a version 3 onion service");
        }
        if (target == null) {
            targets.add(host);
            return;
        }
        final Arguments t = new Arguments();
        t.target(target);
        if (t.onion == null || !OrchidTransport.service(t.onion).equals(host)) {
            throw new UsageException(dir + " belongs to another onion service");
        }
    }

    private static List<Known.Accepted> accepted(Path file) throws UsageException {
        final List<Known.Accepted> l = new ArrayList<>();
        for (String s : lines(file)) {
            final String t = s.strip();
            if (t.isEmpty() || t.startsWith("#")) {
                continue;
            }
            final String[] p = t.split("\\s+", 2);
            if (!p[0].matches("[a-z]+(-[a-z]+)+|[a-z]+(\\.[a-z]+(-[a-z]+)*)")) {
                throw new UsageException("not the name of a finding in " + file + ": " + Text.clean(p[0], 60));
            }
            l.add(new Known.Accepted(p[0], p.length > 1 ? p[1] : null));
        }
        return l;
    }

    private static List<String> bridges(Path file) throws UsageException {
        final List<String> l = new ArrayList<>();
        for (String s : lines(file)) {
            final String t = s.strip();
            if (t.isEmpty() || t.startsWith("#")) {
                continue;
            }
            try {
                TorConfigBridgeLine.parse(t);
            } catch (IllegalArgumentException e) {
                // Not the line itself: a bridge is a secret
                throw new UsageException("line " + (lines(file).indexOf(s) + 1) + " of the bridges file is not a bridge line");
            }
            l.add(t);
        }
        if (l.isEmpty()) {
            throw new UsageException("the bridges file has no bridge");
        }
        return l;
    }

    private static Known known(Path baseline, List<Known.Accepted> accepted, Path save, String target) throws UsageException {
        // The first of a series of scans has nothing to compare with
        if (baseline == null || baseline.equals(save) && !Files.exists(baseline)) {
            return new Known(null, accepted);
        }
        final Known k;
        try {
            k = new Known(String.join("\n", lines(baseline)), accepted);
        } catch (IllegalArgumentException e) {
            throw new UsageException(baseline + " is not a report that Hokorobi wrote as JSON: " + e.getMessage());
        }
        if (!target.equals(k.target())) {
            throw new UsageException(baseline + " is a report on something else");
        }
        return k;
    }

    private void target(String t) throws UsageException {
        String s = Text.lower(t);
        if (s.matches("http://[^/]*\\.(onion|i2p)/?")) {
            s = s.substring(7).replace("/", "");
        }
        if (OrchidTransport.isOnion(s)) {
            if (hostHeader != null) {
                throw new UsageException("--host is for a server on this machine");
            }
            onion = s;
            return;
        }
        if (SamTransport.isI2p(s)) {
            if (hostHeader != null) {
                throw new UsageException("--host is for a server on this machine");
            }
            if (command == Command.COMPARE) {
                throw new UsageException("\"compare\" does not take I2P sites yet");
            }
            i2p = s;
            return;
        }
        if (s.matches("[a-z2-7]{16}\\.onion")) {
            throw new UsageException("version 2 onion services no longer exist");
        }
        final String name = s.replaceFirst("^https?://([^/]*)/?$", "$1");
        if ((command == Command.COMPARE || command == Command.TOKEN) && ClearnetTransport.isName(name)) {
            clearnet = name;
            return;
        }
        if (command == Command.SCAN && ClearnetTransport.isName(name)) {
            throw new UsageException("a scan is for onion services and I2P sites; to see what ties a clearnet site of yours to one, use \"hokorobi compare\"");
        }
        if ((command == Command.SCAN || command == Command.COMPARE) && s.matches("https?://(127\\.0\\.0\\.1|localhost|\\[::1])(:\\d{1,5})?/?")) {
            local = URI.create(s);
            if (local.getPort() > 65535) {
                throw new UsageException("no such port: " + local.getPort());
            }
            return;
        }
        throw new UsageException("not a version 3 onion address, nor that of an I2P site or a server on this machine: " + Text.clean(t, 100));
    }

    private static String host(String v) throws UsageException {
        if (!v.matches("[A-Za-z0-9.-]{1,253}")) {
            throw new UsageException("--host is a host name");
        }
        return Text.lower(v);
    }

    /* An address, not a name: looking one up would be a connection of its own */
    private static InetSocketAddress sam(String v) throws UsageException {
        final int colon = v.lastIndexOf(':');
        final String host = colon < 0 ? v : v.substring(0, colon);
        final int port = colon < 0 ? SamTransport.DEFAULT_PORT : number("the port of --sam", v.substring(colon + 1), 1, 65535);
        if (!host.matches("localhost|\\d{1,3}(\\.\\d{1,3}){3}|\\[[0-9A-Fa-f:]+]")) {
            throw new UsageException("--sam is an IP address and a port, as 127.0.0.1:7656");
        }
        try {
            return new InetSocketAddress(host.equals("localhost") ? InetAddress.getLoopbackAddress() : InetAddress.getByName(host), port);
        } catch (UnknownHostException e) {
            throw new UsageException("--sam is no address: " + v);
        }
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
            // Two letters are found on any page; two kanji are not
            if (t.getBytes(StandardCharsets.UTF_8).length < (t.length() < 4 ? 6 : 4)) {
                throw new UsageException("an entry of the secrets file is shorter than 4 characters (2 kanji)");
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
