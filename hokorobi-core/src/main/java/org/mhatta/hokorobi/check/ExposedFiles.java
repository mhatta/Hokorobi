package org.mhatta.hokorobi.check;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * Files that should not be served.  Each is recognized by what is in it:
 * many sites answer 200 to any path.  No more is read than that takes: the
 * rest is secret, and Hokorobi has no use for it.
 */
public final class ExposedFiles implements Check {

    private record Probe(String id, String path, int bytes, Severity severity, String title, Predicate<String> looksLike, String advice) {}

    private static final String KEY_ADVICE = "Take the file out of the web root at once.  Whoever has the key can run"
            + " the service in your place, and a key that was public cannot be trusted again: move to a new onion address.";
    private static final String SOURCE_ADVICE = "Keep version control files out of the web root, or deny them in the server's"
            + " configuration.  Treat every password and name in the history as public.";
    private static final String PHPINFO_ADVICE = "Delete the script: it shows the server's addresses, paths and environment.";

    private static final String LEFT_ADVICE = "Delete it, and keep such files out of the web root.  Treat every password, name and address in"
            + " it as public.";
    private static final Predicate<String> KEY = s -> s.matches("(?s)-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----.*");
    private static final Predicate<String> SETTINGS = s -> !s.contains("<") && s.lines().anyMatch(l -> l.matches("(export )?[A-Z][A-Z0-9_]{2,60}=.{0,1000}"));
    /* PHP that the server does not run, because of the name, it sends as it is */
    private static final Predicate<String> PHP = s -> s.startsWith("<?php") || s.startsWith("b0VIM ");
    private static final Predicate<String> DUMP = s -> s.matches("(?s)-- (?:MySQL|MariaDB|phpMyAdmin|Adminer|PostgreSQL|\\n-- PostgreSQL).*"
            + "|--\\n-- PostgreSQL database dump.*|/\\*M?!.{0,200}|(?:PRAGMA foreign_keys|CREATE TABLE|DROP TABLE|INSERT INTO|BEGIN TRANSACTION).*");
    private static final Predicate<String> ARCHIVE = s -> s.startsWith("PK\3\4") || s.startsWith("\u001F\u008B\b") || s.startsWith("BZh9")
            || s.startsWith("\u00FD7zXZ") || s.startsWith("7z\u00BC\u00AF");

    private static Probe left(String path, int bytes, Severity severity, String title, Predicate<String> looksLike) {
        return new Probe("web.exposed-file", path, bytes, severity, title, looksLike, LEFT_ADVICE);
    }

    /* What editors, deployment and haste leave behind */
    private static final List<Probe> LEFT = List.of(
            left("/wp-config.php.bak", 16, Severity.HIGH, "A copy of a settings file can be downloaded", PHP),
            left("/wp-config.php~", 16, Severity.HIGH, "A copy of a settings file can be downloaded", PHP),
            left("/.wp-config.php.swp", 16, Severity.HIGH, "A copy of a settings file can be downloaded", PHP),
            left("/config.php.bak", 16, Severity.HIGH, "A copy of a settings file can be downloaded", PHP),
            left("/config.php~", 16, Severity.HIGH, "A copy of a settings file can be downloaded", PHP),
            left("/.env.bak", 200, Severity.HIGH, "An environment file can be downloaded", SETTINGS),
            left("/.env.local", 200, Severity.HIGH, "An environment file can be downloaded", SETTINGS),
            left("/.env.production", 200, Severity.HIGH, "An environment file can be downloaded", SETTINGS),
            left("/backup.sql", 200, Severity.HIGH, "A copy of a database can be downloaded", DUMP),
            left("/dump.sql", 200, Severity.HIGH, "A copy of a database can be downloaded", DUMP),
            left("/database.sql", 200, Severity.HIGH, "A copy of a database can be downloaded", DUMP),
            left("/db.sql", 200, Severity.HIGH, "A copy of a database can be downloaded", DUMP),
            left("/backup.sql.gz", 16, Severity.HIGH, "A copy of a database can be downloaded", ARCHIVE),
            left("/backup.zip", 16, Severity.HIGH, "An archive that may hold the whole site can be downloaded", ARCHIVE),
            left("/backup.tar.gz", 16, Severity.HIGH, "An archive that may hold the whole site can be downloaded", ARCHIVE),
            left("/www.zip", 16, Severity.HIGH, "An archive that may hold the whole site can be downloaded", ARCHIVE),
            left("/.vscode/sftp.json", 512, Severity.HIGH, "An editor's settings, with the server's address, can be downloaded",
                    s -> s.contains("\"host\"")),
            left("/sftp-config.json", 512, Severity.HIGH, "An editor's settings, with the server's address, can be downloaded",
                    s -> s.contains("\"upload_on_save\"") || s.contains("\"host\"")),
            left("/.idea/workspace.xml", 200, Severity.MEDIUM, "An editor's settings can be downloaded", s -> s.contains("<project version=")),
            left("/docker-compose.yml", 512, Severity.MEDIUM, "The settings of the site's containers can be downloaded",
                    s -> s.matches("(?s)(?:.*\\n)?services:\\s*\\n.*") && !s.contains("<html")),
            left("/.bash_history", 200, Severity.HIGH, "The commands that someone typed on the server can be read",
                    s -> !s.contains("<") && s.lines().filter(l -> l.matches("(?:sudo |cd |ls\\b|vi[m ]|nano |git |apt|ssh |cat |systemctl ).*|ls|exit")).count() >= 2),
            left("/.ssh/id_rsa", 40, Severity.HIGH, "A private SSH key can be downloaded", KEY),
            left("/.ssh/id_ed25519", 40, Severity.HIGH, "A private SSH key can be downloaded", KEY),
            left("/.git-credentials", 16, Severity.HIGH, "A file with passwords can be downloaded", s -> s.matches("https?://[^\\s<>]+")),
            left("/.hg/requires", 100, Severity.HIGH, "The site's Mercurial repository can be downloaded",
                    s -> s.lines().anyMatch(l -> l.equals("revlogv1") || l.equals("store") || l.equals("share-safe"))),
            left("/wp-content/debug.log", 40, Severity.HIGH, "A log of errors can be downloaded", s -> s.matches("(?s)\\[\\d\\d-\\w{3}-\\d{4} .*")),
            left("/error_log", 40, Severity.HIGH, "A log of errors can be downloaded", s -> s.matches("(?s)\\[\\d\\d-\\w{3}-\\d{4} .*")));
    private static final int MAX_SCRIPTS = 3;

    /* The public part, with its certificate, and one byte more: a file with the public part alone is no secret */
    private static final int I2P_KEY = 256 + 128 + 7 + 1;
    private static final Predicate<String> I2P = s -> s.length() == I2P_KEY && s.startsWith("\5\0\4\0", 384) && s.charAt(388) < 12;
    private static final List<Probe> ON_I2P = List.of("/eepPriv.dat", "/eepsite/eepPriv.dat").stream()
            .map(p -> new Probe("web.service-key", p, I2P_KEY, Severity.HIGH, "The site's private key can be downloaded", I2P, KEY_ADVICE)).toList();

    private static final List<Probe> PROBES = List.of(
            new Probe("web.service-key", "/hs_ed25519_secret_key", 32, Severity.HIGH, "The onion service's secret key can be downloaded",
                    s -> s.startsWith("== ed25519v1-secret:"), KEY_ADVICE),
            new Probe("web.service-key", "/hidden_service/hs_ed25519_secret_key", 32, Severity.HIGH,
                    "The onion service's secret key can be downloaded",
                    s -> s.startsWith("== ed25519v1-secret:"), KEY_ADVICE),
            new Probe("web.exposed-file", "/.git/HEAD", 100, Severity.HIGH, "The site's git repository can be downloaded",
                    s -> s.startsWith("ref: refs/") || s.strip().matches("[0-9a-f]{40}([0-9a-f]{24})?"), SOURCE_ADVICE),
            new Probe("web.exposed-file", "/.svn/wc.db", 16, Severity.HIGH, "The site's Subversion data can be downloaded",
                    s -> s.startsWith("SQLite format 3"), SOURCE_ADVICE),
            new Probe("web.exposed-file", "/.env", 1024, Severity.HIGH, "An environment file can be downloaded",
                    s -> !s.contains("<") && s.lines().anyMatch(l -> l.matches("(export )?[A-Z][A-Z0-9_]{2,60}=.{0,1000}")),
                    "Take the file out of the web root and change every password and key in it."),
            new Probe("web.exposed-file", "/.htpasswd", 100, Severity.HIGH, "A password file can be downloaded",
                    s -> s.lines().anyMatch(l -> l.matches("[^:\\s<>]{1,60}:(\\$|\\{SHA\\}).{5,200}")),
                    "Move the file out of the web root and change the passwords."),
            new Probe("web.exposed-file", "/.DS_Store", 16, Severity.MEDIUM, "A macOS folder file can be downloaded",
                    s -> s.startsWith("\0\0\0\1Bud1"),
                    "Delete it: it lists file names, and tells which system the site is made on."),
            new Probe("web.phpinfo", "/phpinfo.php", 16 * 1024, Severity.HIGH, "phpinfo() is open to everyone",
                    s -> s.contains("phpinfo()"), PHPINFO_ADVICE),
            new Probe("web.phpinfo", "/info.php", 16 * 1024, Severity.HIGH, "phpinfo() is open to everyone",
                    s -> s.contains("phpinfo()"), PHPINFO_ADVICE));

    @Override
    public void run(Context c) {
        final List<Probe> all = new ArrayList<>(PROBES);
        all.addAll(LEFT);
        if (c.transport().host().endsWith(".i2p") || String.valueOf(c.site().http().base().getHost()).endsWith(".i2p")) {
            all.addAll(ON_I2P);
        }
        // An editor's copy of a script that visitors run
        c.site().responses().stream().map(r -> r.url().getRawPath()).filter(p -> p.endsWith(".php")).distinct().limit(MAX_SCRIPTS)
                .forEach(p -> all.add(left(p + "~", 16, Severity.HIGH, "A copy of a script's source can be downloaded", PHP)));
        for (Probe p : all) {
            final Response r = c.probe(p.path(), p.bytes());
            if (r != null && r.status() == 200 && p.looksLike().test(Text.latin1(r.body()))) {
                c.find(p.id(), p.severity(), p.title(), r.url(), "", p.advice());
            }
        }
    }
}
