package org.mhatta.hokorobi.check;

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
        for (Probe p : PROBES) {
            final Response r = c.probe(p.path(), p.bytes());
            if (r != null && r.status() == 200 && p.looksLike().test(Text.latin1(r.body()))) {
                c.find(p.id(), p.severity(), p.title(), r.url(), "", p.advice());
            }
        }
    }
}
