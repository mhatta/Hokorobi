package org.mhatta.hokorobi.audit;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/**
 * Copies of the secret keys of onion services, where they should not be: on
 * the site, in backups, in git repositories.  Of a file that could be one, by
 * its size, only the first 32 bytes are read, which are the same in all.
 */
final class Copies {
    private static final byte[] HEADER = "== ed25519v1-secret: type0 ==\0\0\0".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_SIZE = 96;
    private static final String NAME = "hs_ed25519_secret_key";
    private static final List<String> USUAL = List.of("/var/www", "/srv", "/var/backups", "/home", "/root", "/etc", "/opt", "/tmp", "/var/tmp");
    private static final int MAX_FILES = 500_000;
    private static final int MAX_INDEX = 64 * 1024 * 1024;

    private final Machine machine;
    private final Report report;
    private final Set<Path> own = new HashSet<>();
    private final Set<Path> served = new LinkedHashSet<>();
    private final Set<Path> starts = new LinkedHashSet<>();
    private final Reach reach;
    private int files;
    private int unreadable;
    private String firstUnreadable;

    Copies(Machine machine, Report report, Set<String> own, Set<String> served, List<String> search, Reach reach) {
        this.machine = machine;
        this.report = report;
        this.reach = reach;
        own.stream().filter(p -> p.startsWith("/")).forEach(p -> add(this.own, p));
        served.forEach(p -> add(this.served, p));
        starts.addAll(this.served);
        USUAL.forEach(p -> add(starts, p));
        for (String p : search) {
            if (machine.isDirectory(p)) {
                add(starts, p);
            } else {
                report.failed(p + ": no such directory to search");
            }
        }
    }

    private void add(Set<Path> to, String path) {
        try {
            to.add(machine.real(path));
        } catch (IOException e) {
            machine.unreadable(path, e);
        }
    }

    void check() {
        final Set<Path> done = new LinkedHashSet<>();
        for (Path start : starts) {
            // Not twice what is inside of another
            if (starts.stream().anyMatch(o -> !o.equals(start) && start.startsWith(o)) || !done.add(start)
                    || !Files.isDirectory(start, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            try {
                Files.walkFileTree(start, new Walk());
            } catch (IOException e) {
                machine.unreadable(machine.name(start), e);
            }
        }
        report.count("files searched for keys", files);
        if (unreadable > 0) {
            report.failed(unreadable + " files or directories could not be searched for copies of keys (" + firstUnreadable
                    + (unreadable > 1 ? ", ..." : "") + "): run the audit as root");
        }
        if (files >= MAX_FILES) {
            report.notChecked("more than " + MAX_FILES + " files: the rest was not searched for copies of keys");
        }
        report.notChecked("keys inside of archives, encrypted backups, and earlier commits of git repositories");
    }

    private final class Walk extends SimpleFileVisitor<Path> {
        @Override
        public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes a) {
            // The service's own directory is where the key belongs, unless the site serves it
            if (own.contains(dir) && !isServed(dir)) {
                return FileVisitResult.SKIP_SUBTREE;
            }
            return dir.endsWith("proc") || dir.endsWith("node_modules") ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
        }

        @Override
        public FileVisitResult visitFile(Path file, BasicFileAttributes a) {
            if (++files >= MAX_FILES) {
                return FileVisitResult.TERMINATE;
            }
            if (!a.isRegularFile()) {
                return FileVisitResult.CONTINUE; // links are not followed
            }
            final String name = file.getFileName().toString();
            // A relay's keys look the same, and are not what is looked for here
            if (a.size() == KEY_SIZE && !name.startsWith("ed25519_") && isKey(file) || name.equals(NAME) && a.size() > 0) {
                final boolean onSite = isServed(file);
                key(onSite ? Severity.HIGH : Severity.MEDIUM, onSite ? "The secret key of an onion service lies in a directory that the web server serves"
                        : "There is a copy of the secret key of an onion service", file);
            } else if (name.equals("index") && file.getParent().endsWith(".git") && a.size() < MAX_INDEX && hasKey(file)) {
                key(Severity.HIGH, "The secret key of an onion service is in a git repository", file.getParent());
            } else if (name.equals(".htaccess") && isServed(file) && a.size() < 64 * 1024) {
                htaccess(file);
            }
            return FileVisitResult.CONTINUE;
        }

        @Override
        public FileVisitResult visitFileFailed(Path file, IOException e) {
            // What was there a moment ago and is gone is no failure
            if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                failed(file);
            }
            return FileVisitResult.CONTINUE;
        }

        @Override
        public FileVisitResult postVisitDirectory(Path dir, IOException e) {
            if (e != null) {
                failed(dir);
            }
            return FileVisitResult.CONTINUE;
        }
    }

    private void failed(Path p) {
        unreadable++;
        if (firstUnreadable == null) {
            firstUnreadable = machine.name(p);
        }
    }

    private boolean isServed(Path p) {
        return served.stream().anyMatch(p::startsWith);
    }

    private byte[] start(Path file, int max) {
        try (InputStream in = Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return in.readNBytes(max);
        } catch (IOException e) {
            failed(file);
            return new byte[0];
        }
    }

    private boolean isKey(Path file) {
        return java.util.Arrays.equals(start(file, HEADER.length), HEADER);
    }

    /* The index names the files of the last commit.  In its version 4 a name goes without what it shares with the one before */
    private boolean hasKey(Path index) {
        final String s = new String(start(index, MAX_INDEX), StandardCharsets.ISO_8859_1);
        return s.contains(NAME) || s.startsWith("DIRC\0\0\0\4") && s.contains("secret_key\0") && s.contains("hs_ed25519_");
    }

    private void htaccess(Path file) {
        final String rule = Apache.htaccess(new String(start(file, 64 * 1024), StandardCharsets.UTF_8), machine.name(file), reach);
        if (rule != null) {
            report.add(new Finding("apache.local-access", Severity.MEDIUM, "What is meant for local clients is open to every visitor of the service",
                    machine.name(file), rule, "Tor connects from the machine itself, so this rule lets everyone in.  Ask for a password instead."));
        }
    }

    private void key(Severity severity, String title, Path where) {
        report.add(new Finding("key.copy", severity, title, machine.name(where), "",
                "Whoever has the key can stand in for the service.  Delete the copy, or encrypt it if it is a backup.  If others could"
                        + " read it, or if it was in a repository that left the machine, make a new address."));
    }
}
