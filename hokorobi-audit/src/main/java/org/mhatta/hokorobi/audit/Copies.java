package org.mhatta.hokorobi.audit;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/**
 * Copies of the secret keys of onion services, where they should not be: on
 * the site, in backups, in git repositories.  Of a file that could be one, by
 * its size, only the first bytes are read, which are the same in all, or for
 * an I2P site not secret.
 */
final class Copies {
    private static final byte[] HEADER = "== ed25519v1-secret: type0 ==\0\0\0".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_SIZE = 96;
    private static final int PART = 1024 * 1024;
    private static final int MAX_HTACCESS = 64 * 1024;
    private static final Set<String> SYSTEM = Set.of("/proc", "/sys", "/dev");
    private static final String NAME = "hs_ed25519_secret_key";
    private static final List<String> USUAL = List.of("/var/www", "/srv", "/var/backups", "/home", "/root", "/etc", "/opt", "/tmp", "/var/tmp");
    /* In each place, so that a full one does not keep the others from being searched */
    private static final int MAX_FILES = 500_000;
    private static final int MAX_LINKED = 1000;
    private static final long MAX_INDEX = 512L * 1024 * 1024;

    /* A key of an I2P site has no mark.  It begins with the public part, which tells a copy, and needs no secret to be read */
    private static final int PUBLIC = 64;

    private record Key(long size, String start) {}

    private final Machine machine;
    private final Report report;
    private final Set<Path> own = new HashSet<>();
    private final Set<Key> i2p = new HashSet<>();
    private final Set<Path> i2pFiles = new HashSet<>();
    private final Set<Path> served = new LinkedHashSet<>();
    /* Where links in the site lead to.  Is served as well, but perhaps not all that is in it */
    private final Set<Path> linked = new LinkedHashSet<>();
    private final Deque<Path> starts = new ArrayDeque<>();
    private final Set<Path> done = new HashSet<>();
    private final Apache apache;
    private final Reach reach;
    private int files;
    private int unreadable;
    private String firstUnreadable;

    /**
     * @param i2p    the files with the keys of I2P sites
     * @param apache whose .htaccess files count, or null
     */
    Copies(Machine machine, Report report, Set<String> own, Set<String> i2p, Set<String> served, List<String> search, Apache apache, Reach reach) {
        this.machine = machine;
        this.report = report;
        this.apache = apache;
        this.reach = reach;
        own.stream().filter(p -> p.startsWith("/")).forEach(p -> add(this.own, p));
        i2p.forEach(this::key);
        served.forEach(p -> add(this.served, p));
        // What was asked for first, then what matters most
        final Set<Path> l = new LinkedHashSet<>();
        for (String p : search) {
            if (machine.isDirectory(p)) {
                add(l, p);
            } else {
                report.failed(p + ": no such directory to search");
            }
        }
        l.addAll(this.served);
        USUAL.forEach(p -> add(l, p));
        starts.addAll(l);
    }

    private void key(String file) {
        final byte[] b = machine.start(file, PUBLIC);
        if (b != null && b.length == PUBLIC) {
            i2p.add(new Key(machine.size(file), HexFormat.of().formatHex(b)));
            add(i2pFiles, file);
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
        while (!starts.isEmpty()) {
            final Path start = starts.pop();
            if (done.stream().anyMatch(start::startsWith) || !Files.isDirectory(start, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            final Walk walk = new Walk(start);
            try {
                Files.walkFileTree(start, walk);
            } catch (IOException e) {
                machine.unreadable(machine.name(start), e);
            }
            files += walk.count;
            if (walk.count < MAX_FILES) {
                done.add(start);
            } else {
                report.failed(machine.name(start) + ": more than " + MAX_FILES + " files, and the rest was not searched for copies of keys");
            }
        }
        report.count("files searched for keys", files);
        if (unreadable > 0) {
            report.failed(unreadable + " files or directories could not be searched for copies of keys (" + firstUnreadable
                    + (unreadable > 1 ? ", ..." : "") + "): run the audit as root");
        }
        report.notChecked("keys inside of archives, encrypted backups, and earlier commits of git repositories");
    }

    private final class Walk extends SimpleFileVisitor<Path> {
        private final Path start;
        private int count;

        Walk(Path start) {
            this.start = start;
        }

        @Override
        public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes a) {
            // The service's own directory is where the key belongs, unless the site serves it
            if (own.contains(dir) && served.stream().noneMatch(dir::startsWith) || !dir.equals(start) && done.contains(dir)) {
                return FileVisitResult.SKIP_SUBTREE;
            }
            return SYSTEM.contains(machine.name(dir)) || dir.endsWith("node_modules") ? FileVisitResult.SKIP_SUBTREE : FileVisitResult.CONTINUE;
        }

        @Override
        public FileVisitResult visitFile(Path file, BasicFileAttributes a) {
            if (++count >= MAX_FILES) {
                return FileVisitResult.TERMINATE;
            }
            if (a.isSymbolicLink() && isServed(file)) {
                follow(file);
            } else if (a.isRegularFile()) {
                look(file, a);
            }
            return FileVisitResult.CONTINUE;
        }

        private void look(Path file, BasicFileAttributes a) {
            final String name = file.getFileName().toString();
            // A relay's keys look the same, and are not what is looked for here
            if (a.size() == KEY_SIZE && !name.startsWith("ed25519_") && isKey(file) || name.equals(NAME) && a.size() > 0) {
                final boolean onSite = isServed(file);
                key(onSite ? Severity.HIGH : Severity.MEDIUM, onSite ? "The secret key of an onion service lies in a directory that the web server serves"
                        : "There is a copy of the secret key of an onion service", file);
            } else if (i2p.stream().anyMatch(k -> k.size() == a.size())
                    && i2p.contains(new Key(a.size(), HexFormat.of().formatHex(start(file, PUBLIC)))) && (isServed(file) || !i2pFiles.contains(file) && !isRoutersBackup(file))) {
                key(isServed(file) ? Severity.HIGH : Severity.MEDIUM, isServed(file) ? "The private key of an I2P site lies in a directory that the web server serves"
                        : "There is a copy of the private key of an I2P site", file);
            } else if (name.equals("index") && file.getParent().endsWith(".git") && hasKey(file)) {
                key(Severity.HIGH, "The secret key of an onion service is in a git repository", file.getParent());
            } else if (name.equals(".htaccess") && apache != null && isServed(file)) {
                apache.htaccess(new String(start(file, MAX_HTACCESS), StandardCharsets.UTF_8), machine.name(file), reach);
                if (a.size() > MAX_HTACCESS) {
                    report.failed(machine.name(file) + ": only the first " + MAX_HTACCESS / 1024 + " KB were read");
                }
            }
        }

        /* The web server follows links on the site, wherever they lead */
        private void follow(Path link) {
            try {
                final Path to = machine.real(machine.name(link));
                final BasicFileAttributes a = Files.readAttributes(to, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (linked.size() >= MAX_LINKED) {
                    report.failed("more than " + MAX_LINKED + " links on the site: not all were followed");
                } else if (a.isDirectory() && !isServed(to) && linked.add(to)) {
                    // Again if it was searched before, now as a part of the site
                    done.removeIf(d -> d.startsWith(to));
                    if (done.stream().anyMatch(to::startsWith)) {
                        Files.walkFileTree(to, new Walk(to));
                    } else {
                        starts.push(to);
                    }
                } else if (a.isRegularFile() && linked.add(to)) {
                    look(to, a);
                }
            } catch (NoSuchFileException e) {
                return; // leads nowhere
            } catch (IOException e) {
                failed(link);
            }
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

    /* Java I2P makes one of each key itself, beside its settings.  It is as safe as the key as long as only the router can read it */
    private boolean isRoutersBackup(Path file) {
        final Path dir = file.getParent();
        return dir.endsWith("i2ptunnel-keyBackup") && i2pFiles.stream().anyMatch(f -> f.startsWith(dir.getParent()))
                && machine.readers(machine.name(file)) == Machine.Readers.OWNER;
    }

    private boolean isServed(Path p) {
        return served.stream().anyMatch(p::startsWith) || linked.stream().anyMatch(p::startsWith);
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

    /*
     * The index names the files of the last commit.  In its version 4 a name goes
     * without what it shares with the one before.  Anyone may have put it there,
     * of any size: read in parts
     */
    private boolean hasKey(Path index) {
        boolean start = false;
        boolean end = false;
        long read = 0;
        try (InputStream in = Files.newInputStream(index, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            String before = "";
            boolean four = false;
            for (byte[] b = in.readNBytes(PART); b.length > 0; b = in.readNBytes(PART)) {
                final String s = before + new String(b, StandardCharsets.ISO_8859_1);
                four |= read == 0 && s.startsWith("DIRC\0\0\0\4");
                start |= s.contains("hs_ed25519_");
                end |= s.contains("secret_key\0");
                if (s.contains(NAME) || four && start && end) {
                    return true;
                }
                before = s.substring(Math.max(0, s.length() - NAME.length()));
                read += b.length;
                if (read >= MAX_INDEX) {
                    report.failed(machine.name(index) + ": only the first " + MAX_INDEX / 1024 / 1024 + " MB were read");
                    break;
                }
            }
        } catch (IOException e) {
            failed(index);
        }
        return false;
    }

    private void key(Severity severity, String title, Path where) {
        report.add(new Finding("key.copy", severity, title, machine.name(where), "",
                "Whoever has the key can stand in for the service.  Delete the copy, or encrypt it if it is a backup.  If others could"
                        + " read it, or if it was in a repository that left the machine, make a new address."));
    }
}
