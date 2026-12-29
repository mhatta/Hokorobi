package org.mhatta.hokorobi.audit;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Set;

import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/**
 * The files of the server, or of a copy of it under another directory, in
 * which its links are followed as if that were the root.  Only reads.
 *
 * <p>Paths are those of the server, absolute, and that is how the report
 * shows them.  What is there and cannot be read makes the report incomplete.
 */
final class Machine {
    private static final int MAX_BYTES = 2 * 1024 * 1024;
    private static final int MAX_LINKS = 40;
    private static final int MAX_FILES = 5000;

    /** A name with letters that Java cannot write in the locale it was started in. */
    private static final class UnmappableException extends IOException {
        private static final long serialVersionUID = 1L;

        UnmappableException(InvalidPathException e) {
            super(e);
        }
    }

    private final Path root;
    private final Report report;
    private int files;

    Machine(Path root, Report report) {
        this.root = root.toAbsolutePath().normalize();
        this.report = report;
    }

    /** Where a path of the server really is.  There may be nothing. */
    Path real(String path) throws IOException {
        final Deque<String> todo = new ArrayDeque<>();
        push(todo, path);
        Path at = root;
        int links = 0;
        while (!todo.isEmpty()) {
            final String name = todo.pop();
            if (name.equals("..")) {
                at = at.equals(root) ? root : at.getParent();
                continue;
            }
            final Path next;
            try {
                next = at.resolve(name);
            } catch (InvalidPathException e) {
                throw new UnmappableException(e);
            }
            if (!Files.isSymbolicLink(next)) {
                at = next;
                continue;
            }
            if (++links > MAX_LINKS) {
                throw new IOException("too many links");
            }
            final String to = Files.readSymbolicLink(next).toString();
            if (to.startsWith("/")) {
                at = root;
            }
            push(todo, to);
        }
        return at;
    }

    private static void push(Deque<String> todo, String path) {
        final String[] names = path.split("/");
        for (int i = names.length - 1; i >= 0; i--) {
            if (!names[i].isEmpty() && !names[i].equals(".")) {
                todo.push(names[i]);
            }
        }
    }

    Path root() {
        return root;
    }

    /** The path on the server of a file found under {@link #root}. */
    String name(Path p) {
        return "/" + root.relativize(p).toString();
    }

    /** What is at a path, or null if there is nothing or it cannot be told. */
    private BasicFileAttributes attributes(String path) {
        try {
            return Files.readAttributes(real(path), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            return null;
        } catch (FileSystemException e) {
            // A file where the path wants a directory: nothing is there either
            if (!"Not a directory".equals(e.getReason())) {
                unreadable(path, e);
            }
            return null;
        } catch (IOException e) {
            unreadable(path, e);
            return null;
        }
    }

    boolean isFile(String path) {
        final BasicFileAttributes a = attributes(path);
        return a != null && a.isRegularFile();
    }

    boolean isDirectory(String path) {
        final BasicFileAttributes a = attributes(path);
        return a != null && a.isDirectory();
    }

    /** Who besides its owner can read a key. */
    enum Readers {
        OWNER(null, null),
        GROUP(Severity.MEDIUM, "A group of users of this machine can read the service's secret key"),
        ALL(Severity.HIGH, "Every user of this machine can read the service's secret key");

        private final Severity severity;
        private final String title;

        Readers(Severity severity, String title) {
            this.severity = severity;
            this.title = title;
        }

        Severity severity() {
            return severity;
        }

        String title() {
            return title;
        }
    }

    /** Goes by the file and all directories above it.  OWNER if there is no such file, or the report tells why it is not known. */
    Readers readers(String file) {
        if (!isFile(file)) {
            return Readers.OWNER; // not there yet, or reported as unreadable
        }
        try {
            boolean others = true;
            boolean group = true;
            for (Path p = real(file).getParent(); p != null && p.startsWith(root); p = p.getParent()) {
                final Set<PosixFilePermission> m = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
                others &= m.contains(PosixFilePermission.OTHERS_EXECUTE);
                group &= m.contains(PosixFilePermission.GROUP_EXECUTE) || m.contains(PosixFilePermission.OTHERS_EXECUTE);
            }
            final Set<PosixFilePermission> m = Files.getPosixFilePermissions(real(file), LinkOption.NOFOLLOW_LINKS);
            return others && m.contains(PosixFilePermission.OTHERS_READ) ? Readers.ALL
                    : group && m.contains(PosixFilePermission.GROUP_READ) ? Readers.GROUP : Readers.OWNER;
        } catch (UnsupportedOperationException e) {
            report.notChecked("who may read the service's directory: this system tells it in another way");
        } catch (IOException e) {
            unreadable(file, e);
        }
        return Readers.OWNER;
    }

    /** The first bytes of a file, or null. */
    byte[] start(String path, int n) {
        if (!isFile(path)) {
            return null;
        }
        try (InputStream in = Files.newInputStream(real(path), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return in.readNBytes(n);
        } catch (IOException e) {
            unreadable(path, e);
            return null;
        }
    }

    long size(String path) {
        final BasicFileAttributes a = attributes(path);
        return a == null ? -1 : a.size();
    }

    /** The number of the user who owns a file, or -1. */
    int owner(String path) {
        try {
            return (Integer) Files.getAttribute(real(path), "unix:uid", LinkOption.NOFOLLOW_LINKS);
        } catch (IOException | UnsupportedOperationException | IllegalArgumentException e) {
            return -1;
        }
    }

    /* Files that include each other multiply */
    private boolean isTooMuch() {
        if (++files > MAX_FILES) {
            report.failed("more than " + MAX_FILES + " files of settings, or files that include each other");
            return true;
        }
        return false;
    }

    /** The text of a file, or null if there is none or it cannot be read. */
    String read(String path) {
        // Never a pipe or a device, which could wait for ever
        if (!isFile(path)) {
            return null;
        }
        if (isTooMuch()) {
            return null;
        }
        try (InputStream in = Files.newInputStream(real(path), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            final byte[] b = in.readNBytes(MAX_BYTES + 1);
            if (b.length > MAX_BYTES) {
                report.failed(path + ": only the first 2 MB were read");
            }
            return new String(b, 0, Math.min(b.length, MAX_BYTES), StandardCharsets.UTF_8);
        } catch (IOException e) {
            unreadable(path, e);
            return null;
        }
    }

    /** As {@link #read}, for files that may vanish or be out of reach without harm. */
    String readQuietly(String path) {
        try (InputStream in = Files.newInputStream(real(path))) {
            return new String(in.readNBytes(MAX_BYTES), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    void unreadable(String path, IOException e) {
        report.failed(path + ": " + (e instanceof AccessDeniedException ? "may not be read by this user: run the audit as root"
                : e instanceof UnmappableException ? "this name cannot be written in the locale: run the audit with LC_ALL=C.UTF-8"
                : "cannot be read (" + e.getClass().getSimpleName() + ")"));
    }

    /** The names in a directory, sorted; none if it is not there. */
    List<String> list(String dir) {
        final List<String> l = new ArrayList<>();
        if (!isDirectory(dir)) {
            return l;
        }
        try (DirectoryStream<Path> s = Files.newDirectoryStream(real(dir))) {
            for (Path p : s) {
                l.add(p.getFileName().toString());
            }
        } catch (IOException | java.nio.file.DirectoryIteratorException e) {
            unreadable(dir, e instanceof IOException i ? i : ((java.nio.file.DirectoryIteratorException) e).getCause());
        }
        Collections.sort(l);
        return l;
    }

    /** The paths that match a pattern of the shell ('*', '?', '[...]'), sorted; a plain path if it is there. */
    List<String> glob(String pattern) {
        if (isTooMuch()) {
            return List.of();
        }
        List<String> at = List.of("");
        for (String part : pattern.split("/")) {
            if (part.isEmpty() || part.equals(".")) {
                continue;
            }
            final List<String> next = new ArrayList<>();
            if (part.matches(".*[*?\\[].*")) {
                final PathMatcher m;
                try {
                    // Braces mean something to Java, and nothing here
                    m = FileSystems.getDefault().getPathMatcher("glob:" + part.replace("{", "\\{").replace("}", "\\}"));
                } catch (IllegalArgumentException e) {
                    report.failed("a pattern for file names that is not understood: " + pattern);
                    return List.of();
                }
                for (String dir : at) {
                    for (String name : list(dir.isEmpty() ? "/" : dir)) {
                        if ((!name.startsWith(".") || part.startsWith(".")) && matches(m, name)) {
                            next.add(dir + "/" + name);
                        }
                    }
                }
            } else {
                at.forEach(dir -> next.add(dir + "/" + part));
            }
            at = next;
        }
        return at.stream().filter(this::exists).toList();
    }

    private static boolean matches(PathMatcher m, String name) {
        try {
            return m.matches(Path.of(name));
        } catch (InvalidPathException e) {
            return false;
        }
    }

    boolean exists(String path) {
        return attributes(path) != null;
    }
}
