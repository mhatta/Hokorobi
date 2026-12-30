package org.mhatta.hokorobi.plugin;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Network;
import org.mhatta.hokorobi.Options;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.SavedReport;
import org.mhatta.hokorobi.Scanner;
import org.mhatta.hokorobi.audit.Audit;
import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.i2p.TunnelCheck;
import org.mhatta.hokorobi.report.JsonReport;

/**
 * Does the checks, one after the other in a thread of its own, and keeps the
 * last report of each: it is shown until the next, which is compared with it.
 */
final class Checker implements AutoCloseable {
    /** Stands for the audit where a check of a site has the site's key, which is longer. */
    static final String AUDIT = "router";

    private static final long STOP_MILLIS = 5_000;

    /** How the last check of something ended: with a report, or not. */
    record Result(Instant time, SavedReport report, String failure) {}

    /** @param name what is being checked, or null for nothing */
    record Progress(String name, String step, int waiting) {}

    private record Job(String key, String name, Site site) {}

    private static final class CheckException extends Exception {
        private static final long serialVersionUID = 1L;

        CheckException(String message) {
            super(message);
        }
    }

    private final Path dir;
    private final Path root;
    private final Path configDir;
    private final List<String> secrets;
    private final Function<Site, Way> ways;

    /* All below is guarded by this */
    private final Map<String, Job> waiting = new LinkedHashMap<>();
    private final Map<String, Result> results = new HashMap<>();
    private Thread worker;
    private Job running;
    private Way open;
    private String step = "";
    private boolean stopped;
    private boolean closed;

    /**
     * @param dir       where to keep the reports
     * @param root      where the files of this machine are
     * @param configDir where the router's settings are, seen from there
     * @param secrets   what no site may show, such as the address of this machine
     */
    Checker(Path dir, Path root, Path configDir, List<String> secrets, Function<Site, Way> ways) {
        this.dir = dir;
        this.root = root;
        this.configDir = configDir;
        this.secrets = List.copyOf(secrets);
        this.ways = ways;
    }

    /** The audit goes by the paths of Unix. */
    static boolean canAudit() {
        return FileSystems.getDefault().getSeparator().equals("/");
    }

    void check(Site site) {
        add(new Job(site.key(), site.name(), site));
    }

    void audit() {
        add(new Job(AUDIT, "the settings of this router", null));
    }

    private synchronized void add(Job j) {
        if (closed || running != null && running.key().equals(j.key())) {
            return;
        }
        waiting.putIfAbsent(j.key(), j);
        if (worker == null) {
            worker = new Thread(this::work, "Hokorobi");
            worker.setDaemon(true);
            worker.start();
        }
    }

    /** What is running is given up, and the rest is not begun. */
    void stop() {
        final Way w;
        synchronized (this) {
            waiting.clear();
            if (worker == null) {
                return;
            }
            stopped = true;
            step = "stopping";
            worker.interrupt();
            w = open;
        }
        if (w != null) {
            w.close(); // no read or connect outlives it
        }
    }

    @Override
    public void close() {
        final Thread t;
        synchronized (this) {
            closed = true;
            t = worker;
        }
        stop();
        if (t != null) {
            try {
                t.join(STOP_MILLIS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    synchronized Progress progress() {
        return running == null ? new Progress(null, "", waiting.size()) : new Progress(running.name(), step, waiting.size());
    }

    synchronized boolean isBusy() {
        return worker != null;
    }

    /** The last result, also from before the router was started, or null. */
    synchronized Result result(String key) {
        return results.computeIfAbsent(key, k -> {
            final Path f = file(k);
            try {
                return new Result(Files.getLastModifiedTime(f).toInstant(), SavedReport.parse(Files.readString(f)), null);
            } catch (NoSuchFileException e) {
                return null;
            } catch (IOException | IllegalArgumentException e) {
                return new Result(Instant.now(), null, "the last report cannot be read: " + f);
            }
        });
    }

    private Path file(String key) {
        return dir.resolve(key + ".json");
    }

    private synchronized void step(String s) {
        if (!stopped) {
            step = s;
        }
    }

    private synchronized Job next() {
        // stop() has emptied the list: what is in it now was asked for since
        stopped = false;
        Thread.interrupted();
        final Job j = waiting.isEmpty() ? null : waiting.remove(waiting.keySet().iterator().next());
        running = j;
        step = "";
        if (j == null) {
            worker = null;
        }
        return j;
    }

    private void work() {
        for (Job j = next(); j != null; j = next()) {
            String failure = null;
            SavedReport report = null;
            try {
                report = run(j);
            } catch (CheckException | IOException e) {
                failure = e.getMessage();
            } catch (RuntimeException | LinkageError | OutOfMemoryError | StackOverflowError e) {
                failure = "failed, which is a bug: " + e;
            }
            synchronized (this) {
                if (!stopped) {
                    results.put(j.key(), new Result(Instant.now(), report, failure));
                }
            }
        }
    }

    private SavedReport run(Job j) throws CheckException, IOException {
        final Report r = j.site() == null ? auditNow() : scan(j.site());
        final String json = JsonReport.of(r, before(j.key()));
        synchronized (this) {
            // What was cut short is not to be taken for a report
            if (!stopped) {
                save(file(j.key()), json);
            }
        }
        return SavedReport.parse(json);
    }

    private Known before(String key) throws IOException {
        try {
            return new Known(Files.readString(file(key)), List.of());
        } catch (NoSuchFileException | IllegalArgumentException e) {
            return new Known();
        }
    }

    /* Whole or not at all */
    private void save(Path file, String report) throws IOException {
        Files.createDirectories(dir);
        final Path part = Files.createTempFile(dir, "report", ".part"); // for the owner only
        try {
            Files.writeString(part, report);
            Files.move(part, file, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(part);
        }
    }

    private Report auditNow() throws CheckException {
        step("reading the settings of the router and of the servers behind its tunnels");
        final Report r = new Report("the settings of this router");
        try {
            Audit.run(new Audit.Settings(root, List.of(), List.of(), List.of(), List.of(configDir.toString())), r);
        } catch (Audit.NoServiceException e) {
            throw new CheckException("no tunnel of this router leads to a server");
        }
        return r;
    }

    private Report scan(Site site) throws CheckException, IOException {
        step("building tunnels, which may take some minutes");
        try (Way way = ways.apply(site)) {
            synchronized (this) {
                if (stopped) {
                    throw new CheckException("stopped");
                }
                open = way;
            }
            way.open();
            final Options d = Options.defaults();
            final Scanner scanner = new Scanner(way, new Options(d.maxPages(), d.maxFiles(), d.timeoutMillis(), d.maxMinutes(),
                    List.of(), secrets), this::step);
            final Report r = new Report(site.host(), secrets);
            r.setNetwork(Network.I2P);
            step("looking for web servers");
            final List<HttpClient> webs;
            try {
                webs = scanner.findWebs(r);
            } catch (IOException e) {
                throw new CheckException("the site could not be reached: " + e.getMessage());
            }
            if (webs.isEmpty()) {
                throw new CheckException("the site has no web server at port 80 or 443");
            }
            scanner.scan(new ArrayList<>(webs), r);
            for (HttpClient http : webs) {
                if (!http.isTls()) {
                    step("checking: the tunnel");
                    TunnelCheck.check(http, r);
                }
            }
            return r;
        } finally {
            synchronized (this) {
                open = null;
            }
        }
    }
}
