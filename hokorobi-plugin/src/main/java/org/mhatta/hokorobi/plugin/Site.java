package org.mhatta.hokorobi.plugin;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.i2p.SamTransport;

import net.i2p.data.DataFormatException;
import net.i2p.data.DataHelper;
import net.i2p.data.Destination;

/**
 * A site of this router: a tunnel of its own that leads to a server.  Its key
 * is here, so that no token is needed to tell whose site it is.
 *
 * @param name        as the operator called the tunnel
 * @param key         the address without its end: 52 letters, fit for the name of a file
 * @param host        the name that the site goes by: the one that the tunnel gives the server, or the address
 * @param destination the whole public key
 * @param startsLater whether the tunnel waits for someone to start it
 */
record Site(String name, String key, String host, Destination destination, boolean startsLater) {
    /* Not those for IRC and for UDP */
    private static final Set<String> SERVERS = Set.of("server", "httpserver", "httpbidirserver");
    private static final Pattern NUMBERED = Pattern.compile("tunnel\\.(\\d+)\\.(.+)");

    String address() {
        return key + ".b32.i2p";
    }

    /**
     * Reads the settings of the router's tunnels, each time anew: they may have changed.
     *
     * @param problems takes what could not be read
     */
    static List<Site> all(Path configDir, List<String> problems) {
        final Map<String, Site> sites = new LinkedHashMap<>();
        for (Path f : files(configDir, problems)) {
            for (Map<String, String> tunnel : tunnels(f, problems)) {
                if (SERVERS.contains(tunnel.getOrDefault("type", ""))) {
                    final Site s = site(configDir, tunnel, problems);
                    // Two tunnels can share a key, one for each port
                    if (s != null) {
                        sites.putIfAbsent(s.key(), s);
                    }
                }
            }
        }
        return List.copyOf(sites.values());
    }

    private static List<Path> files(Path configDir, List<String> problems) {
        final Path dir = configDir.resolve("i2ptunnel.config.d");
        final Path old = configDir.resolve("i2ptunnel.config");
        final List<Path> files = new ArrayList<>();
        if (Files.isDirectory(dir)) {
            try (DirectoryStream<Path> d = Files.newDirectoryStream(dir, "*.config")) {
                d.forEach(files::add);
            } catch (IOException e) {
                problems.add(dir + ": cannot be read");
            }
            files.sort(null);
        } else if (Files.isRegularFile(old)) {
            files.add(old);
        }
        return files;
    }

    /* "tunnel.0.name=..."; a file for one tunnel goes without the first part */
    private static Iterable<Map<String, String>> tunnels(Path file, List<String> problems) {
        final Map<Integer, Map<String, String>> all = new TreeMap<>();
        final Properties p = new Properties();
        try {
            DataHelper.loadProps(p, file.toFile());
        } catch (IOException e) {
            problems.add(file + ": cannot be read");
        }
        for (String k : p.stringPropertyNames()) {
            final Matcher m = NUMBERED.matcher(k);
            final boolean numbered = m.matches() && m.group(1).length() < 6;
            all.computeIfAbsent(numbered ? Integer.parseInt(m.group(1)) : -1, n -> new LinkedHashMap<>())
                    .put(numbered ? m.group(2) : k, p.getProperty(k));
        }
        return all.values();
    }

    private static Site site(Path configDir, Map<String, String> tunnel, List<String> problems) {
        final String name = tunnel.getOrDefault("name", "without a name");
        final boolean later = tunnel.getOrDefault("startOnLoad", "true").equals("false");
        final Destination d;
        try {
            // Absolute, or from the router's directory; both are understood by resolve()
            final Path key = configDir.resolve(tunnel.getOrDefault("privKeyFile", ""));
            if (!Files.isRegularFile(key)) {
                if (!later) {
                    problems.add("The tunnel \"" + name + "\" has no key yet: was it ever started?");
                }
                return null; // the one that comes with every router
            }
            // Only the public part, with which the file begins
            try (InputStream in = Files.newInputStream(key)) {
                d = Destination.create(in);
            }
        } catch (IOException | DataFormatException | InvalidPathException e) {
            problems.add("The key of the tunnel \"" + name + "\" cannot be read");
            return null;
        }
        final String address = d.toBase32();
        final String b32 = address.substring(0, address.length() - ".b32.i2p".length());
        final String spoofed = tunnel.getOrDefault("spoofedHost", "").toLowerCase(Locale.ROOT);
        // "mysite.i2p" is what the tunnel comes with
        final boolean named = SamTransport.isI2p(spoofed) && !spoofed.equals("mysite.i2p") && !spoofed.endsWith(".b32.i2p");
        return new Site(name, b32, named ? spoofed : address, d, later);
    }
}
