package org.mhatta.hokorobi;

import java.util.List;

/**
 * What a scan may do.
 *
 * @param maxPages      pages to read at most
 * @param maxImages     images to read at most
 * @param timeoutMillis for each connection, and again for each answer
 * @param ports         the ports to try, besides the web
 * @param secrets       strings that must not appear anywhere: the server's address, a name
 */
public record Options(int maxPages, int maxImages, int timeoutMillis, List<Integer> ports, List<String> secrets) {
    public static final List<Integer> DEFAULT_PORTS =
            List.of(21, 22, 25, 3306, 5432, 5900, 6379, 7657, 8080, 9051, 27017);

    public Options {
        ports = List.copyOf(ports);
        secrets = List.copyOf(secrets);
    }

    public static Options defaults() {
        return new Options(40, 20, 60_000, DEFAULT_PORTS, List.of());
    }
}
