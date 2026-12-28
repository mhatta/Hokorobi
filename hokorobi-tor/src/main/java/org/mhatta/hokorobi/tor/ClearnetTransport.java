package org.mhatta.hokorobi.tor;

import java.io.IOException;
import java.net.Socket;
import java.util.regex.Pattern;

import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;

import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.Transport;

/**
 * One clearnet site, reached through an exit relay, which also looks up its
 * name: nobody on the way sees that the same person asks for an onion
 * service.  Its streams share no circuit with those to other sites.
 */
final class ClearnetTransport implements Transport {
    private static final Pattern NAME = Pattern.compile("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,10}[a-z][a-z0-9-]{1,62}");
    private static final Pattern NOT_PUBLIC = Pattern.compile(".*\\.(?:onion|i2p|local|localhost|localdomain|internal|lan|home|arpa|invalid|test)");

    private final TorClient tor;
    private final String host;

    ClearnetTransport(TorClient tor, String host) {
        this.tor = tor;
        this.host = Text.lower(host);
    }

    static boolean isName(String host) {
        final String h = Text.lower(host);
        return h.length() <= 253 && NAME.matcher(h).matches() && !NOT_PUBLIC.matcher(h).matches();
    }

    @Override
    public String host() {
        return host;
    }

    @Override
    public boolean hasPorts() {
        return true;
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        final StreamOptions o = StreamOptions.builder()
                .isolationKey("hokorobi-clearnet-" + host + "-" + Text.lower(channel.name()))
                .timeoutMillis(timeoutMillis)
                .build();
        try {
            return tor.getSocketFactory(o).createSocket(host, port);
        } catch (IOException e) {
            // An exit does not tell a closed port from one that it may not connect to.  Orchid has tried several
            throw new ConnectFailure(ConnectFailure.Kind.CLOSED, "port " + port + " of " + host + " could not be reached over Tor", e);
        }
    }
}
