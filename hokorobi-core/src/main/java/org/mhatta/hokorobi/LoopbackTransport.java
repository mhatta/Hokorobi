package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;

/**
 * A server on this machine, reached directly: to check a site before it is
 * published.  Takes loopback addresses only.
 */
public final class LoopbackTransport implements Transport {
    private final InetAddress address;
    private final String host;

    public LoopbackTransport(String host) {
        final String h = host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
        try {
            // Literals and "localhost" only: no other name is ever looked up
            this.address = switch (h) {
                case "localhost", "127.0.0.1" -> InetAddress.getByAddress("localhost", new byte[] {127, 0, 0, 1});
                case "::1" -> InetAddress.getByName("::1");
                default -> throw new IllegalArgumentException(
                        "only 127.0.0.1, ::1 and localhost can be checked without Tor");
            };
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(e);
        }
        this.host = host;
    }

    @Override
    public String host() {
        return host;
    }

    @Override
    public boolean hasPorts() {
        return false;
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        final Socket s = new Socket(java.net.Proxy.NO_PROXY);
        try {
            s.connect(new InetSocketAddress(address, port), timeoutMillis);
            return s;
        } catch (ConnectException e) {
            s.close();
            throw new ConnectFailure(ConnectFailure.Kind.CLOSED, "connection refused", e);
        } catch (IOException e) {
            s.close();
            throw e;
        }
    }
}
