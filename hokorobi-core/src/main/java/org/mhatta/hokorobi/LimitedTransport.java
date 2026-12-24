package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.TimeUnit;

/** A transport that stops when the scan has taken too long. */
final class LimitedTransport implements Transport {

    /** The scan's time is up.  Unchecked: no check should take it for the failure of one request. */
    static final class TimeUp extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private final Transport transport;
    private final long deadline;

    LimitedTransport(Transport transport, long millis) {
        this.transport = transport;
        this.deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
    }

    @Override
    public String host() {
        return transport.host();
    }

    @Override
    public boolean hasPorts() {
        return transport.hasPorts();
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        final long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (left <= 0) {
            throw new TimeUp();
        }
        return transport.connect(port, channel, (int) Math.min(left, timeoutMillis));
    }
}
