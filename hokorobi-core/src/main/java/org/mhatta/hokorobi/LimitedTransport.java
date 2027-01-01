package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.TimeUnit;

/**
 * A transport that stops when the scan has taken too long, and that asks a
 * second time where there was no answer: over Tor or I2P, one connection of a hundred
 * may fail for no fault of the service.
 */
final class LimitedTransport implements Transport {

    /** The scan's time is up.  Unchecked: no check should take it for the failure of one request. */
    static final class TimeUp extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private final Transport transport;
    private final long deadline;
    /* Few: a service that is down should not take twice the time */
    private int repeats = 5;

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
    public boolean answersAtEveryPort() {
        return transport.answersAtEveryPort();
    }

    @Override
    public boolean keepsConnections() {
        return transport.keepsConnections();
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        try {
            return connectOnce(port, channel, timeoutMillis);
        } catch (ConnectFailure e) {
            if (e.kind() != ConnectFailure.Kind.UNREACHABLE || repeats <= 0) {
                throw e;
            }
            repeats--;
            return connectOnce(port, channel, timeoutMillis);
        }
    }

    private Socket connectOnce(int port, Channel channel, int timeoutMillis) throws IOException {
        return transport.connect(port, channel, (int) timeLeft(timeoutMillis));
    }

    /** @throws TimeUp if there is none */
    @Override
    public long timeLeft(long millis) {
        final long left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (left <= 0) {
            throw new TimeUp();
        }
        return Math.min(left, millis);
    }
}
