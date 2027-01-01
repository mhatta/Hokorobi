package org.mhatta.hokorobi;

import java.io.IOException;
import java.net.Socket;

/**
 * The way to one target.  A transport is bound to its target: checks name a
 * port, never a host, so that nothing a page says can make Hokorobi connect
 * anywhere else.
 */
public interface Transport {

    /** Connections of different kinds must not share a circuit. */
    enum Channel {
        WEB,
        /** A service may close the circuit when asked for a port it does not have. */
        PORTS
    }

    /** The host name of the target. */
    String host();

    /** Whether a scan of ports says something about the target. */
    boolean hasPorts();

    /**
     * Whether any port may lead to the target's one server, as with most I2P
     * tunnels: that a connection opens then does not show that the port is meant.
     */
    default boolean answersAtEveryPort() {
        return false;
    }

    /** Whether to ask more than once over a connection: where new ones are costly, or counted. */
    default boolean keepsConnections() {
        return false;
    }

    /**
     * How long an answer over a connection that is there may take, of the time that the caller would
     * give it.  A scan that has to end asks here before each request: where connections are kept,
     * {@link #connect} is not called again.
     */
    default long timeLeft(long millis) {
        return millis;
    }

    /**
     * @throws ConnectFailure if the connection could not be made, and why
     */
    Socket connect(int port, Channel channel, int timeoutMillis) throws IOException;

    /** A connection that was not made. */
    final class ConnectFailure extends IOException {
        private static final long serialVersionUID = 1L;

        public enum Kind {
            /** The target has no such port. */
            CLOSED,
            /** The target has the port, and no server answers behind it. */
            SERVER_DOWN,
            /** The target could not be reached: nothing is known of the port. */
            UNREACHABLE
        }

        private final Kind kind;

        public ConnectFailure(Kind kind, String message, Throwable cause) {
            super(message, cause);
            this.kind = kind;
        }

        public Kind kind() {
            return kind;
        }
    }
}
