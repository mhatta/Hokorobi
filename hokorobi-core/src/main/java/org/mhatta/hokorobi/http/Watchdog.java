package org.mhatta.hokorobi.http;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Closes a socket when its time is up.  A read timeout starts anew with
 * each byte, so a server that sends one now and then could hold a
 * connection for ever, above all during a TLS handshake.
 */
public final class Watchdog implements AutoCloseable {
    private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(r -> {
        final Thread t = new Thread(r, "watchdog");
        t.setDaemon(true);
        return t;
    });

    private final ScheduledFuture<?> task;
    private volatile boolean fired;

    public Watchdog(Socket socket, long millis) {
        task = TIMER.schedule(() -> {
            fired = true;
            try {
                socket.close();
            } catch (IOException e) {
                // it is closed as far as it can be
            }
        }, millis, TimeUnit.MILLISECONDS);
    }

    /** Whether the time was up. */
    public boolean fired() {
        return fired;
    }

    @Override
    public void close() {
        task.cancel(false);
    }
}
