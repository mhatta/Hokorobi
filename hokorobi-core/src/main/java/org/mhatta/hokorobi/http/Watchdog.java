package org.mhatta.hokorobi.http;

import java.io.IOException;
import java.net.Socket;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Closes a socket when its time is up.  A read timeout starts anew with
 * each byte, so a server that sends one now and then could hold a
 * connection for ever, above all during a TLS handshake.
 */
public final class Watchdog implements AutoCloseable {
    private static final ScheduledThreadPoolExecutor TIMER = new ScheduledThreadPoolExecutor(1, r -> {
        final Thread t = new Thread(r, "Hokorobi watchdog");
        t.setDaemon(true);
        return t;
    });

    static {
        // In an I2P router, a thread that stays would keep all classes of a plugin that was stopped
        TIMER.setRemoveOnCancelPolicy(true);
        TIMER.setKeepAliveTime(5, TimeUnit.SECONDS);
        TIMER.allowCoreThreadTimeOut(true);
    }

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
