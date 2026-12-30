package org.mhatta.hokorobi.plugin;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.ConnectException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Properties;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import net.i2p.I2PException;
import net.i2p.client.I2PClient;
import net.i2p.client.I2PSessionException;
import net.i2p.client.streaming.I2PSocket;
import net.i2p.client.streaming.I2PSocketManager;
import net.i2p.client.streaming.I2PSocketManagerFactory;
import net.i2p.client.streaming.I2PSocketOptions;

/**
 * To a site through the router that the plugin runs in, without its SAM
 * bridge, and like any visitor: through tunnels, under an address made for
 * this one check.
 */
final class RouterWay implements Way {
    /* A tunnel that has enough of us stays silent for an hour */
    private static final int MAX_UNANSWERED = 5;

    private final Site site;
    private I2PSocketManager manager;
    private boolean closed;
    private int unanswered;

    RouterWay(Site site) {
        this.site = site;
    }

    @Override
    public void open() throws IOException {
        final Properties p = new Properties();
        p.setProperty(I2PClient.PROP_SIGTYPE, "7");
        // Both kinds: a site that was not set up again for years has the old
        p.setProperty("i2cp.leaseSetEncType", "4,0");
        p.setProperty("i2cp.dontPublishLeaseSet", "true");
        p.setProperty("inbound.nickname", "Hokorobi");
        p.setProperty("outbound.nickname", "Hokorobi");
        final String hops = System.getProperty("hokorobi.test.hops"); // for networks of a few routers
        if (hops != null) {
            for (String way : new String[] { "inbound", "outbound" }) {
                p.setProperty(way + ".length", hops);
            }
        }
        try {
            final I2PSocketManager m = I2PSocketManagerFactory.createDisconnectedManager(null, null, 0, p);
            synchronized (this) {
                if (closed) {
                    m.destroySocketManager();
                    throw new IOException("stopped");
                }
                manager = m;
            }
            m.getSession().connect();
        } catch (I2PSessionException e) {
            throw new IOException("the router built no tunnels: it may have started just now, or have no network", e);
        }
    }

    @Override
    public String host() {
        return site.host();
    }

    /** False: the usual tunnel answers at every port with the same server. */
    @Override
    public boolean hasPorts() {
        return false;
    }

    @Override
    public boolean answersAtEveryPort() {
        return true;
    }

    /** The limits of the tunnel are for us as for any visitor. */
    @Override
    public boolean keepsConnections() {
        return true;
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        final I2PSocketManager m;
        synchronized (this) {
            m = closed ? null : manager;
        }
        if (m == null) {
            throw unreachable("the check was stopped", null);
        }
        if (unanswered >= MAX_UNANSWERED) {
            throw unreachable("the site no longer answers: it is down, or its tunnel's limit for one visitor was reached", null);
        }
        final I2PSocketOptions o = m.buildOptions();
        o.setPort(port);
        o.setConnectTimeout(timeoutMillis);
        unanswered++;
        try {
            final Socket s = new RouterSocket(connect(m, o, timeoutMillis), port);
            unanswered = 0;
            return s;
        } catch (ConnectException e) {
            unanswered = 0;
            throw new ConnectFailure(ConnectFailure.Kind.CLOSED, "the site takes no connections at this port", e);
        } catch (IOException | I2PException e) {
            throw unreachable("the site did not answer: it is down or has started just now, or its tunnel's limit for one visitor was reached", e);
        }
    }

    /* The streaming library minds its own timeout only when something happens: a site that is down would keep us for minutes */
    private I2PSocket connect(I2PSocketManager m, I2PSocketOptions o, int timeoutMillis) throws IOException, I2PException {
        final FutureTask<I2PSocket> task = new FutureTask<>(() -> m.connect(site.destination(), o));
        final Thread t = new Thread(task, "Hokorobi connecting");
        t.setDaemon(true);
        t.start();
        try {
            return task.get(timeoutMillis, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new SocketTimeoutException("no answer");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new InterruptedIOException("stopped");
        } catch (ExecutionException e) {
            if (e.getCause() instanceof IOException i) {
                throw i;
            }
            if (e.getCause() instanceof I2PException i) {
                throw i;
            }
            throw new IOException(e.getCause());
        } finally {
            task.cancel(true); // it ends at once when interrupted
        }
    }

    private static ConnectFailure unreachable(String why, Exception e) {
        return new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, why, e);
    }

    @Override
    public void close() {
        final I2PSocketManager m;
        synchronized (this) {
            closed = true;
            m = manager;
            manager = null;
        }
        if (m != null) {
            m.destroySocketManager();
        }
    }
}
