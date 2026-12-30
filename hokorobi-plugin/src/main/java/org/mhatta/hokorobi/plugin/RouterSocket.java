package org.mhatta.hokorobi.plugin;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;

import net.i2p.client.streaming.I2PSocket;

/** A connection over I2P in the clothes of a socket, as far as HTTP and TLS look. */
final class RouterSocket extends Socket {
    private final I2PSocket s;
    private final int port;
    private int timeout;

    RouterSocket(I2PSocket s, int port) {
        this.s = s;
        this.port = port;
        s.setReadTimeout(-1);
    }

    @Override
    public InputStream getInputStream() throws IOException {
        return s.getInputStream();
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        return s.getOutputStream();
    }

    /* 0 is "for ever" here, and "not at all" there */
    @Override
    public void setSoTimeout(int millis) {
        timeout = millis;
        s.setReadTimeout(millis == 0 ? -1 : millis);
    }

    @Override
    public int getSoTimeout() {
        return timeout;
    }

    @Override
    public void setTcpNoDelay(boolean on) {
        // there is nothing to set
    }

    @Override
    public boolean isConnected() {
        return true;
    }

    @Override
    public boolean isBound() {
        return true;
    }

    @Override
    public boolean isClosed() {
        return s.isClosed();
    }

    @Override
    public boolean isInputShutdown() {
        return s.isClosed();
    }

    @Override
    public boolean isOutputShutdown() {
        return s.isClosed();
    }

    @Override
    public void shutdownInput() {
        // close() does it
    }

    @Override
    public void shutdownOutput() {
        // close() does it
    }

    @Override
    public InetAddress getInetAddress() {
        return null;
    }

    @Override
    public int getPort() {
        return port;
    }

    @Override
    public void close() throws IOException {
        if (!s.isClosed()) {
            s.close();
        }
    }
}
