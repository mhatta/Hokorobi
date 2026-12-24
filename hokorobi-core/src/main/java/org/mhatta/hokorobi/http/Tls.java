package org.mhatta.hokorobi.http;

import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.List;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * TLS that accepts any certificate.  Hokorobi looks at what a server shows
 * and sends it no secret; the onion address authenticates the service.
 */
public final class Tls {
    private Tls() {}

    public static SSLSocket wrap(Socket raw, String host, int port, int timeoutMillis) throws IOException {
        try {
            final SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {new AnyCertificate()}, null);
            final SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
            final SSLParameters p = s.getSSLParameters();
            try {
                p.setServerNames(List.of(new SNIHostName(host)));
                s.setSSLParameters(p);
            } catch (IllegalArgumentException e) {
                // an address literal has no SNI
            }
            s.setSoTimeout(timeoutMillis);
            s.startHandshake();
            return s;
        } catch (GeneralSecurityException e) {
            raw.close();
            throw new IOException("TLS is not available", e);
        } catch (IOException e) {
            raw.close();
            throw e;
        }
    }

    /* Extended: with the plain interface, JSSE adds checks of its own */
    private static final class AnyCertificate extends javax.net.ssl.X509ExtendedTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, javax.net.ssl.SSLEngine engine) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, javax.net.ssl.SSLEngine engine) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
