package org.mhatta.hokorobi.check;

import java.io.IOException;
import java.net.Socket;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import javax.net.ssl.SSLSocket;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Transport;
import org.mhatta.hokorobi.http.Tls;
import org.mhatta.hokorobi.http.Watchdog;

/** The names in the certificate of a TLS port. */
public final class Certificate {
    private Certificate() {}

    @SuppressWarnings("try") // the watchdog only has to be there
    public static void check(Context c, int port) {
        final X509Certificate cert;
        final int timeout = c.options().timeoutMillis();
        try (Socket raw = c.transport().connect(port, Transport.Channel.WEB, timeout); Watchdog ignored = new Watchdog(raw, timeout);
                SSLSocket s = Tls.wrap(raw, c.transport().host(), port, timeout)) {
            cert = (X509Certificate) s.getSession().getPeerCertificates()[0];
        } catch (IOException e) {
            c.report().failed("the certificate at port " + port + ": " + e.getMessage());
            return;
        }
        final String where = "port " + port;
        final Set<String> other = new LinkedHashSet<>();
        for (String n : names(cert)) {
            final String host = n.startsWith("*.") ? n.substring(2) : n;
            if (!c.site().isOwnHost(host) && Site.isClearnetHost(host)) {
                other.add(n);
            }
        }
        if (!other.isEmpty()) {
            c.report().add(new Finding("tls.certificate-names", Severity.HIGH, "The certificate names clearnet hosts", where,
                    String.join(", ", other),
                    "Unless the onion service is meant to be known as that site's, give it a certificate of its own."
                            + "  Certificates are indexed: a search for these names finds the server."));
        }
        final String subject = cert.getSubjectX500Principal().getName();
        Secrets.own(c, subject + "\n" + cert.getIssuerX500Principal().getName(), where, "in the certificate");
    }

    private static Set<String> names(X509Certificate cert) {
        final Set<String> names = new LinkedHashSet<>();
        try {
            final Collection<List<?>> alt = cert.getSubjectAlternativeNames();
            if (alt != null) {
                for (List<?> a : alt) {
                    if (a.get(0).equals(2) || a.get(0).equals(7)) { // a DNS name, an IP address
                        names.add(String.valueOf(a.get(1)));
                    }
                }
            }
        } catch (CertificateParsingException e) {
            // the subject is left
        }
        for (String part : cert.getSubjectX500Principal().getName().split(",")) {
            if (part.startsWith("CN=") && part.matches("CN=[A-Za-z0-9*.-]+\\.[A-Za-z0-9-]+")) {
                names.add(part.substring(3));
            }
        }
        return names;
    }
}
