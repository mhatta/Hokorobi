package org.mhatta.hokorobi.tor;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.regex.Pattern;

import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceTimeoutException;
import com.subgraph.orchid.RelayCell;
import com.subgraph.orchid.StreamOptions;
import com.subgraph.orchid.TorClient;

import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.Transport;

/** One onion service, reached through Orchid. */
public final class OrchidTransport implements Transport {
    private static final Pattern ONION = Pattern.compile("(?:[a-z0-9-]{1,63}\\.){0,5}[a-z2-7]{56}\\.onion");

    private final TorClient tor;
    private final String host;

    public OrchidTransport(TorClient tor, String host) {
        if (!isOnion(host)) {
            throw new IllegalArgumentException("not a version 3 onion address");
        }
        this.tor = tor;
        this.host = Text.lower(host);
    }

    /** The address of the service without a subdomain, which means nothing to Tor and is for the web server. */
    static String service(String host) {
        return host.substring(host.length() - 62);
    }

    public static boolean isOnion(String host) {
        return ONION.matcher(Text.lower(host)).matches();
    }

    @Override
    public String host() {
        return host;
    }

    @Override
    public boolean hasPorts() {
        return true;
    }

    @Override
    public Socket connect(int port, Channel channel, int timeoutMillis) throws IOException {
        final StreamOptions o = StreamOptions.builder()
                .isolationKey("hokorobi-" + Text.lower(channel.name()))
                .timeoutMillis(timeoutMillis)
                .build();
        try {
            return tor.getSocketFactory(o).createSocket(host, port);
        } catch (SocketTimeoutException e) {
            throw new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, late(e.getCause()), e);
        } catch (ConnectException e) {
            throw failure(e);
        }
    }

    /** What to say when the time was up. */
    static String late(Throwable e) {
        return "no answer in time" + (e instanceof OnionServiceTimeoutException t ? ": " + explain(t.getStep()) : "");
    }

    private static String explain(OnionServiceTimeoutException.Step step) {
        return switch (step) {
            case DESCRIPTOR -> "the directories were asked for the service's descriptor";
            case RENDEZVOUS_POINT -> "Tor was still making a circuit, which says nothing about the service";
            case INTRODUCTION -> "the service's introduction points were tried";
            case PROOF_OF_WORK -> "the puzzle that the service asks for was still being solved";
            case RENDEZVOUS -> "the service was told, and did not come to the rendezvous point";
            case STREAM -> "the service was reached, and the server behind it did not answer";
        };
    }

    static ConnectFailure failure(ConnectException e) {
        if (e.getCause() instanceof OnionServiceConnectException o) {
            if (o.getStage() == OnionServiceConnectException.Stage.STREAM) {
                switch (o.getEndReason()) {
                    case RelayCell.REASON_DONE:
                        return new ConnectFailure(ConnectFailure.Kind.CLOSED, "the service has no such port", e);
                    /*
                     * Usually MISC, but tor makes the reason from an errno that
                     * may be stale: 0.4.9.11 answered INTERNAL now and then for
                     * the same refused connection.
                     */
                    case RelayCell.REASON_MISC:
                    case RelayCell.REASON_CONNECTREFUSED:
                    case RelayCell.REASON_CONNRESET:
                    case RelayCell.REASON_INTERNAL:
                    case RelayCell.REASON_NOROUTE:
                    case RelayCell.REASON_TIMEOUT:
                        return new ConnectFailure(ConnectFailure.Kind.SERVER_DOWN, "no server behind the port", e);
                    default:
                        return new ConnectFailure(ConnectFailure.Kind.UNREACHABLE,
                                "the stream ended (reason " + o.getEndReason() + ")", e);
                }
            }
            return new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, explain(o.getStage()), e);
        }
        return new ConnectFailure(ConnectFailure.Kind.UNREACHABLE, "could not connect", e);
    }

    static String explain(OnionServiceConnectException.Stage stage) {
        return switch (stage) {
            case ADDRESS -> "the onion address is not valid: its checksum is wrong";
            case NO_CONSENSUS -> "Tor is not ready";
            case DESCRIPTOR_UNREACHABLE -> "no directory that holds the service's descriptor could be reached";
            case DESCRIPTOR_NOT_FOUND -> "the service has published no descriptor: it is not running, or was started just now";
            case DESCRIPTOR_INVALID -> "the service's descriptor is not valid";
            case CLIENT_AUTHORIZATION_REQUIRED -> "the service uses client authorization: give its key with --client-auth-file";
            case CLIENT_AUTHORIZATION_FAILED -> "the service uses client authorization, and the key given is not one of its clients'";
            case NO_INTRODUCTION_POINTS -> "the service's descriptor lists no introduction point that can be used";
            case INTRODUCTION_FAILED -> "no introduction point of the service could be reached";
            case RENDEZVOUS_FAILED -> "the service did not come to the rendezvous point";
            case STREAM -> "the service ended the stream";
        };
    }
}
