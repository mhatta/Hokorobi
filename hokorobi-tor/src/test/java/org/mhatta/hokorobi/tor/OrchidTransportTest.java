package org.mhatta.hokorobi.tor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.net.ConnectException;

import com.subgraph.orchid.OnionServiceConnectException;
import com.subgraph.orchid.OnionServiceConnectException.Stage;
import com.subgraph.orchid.OnionServiceTimeoutException;

import org.junit.Test;
import org.mhatta.hokorobi.Transport.ConnectFailure.Kind;

public class OrchidTransportTest {
    private static Kind kind(Throwable cause) {
        final ConnectException e = new ConnectException("x");
        e.initCause(cause);
        return OrchidTransport.failure(e).kind();
    }

    @Test
    public void tellsAClosedPortFromAServiceThatIsAway() {
        assertEquals(Kind.CLOSED, kind(new OnionServiceConnectException("", Stage.STREAM, 6)));
        assertEquals(Kind.SERVER_DOWN, kind(new OnionServiceConnectException("", Stage.STREAM, 1)));
        assertEquals(Kind.SERVER_DOWN, kind(new OnionServiceConnectException("", Stage.STREAM, 10)));
        assertEquals(Kind.UNREACHABLE, kind(new OnionServiceConnectException("", Stage.STREAM, 5)));
        assertEquals(Kind.UNREACHABLE, kind(new OnionServiceConnectException("", Stage.RENDEZVOUS_FAILED)));
        assertEquals(Kind.UNREACHABLE, kind(null));
    }

    @Test
    public void saysWhatTookTooLong() {
        for (OnionServiceTimeoutException.Step s : OnionServiceTimeoutException.Step.values()) {
            assertTrue(OrchidTransport.late(new OnionServiceTimeoutException(s)).startsWith("no answer in time: "));
        }
        assertEquals("no answer in time", OrchidTransport.late(null));
    }
}
