package org.mhatta.hokorobi.tor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.Severity;

public class ArgumentsTest {
    static final String ONION = "a".repeat(56) + ".onion";
    private static final Path DIR = Path.of("d");

    private static void refused(String... args) {
        try {
            Arguments.parse(args, DIR);
            fail(List.of(args).toString());
        } catch (Arguments.UsageException e) {
            // as it should be
        }
    }

    @Test
    public void takesOnionsAndThisMachineOnly() throws Exception {
        assertEquals(ONION, Arguments.parse(new String[] {"scan", ONION.toUpperCase()}, DIR).onion);
        assertEquals(ONION, Arguments.parse(new String[] {"scan", "http://" + ONION + "/"}, DIR).onion);
        assertEquals("www." + ONION, Arguments.parse(new String[] {"token", "www." + ONION}, DIR).onion);
        final Arguments local = Arguments.parse(new String[] {"scan", "--host", "X.onion", "http://127.0.0.1:8080"}, DIR);
        assertNull(local.onion);
        assertEquals(8080, local.local.getPort());
        assertEquals("x.onion", local.hostHeader);

        refused("scan");
        refused("scan", "http://192.168.0.1/");
        refused("scan", "example.com");
        refused("scan", "http://127.0.0.1.example.com/");
        refused("scan", "http://127.0.0.1:99999/");
        refused("scan", "maschqwtr4lqt2pj.onion");
        refused("scan", ONION, ONION);
        refused("scan", "--host", "x", ONION);
        refused("token", "http://127.0.0.1/");
        refused("attack", ONION);
    }

    @Test
    public void helpAndVersionNeedNoAddress() throws Exception {
        assertEquals(Arguments.Command.HELP, Arguments.parse(new String[0], DIR).command);
        assertEquals(Arguments.Command.HELP, Arguments.parse(new String[] {"scan", "--help"}, DIR).command);
        assertEquals(Arguments.Command.VERSION, Arguments.parse(new String[] {"--version"}, DIR).command);
    }

    @Test
    public void readsOptions() throws Exception {
        final Path secrets = Files.createTempFile("hokorobi", "");
        final Path auth = Files.createTempFile("hokorobi", "");
        try {
            Files.writeString(secrets, "192.0.2.1\n\n  mail.example.com \n");
            Files.writeString(auth, "b".repeat(56) + ":descriptor:x25519:" + "C".repeat(52) + "\n"
                    + "a".repeat(56) + ":descriptor:x25519:" + "D".repeat(52) + "\n");
            final Arguments a = Arguments.parse(new String[] {"scan", "--ports", "22,80", "--fail-on", "low", "--format", "json",
                "--timeout", "5", "--secrets-file", secrets.toString(), "--client-auth-file", auth.toString(), ONION}, DIR);
            assertEquals(List.of(22, 80), a.options.ports());
            assertEquals(List.of("192.0.2.1", "mail.example.com"), a.options.secrets());
            assertEquals(5000, a.options.timeoutMillis());
            assertEquals(Severity.LOW, a.failOn);
            assertEquals(false, a.withoutToken);
            assertEquals(true, Arguments.parse(new String[] {"scan", "--without-token", ONION}, DIR).withoutToken);
            assertEquals("D".repeat(52), a.clientAuthKey);
            assertEquals(List.of(), Arguments.parse(new String[] {"scan", "--ports", "none", ONION}, DIR).options.ports());
            refused("scan", "--client-auth-file", secrets.toString(), ONION);
            refused("scan", "--ports", "0", ONION);
            refused("scan", "--fail-on", "never", ONION);
            refused("scan", ONION, "--timeout");
            Files.writeString(secrets, "abc\n");
            refused("scan", "--secrets-file", secrets.toString(), ONION);
        } finally {
            Files.delete(secrets);
            Files.delete(auth);
        }
    }
}
