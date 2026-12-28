package org.mhatta.hokorobi.check;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Random;

import org.junit.Test;
import org.mhatta.hokorobi.HostileServer;

/** Against a server that says what OpenSSH would.  It was tried on OpenSSH itself as well. */
public class SshHostKeyTest {
    private static void packet(DataOutputStream out, byte[] payload) throws IOException {
        final int padding = 12 - (payload.length + 9) % 8;
        out.writeInt(payload.length + 1 + padding);
        out.write(padding);
        out.write(payload);
        out.write(new byte[padding]);
    }

    private static byte[] kexinit(String kex, String keys) throws IOException {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        final DataOutputStream d = new DataOutputStream(b);
        d.write(20);
        d.write(new byte[16]);
        for (String s : new String[] {kex, keys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}) {
            d.writeInt(s.length());
            d.writeBytes(s);
        }
        d.write(new byte[5]);
        return b.toByteArray();
    }

    private static String ask(HostileServer.Behaviour b) throws IOException {
        try (HostileServer s = new HostileServer(false, b); Socket c = new Socket("127.0.0.1", s.port())) {
            return SshHostKey.read(c, "ssh-ed25519", 3000);
        }
    }

    private static void refused(String why, HostileServer.Behaviour b) {
        try {
            ask(b);
            throw new AssertionError(why);
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().contains(why));
        }
    }

    @Test
    public void readsTheKeyAndNothingMore() throws Exception {
        final java.util.concurrent.atomic.AtomicReference<byte[]> sent = new java.util.concurrent.atomic.AtomicReference<>();
        final HostileServer.Behaviour good = (path, host, s) -> {
            final DataOutputStream d = new DataOutputStream(s.getOutputStream());
            d.writeBytes("a line before\r\nSSH-2.0-test\r\n");
            packet(d, kexinit("curve25519-sha256", "rsa-sha2-512,ssh-ed25519"));
            packet(d, new byte[] {2, 0, 0, 0, 0}); // to be ignored
            packet(d, new byte[] {31, 0, 0, 0, 3, 'k', 'e', 'y', 0, 0, 0, 0});
            sent.set(s.getInputStream().readAllBytes());
        };
        assertEquals("SHA256:LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM", ask(good));
        for (int i = 0; i < 100 && sent.get() == null; i++) {
            Thread.sleep(50);
        }
        assertTrue(new String(sent.get(), StandardCharsets.ISO_8859_1).startsWith("SSH-2.0-check\r\n"));
    }

    @Test
    public void otherServers() throws Exception {
        assertNull(ask((path, host, s) -> {
            final DataOutputStream d = new DataOutputStream(s.getOutputStream());
            d.writeBytes("SSH-2.0-test\r\n");
            packet(d, kexinit("curve25519-sha256", "ssh-rsa"));
            s.getInputStream().readAllBytes(); // until the client goes
        }));
        refused("no key exchange", (path, host, s) -> {
            final DataOutputStream d = new DataOutputStream(s.getOutputStream());
            d.writeBytes("SSH-2.0-test\r\n");
            packet(d, kexinit("diffie-hellman-group14-sha1", "ssh-ed25519"));
            s.getInputStream().readAllBytes(); // until the client goes
        });
        refused("does not speak SSH", (path, host, s) -> s.getOutputStream().write("220 mail ESMTP\r\n".getBytes(StandardCharsets.US_ASCII)));
        refused("malformed", (path, host, s) -> {
            s.getOutputStream().write("SSH-2.0-x\r\n\177\377\377\377xxxx".getBytes(StandardCharsets.ISO_8859_1));
            s.getInputStream().readAllBytes(); // until the client goes
        });
    }

    @Test
    public void rubbish() throws Exception {
        for (int i = 0; i < 200; i++) {
            final Random r = new Random(i);
            try {
                ask((path, host, s) -> {
                    final DataOutputStream d = new DataOutputStream(s.getOutputStream());
                    d.writeBytes("SSH-2.0-x\r\n");
                    final byte[] init = kexinit("curve25519-sha256", "ssh-ed25519");
                    for (int k = r.nextInt(4); k > 0; k--) {
                        init[1 + r.nextInt(init.length - 1)] = (byte) r.nextInt();
                    }
                    packet(d, init);
                    final byte[] reply = new byte[r.nextInt(60) + 1];
                    r.nextBytes(reply);
                    reply[0] = 31;
                    packet(d, reply);
                });
            } catch (IOException e) {
                // as it should be; nothing else may come out
            }
        }
    }
}
