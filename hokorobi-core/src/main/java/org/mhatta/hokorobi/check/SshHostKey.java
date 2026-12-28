package org.mhatta.hokorobi.check;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

/**
 * Asks an SSH server for its host key as ssh-keyscan does: the key exchange
 * is begun, and broken off when the key is there.  No login is tried, and no
 * user name sent.
 */
public final class SshHostKey {
    /** Kinds of keys; a server shows one for each connection. */
    public static final List<String> KINDS = List.of("ssh-ed25519", "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
            "rsa-sha2-512,rsa-sha2-256,ssh-rsa");
    private static final int MAX_PACKET = 64 * 1024;
    private static final int KEXINIT = 20;
    private static final int ECDH_INIT = 30;
    private static final int ECDH_REPLY = 31;

    private SshHostKey() {}

    /**
     * The fingerprint of the key, as ssh shows it, or null if the server has none of this kind.
     *
     * @throws IOException if the other side does not speak SSH, or broke off before it named what it has
     */
    public static String read(Socket s, String kind, int timeoutMillis) throws IOException {
        s.setSoTimeout(timeoutMillis);
        final DataInputStream in = new DataInputStream(new BufferedInputStream(s.getInputStream()));
        greeting(in);
        final DataOutputStream out = new DataOutputStream(s.getOutputStream());
        out.write("SSH-2.0-check\r\n".getBytes(StandardCharsets.US_ASCII));
        final SecureRandom random = new SecureRandom();
        final ByteArrayOutputStream init = new ByteArrayOutputStream();
        init.write(KEXINIT);
        final byte[] cookie = new byte[16];
        random.nextBytes(cookie);
        init.writeBytes(cookie);
        final String ciphers = "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com";
        final String macs = "hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1";
        for (String l : List.of("curve25519-sha256,curve25519-sha256@libssh.org", kind, ciphers, ciphers, macs, macs, "none", "none", "", "")) {
            string(init, l.getBytes(StandardCharsets.US_ASCII));
        }
        init.writeBytes(new byte[5]);
        send(out, init.toByteArray(), random);

        final byte[] theirs = until(in, KEXINIT);
        if (theirs == null) {
            throw new EOFException("the SSH server broke off");
        }
        final List<String> kex = list(theirs, 0);
        final List<String> keys = list(theirs, 1);
        if (List.of(kind.split(",")).stream().noneMatch(keys::contains)) {
            return null;
        }
        if (!kex.contains("curve25519-sha256") && !kex.contains("curve25519-sha256@libssh.org")) {
            throw new IOException("the SSH server knows no key exchange that Hokorobi does");
        }
        // Any 32 bytes are a public key; the secret one is not needed
        final byte[] point = new byte[32];
        random.nextBytes(point);
        final ByteArrayOutputStream ecdh = new ByteArrayOutputStream();
        ecdh.write(ECDH_INIT);
        string(ecdh, point);
        send(out, ecdh.toByteArray(), random);
        final byte[] reply = until(in, ECDH_REPLY);
        if (reply == null || reply.length < 5) {
            throw new EOFException("the SSH server broke off");
        }
        final int length = number(reply, 1);
        if (length <= 0 || length > reply.length - 5) {
            throw new IOException("the SSH server's answer is malformed");
        }
        try {
            final MessageDigest d = MessageDigest.getInstance("SHA-256");
            d.update(reply, 5, length);
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(d.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /* Lines may come before the one that begins with "SSH-" */
    private static void greeting(DataInputStream in) throws IOException {
        final StringBuilder b = new StringBuilder();
        for (int i = 0; i < 8192; i++) {
            final int c = in.read();
            if (c < 0) {
                break;
            }
            if (c == '\n') {
                if (b.toString().startsWith("SSH-")) {
                    return;
                }
                b.setLength(0);
            } else {
                b.append((char) c);
            }
        }
        throw new IOException("the server does not speak SSH");
    }

    private static void string(ByteArrayOutputStream out, byte[] b) {
        out.write(b.length >> 24);
        out.write(b.length >> 16);
        out.write(b.length >> 8);
        out.write(b.length);
        out.writeBytes(b);
    }

    private static int number(byte[] b, int at) {
        return (b[at] & 0xFF) << 24 | (b[at + 1] & 0xFF) << 16 | (b[at + 2] & 0xFF) << 8 | b[at + 3] & 0xFF;
    }

    private static void send(DataOutputStream out, byte[] payload, SecureRandom random) throws IOException {
        int padding = 8 - (payload.length + 5) % 8;
        padding += padding < 4 ? 8 : 0;
        final byte[] p = new byte[padding];
        random.nextBytes(p);
        out.writeInt(payload.length + 1 + padding);
        out.write(padding);
        out.write(payload);
        out.write(p);
        out.flush();
    }

    /* The next message of this kind, past those that may come between; null if the server is gone */
    private static byte[] until(DataInputStream in, int type) throws IOException {
        for (int i = 0; i < 20; i++) {
            final int length;
            try {
                length = in.readInt();
            } catch (EOFException e) {
                return null;
            }
            if (length < 2 || length > MAX_PACKET) {
                throw new IOException("the SSH server's answer is malformed");
            }
            final byte[] b = new byte[length];
            try {
                in.readFully(b);
            } catch (EOFException e) {
                return null;
            }
            final int payload = length - 1 - (b[0] & 0xFF);
            if (payload < 1) {
                return null;
            }
            if (b[1] == type) {
                return java.util.Arrays.copyOfRange(b, 1, 1 + payload);
            }
            if (b[1] == 1) {
                return null; // SSH_MSG_DISCONNECT
            }
        }
        return null;
    }

    private static List<String> list(byte[] init, int index) throws IOException {
        int at = 17;
        for (int i = 0; at + 4 <= init.length; i++) {
            final int length = number(init, at);
            if (length < 0 || length > init.length - at - 4) {
                break;
            }
            if (i == index) {
                return List.of(new String(init, at + 4, length, StandardCharsets.US_ASCII).split(","));
            }
            at += 4 + length;
        }
        throw new IOException("the SSH server's answer is malformed");
    }
}
