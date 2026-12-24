package org.mhatta.hokorobi;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.mhatta.hokorobi.http.HttpClient;
import org.mhatta.hokorobi.http.Response;

/**
 * Proof that whoever scans a service also runs it: a file on the site with
 * a code that only this installation of Hokorobi can make.
 */
public final class Ownership {
    public static final String PATH = "/.well-known/hokorobi.txt";

    private final byte[] secret;

    Ownership(byte[] secret) {
        this.secret = secret.clone();
    }

    /** Reads the secret of this installation, or makes it. */
    public static Ownership load(Path file) throws IOException {
        if (!Files.exists(file)) {
            Files.createDirectories(file.getParent());
            final byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            try {
                if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                    Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                } else {
                    Files.createFile(file);
                }
                Files.writeString(file, HexFormat.of().formatHex(b) + "\n", StandardOpenOption.WRITE);
            } catch (FileAlreadyExistsException e) {
                // another Hokorobi was faster
            }
        }
        try {
            final byte[] b = HexFormat.of().parseHex(Files.readString(file).strip());
            if (b.length == 32) {
                return new Ownership(b);
            }
        } catch (IllegalArgumentException e) {
            // below
        }
        throw new IOException(file + " is damaged; delete it to start anew");
    }

    /** The code for one host. */
    public String code(String host) {
        try {
            final Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            final byte[] h = mac.doFinal(("hokorobi ownership 1:" + Text.lower(host)).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(h, 0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public boolean isProven(HttpClient http, String host) throws IOException {
        final Response r = http.get(PATH, 1024);
        return r.status() == 200 && MessageDigest.isEqual(
                Text.latin1(r.body()).strip().getBytes(StandardCharsets.ISO_8859_1),
                code(host).getBytes(StandardCharsets.ISO_8859_1));
    }
}
