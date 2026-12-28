package org.mhatta.hokorobi.check;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.check.Metadata.Item;

/**
 * The Exif data of a JPEG, PNG or WebP file, as far as it tells of a person, a
 * place or a device.  The file may be cut or malformed: what can be read is.
 */
final class Exif {
    private record Tag(Severity severity, String what, boolean showValue) {}

    private static final int GPS_IFD = 0x8825;
    private static final int EXIF_IFD = 0x8769;
    private static final Map<Integer, Tag> TAGS = Map.of(
            0x010F, new Tag(Severity.LOW, "the maker of the camera", true),
            0x0110, new Tag(Severity.LOW, "the model of the camera", true),
            0x0131, new Tag(Severity.LOW, "the program that wrote it", true),
            0x013B, new Tag(Severity.HIGH, "the name of its author", false),
            0x013C, new Tag(Severity.HIGH, "the name of the computer it was made on", false),
            0x8298, new Tag(Severity.MEDIUM, "a copyright notice", false),
            0x9003, new Tag(Severity.LOW, "the time it was taken", false),
            0xA430, new Tag(Severity.HIGH, "the name of the camera's owner", false),
            0xA431, new Tag(Severity.HIGH, "the serial number of the camera", false),
            0xA435, new Tag(Severity.HIGH, "the serial number of the lens", false));
    private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    private static final byte[] EXIF = {'E', 'x', 'i', 'f', 0, 0};
    private static final int MAX_ENTRIES = 1000;

    private final List<Item> items = new ArrayList<>();
    private final Set<Integer> seen = new HashSet<>();
    private final ByteBuffer tiff;

    private Exif(ByteBuffer tiff) {
        this.tiff = tiff;
    }

    static boolean isImage(byte[] b) {
        return b.length > 12 && ((b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 || Arrays.equals(Arrays.copyOf(b, 8), PNG) || isWebp(b) || isHeif(b));
    }

    /** HEIC and AVIF, which are made as MP4 is. */
    static boolean isHeif(byte[] b) {
        return b.length > 12 && b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p'
                && Set.of("heic", "heix", "hevc", "heim", "heis", "mif1", "msf1", "avif", "avis").contains(new String(b, 8, 4, StandardCharsets.ISO_8859_1));
    }

    private static boolean isWebp(byte[] b) {
        return b.length > 12 && b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F'
                && b[8] == 'W' && b[9] == 'E' && b[10] == 'B' && b[11] == 'P';
    }

    static List<Item> read(byte[] file) {
        try {
            final ByteBuffer t = find(ByteBuffer.wrap(file));
            if (t == null) {
                return List.of();
            }
            final Exif e = new Exif(t);
            e.header();
            return e.items;
        } catch (BufferUnderflowException | IndexOutOfBoundsException | IllegalArgumentException e) {
            return List.of();
        }
    }

    private static ByteBuffer find(ByteBuffer b) {
        if (b.remaining() < 12) {
            return null;
        }
        if ((b.getShort(0) & 0xFFFF) == 0xFFD8) {
            int at = 2;
            while (at + 4 <= b.limit() && (b.get(at) & 0xFF) == 0xFF) {
                final int marker = b.get(at + 1) & 0xFF;
                final int length = b.getShort(at + 2) & 0xFFFF;
                if (marker == 0xDA || length < 2) {
                    return null;
                }
                if (marker == 0xE1 && at + 10 <= b.limit() && Arrays.equals(Arrays.copyOfRange(b.array(), at + 4, at + 10), EXIF)) {
                    return part(b, at + 10, length - 8);
                }
                at += 2 + length;
            }
            return null;
        }
        if (Arrays.equals(Arrays.copyOf(b.array(), 8), PNG)) {
            long at = 8;
            while (at + 8 <= b.limit()) {
                final long length = b.getInt((int) at) & 0xFFFFFFFFL;
                if (b.getInt((int) at + 4) == 0x65584966) { // eXIf
                    return part(b, (int) at + 8, (int) Math.min(length, Integer.MAX_VALUE));
                }
                at += 12 + length;
            }
        }
        if (isHeif(b.array())) {
            // Where it is stands in tables; its beginning is enough to know it by
            final byte[] a = b.array();
            for (int i = 12; i + 10 < a.length; i++) {
                if (a[i] == 'E' && a[i + 1] == 'x' && a[i + 2] == 'i' && a[i + 3] == 'f' && a[i + 4] == 0 && a[i + 5] == 0
                        && (a[i + 6] == 'I' && a[i + 7] == 'I' || a[i + 6] == 'M' && a[i + 7] == 'M')) {
                    return part(b, i + 6, a.length);
                }
            }
            return null;
        }
        if (isWebp(b.array())) {
            final ByteBuffer le = b.duplicate().order(ByteOrder.LITTLE_ENDIAN);
            long at = 12;
            while (at + 8 <= b.limit()) {
                final long length = le.getInt((int) at + 4) & 0xFFFFFFFFL;
                if (b.getInt((int) at) == 0x45584946) { // EXIF
                    // Some programs put the header of a JPEG segment before the data
                    final int from = (int) at + 8;
                    final int skip = from + 6 <= b.limit() && Arrays.equals(Arrays.copyOfRange(b.array(), from, from + 6), EXIF) ? 6 : 0;
                    return part(b, from + skip, (int) Math.min(length, Integer.MAX_VALUE) - skip);
                }
                at += 8 + length + (length & 1);
            }
        }
        return null;
    }

    private static ByteBuffer part(ByteBuffer b, int from, int length) {
        return b.slice(from, Math.max(0, Math.min(length, b.limit() - from)));
    }

    private void header() {
        final int order = tiff.getShort(0) & 0xFFFF;
        tiff.order(order == 0x4949 ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
        directory(tiff.getInt(4));
    }

    private void directory(int at) {
        // A file can point a directory at itself
        if (at < 8 || at + 2 > tiff.limit() || !seen.add(at)) {
            return;
        }
        final int n = Math.min(tiff.getShort(at) & 0xFFFF, MAX_ENTRIES);
        for (int i = 0; i < n; i++) {
            final int e = at + 2 + 12 * i;
            if (e + 12 > tiff.limit()) {
                return;
            }
            final int tag = tiff.getShort(e) & 0xFFFF;
            if (tag == EXIF_IFD) {
                directory(tiff.getInt(e + 8));
            } else if (tag == GPS_IFD) {
                gps(tiff.getInt(e + 8));
            } else if (TAGS.containsKey(tag)) {
                final Tag t = TAGS.get(tag);
                final String v = ascii(e);
                if (!v.isBlank()) {
                    items.add(new Item(t.severity(), t.what(), t.showValue() ? v : ""));
                }
            }
        }
    }

    /* The directory alone is not a position: some cameras write an empty one */
    private void gps(int at) {
        if (at < 8 || at + 2 > tiff.limit()) {
            return;
        }
        final int n = Math.min(tiff.getShort(at) & 0xFFFF, MAX_ENTRIES);
        for (int i = 0; i < n && at + 14 + 12 * i <= tiff.limit(); i++) {
            if ((tiff.getShort(at + 2 + 12 * i) & 0xFFFF) == 2) {
                items.add(new Item(Severity.HIGH, "the position where it was taken (GPS)", ""));
                return;
            }
        }
    }

    private String ascii(int e) {
        final int type = tiff.getShort(e + 2) & 0xFFFF;
        final int count = tiff.getInt(e + 4);
        if (type != 2 || count <= 0) {
            return "";
        }
        final int from = count <= 4 ? e + 8 : tiff.getInt(e + 8);
        if (from < 0 || from >= tiff.limit()) {
            return "";
        }
        final byte[] b = new byte[Math.min(Math.min(count, 1000), tiff.limit() - from)];
        tiff.get(from, b);
        final String s = new String(b, StandardCharsets.UTF_8);
        final int nul = s.indexOf('\0');
        return (nul < 0 ? s : s.substring(0, nul)).strip();
    }
}
