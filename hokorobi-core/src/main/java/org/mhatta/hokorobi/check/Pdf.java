package org.mhatta.hokorobi.check;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.InflaterInputStream;

import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.check.Metadata.Item;

/**
 * The document information of a PDF file and its XMP.  This is no PDF
 * parser: it looks for the entries wherever they are, so that earlier
 * versions which a file still holds are seen as well.
 */
final class Pdf {
    private static final int MAX_UNPACKED = 2 * 1024 * 1024;
    private static final int MAX_STREAMS = 200;

    /* (literal) or <hex>; the entry of an empty string does not count */
    private static final String VALUE = "\\s{0,20}(?:\\(((?:[^()\\\\]|\\\\.){1,300})|<([0-9A-Fa-f\\s]{2,1200})>)";
    private static final Pattern AUTHOR = Pattern.compile("/Author" + VALUE, Pattern.DOTALL);
    private static final Pattern PROGRAM = Pattern.compile("/(?:Creator|Producer)" + VALUE, Pattern.DOTALL);
    private static final Pattern ZONE = Pattern.compile("/(?:CreationDate|ModDate)\\s{0,20}\\(D:\\d{4,14}[+-](?!00'?00)\\d\\d");
    private static final Pattern OBJECTS = Pattern.compile("/ObjStm\\b[^\\n]{0,1000}?(?:\\n[^\\n]{0,1000}?){0,20}?\\bstream\\r?\\n");

    private Pdf() {}

    static boolean is(byte[] b) {
        return b.length > 8 && Text.latin1(java.util.Arrays.copyOf(b, 5)).equals("%PDF-");
    }

    static List<Item> read(byte[] file) {
        final String s = Text.latin1(file);
        final List<Item> items = new ArrayList<>(Xmp.read(s));
        final String all = s + unpacked(file, s);
        final Matcher author = AUTHOR.matcher(all);
        while (author.find()) {
            if (!string(author).isBlank()) {
                items.add(new Item(Severity.HIGH, "the name of its author", ""));
                break;
            }
        }
        if (ZONE.matcher(all).find()) {
            items.add(new Item(Severity.LOW, "the time zone it was made in", ""));
        }
        // What an encrypted file says here is not readable
        final Matcher program = PROGRAM.matcher(s.contains("/Encrypt") ? "" : all);
        for (int i = 0; i < 5 && program.find(); i++) {
            final String v = string(program);
            if (!v.isBlank()) {
                items.add(new Item(Severity.LOW, "the program that wrote it", v));
            }
        }
        return items.stream().distinct().toList();
    }

    /* Since PDF 1.5 the entries may be in a compressed stream of objects */
    private static String unpacked(byte[] file, String s) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final Matcher m = OBJECTS.matcher(s);
        final byte[] buffer = new byte[8192];
        for (int i = 0; i < MAX_STREAMS && out.size() < MAX_UNPACKED && m.find(); i++) {
            try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(file, m.end(), file.length - m.end()))) {
                for (int n = in.read(buffer); n > 0 && out.size() < MAX_UNPACKED; n = in.read(buffer)) {
                    out.write(buffer, 0, n);
                }
            } catch (IOException e) {
                // damaged, encrypted or cut: what came out is good
            }
            out.write('\n');
        }
        return Text.latin1(out.toByteArray());
    }

    private static String string(Matcher m) {
        final byte[] b;
        if (m.group(1) != null) {
            b = literal(m.group(1));
        } else {
            final String hex = m.group(2).replaceAll("\\s", "");
            b = new byte[hex.length() / 2];
            for (int i = 0; i < b.length; i++) {
                b[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
            }
        }
        final boolean wide = b.length >= 2 && b[0] == (byte) 0xFE && b[1] == (byte) 0xFF;
        return wide ? new String(b, 2, b.length - 2, StandardCharsets.UTF_16BE) : Text.latin1(b);
    }

    private static byte[] literal(String s) {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                c = s.charAt(++i);
                if (c >= '0' && c <= '7') {
                    int v = 0;
                    final int from = i;
                    while (i < s.length() && i < from + 3 && s.charAt(i) >= '0' && s.charAt(i) <= '7') {
                        v = v * 8 + s.charAt(i++) - '0';
                    }
                    i--;
                    c = (char) v;
                } else if ("nrtbf".indexOf(c) >= 0) {
                    c = ' ';
                }
            }
            b.write(c);
        }
        return b.toByteArray();
    }
}
