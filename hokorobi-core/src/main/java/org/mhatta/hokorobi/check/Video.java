package org.mhatta.hokorobi.check;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.check.Metadata.Item;

/**
 * What phones and programs write into MP4, QuickTime and WebM files.  As for
 * PDF, it looks for the entries wherever they are.
 */
final class Video {
    /* ISO 6709, as in "+35.6812+139.7671/": in the user data, and in Apple's metadata */
    private static final Pattern POSITION = Pattern.compile("[+-]\\d{2}(?:\\d{2}){0,2}(?:\\.\\d{1,8})?[+-]\\d{3}(?:\\d{2}){0,2}(?:\\.\\d{1,8})?(?:[+-]\\d{1,6}(?:\\.\\d{1,8})?)?(?:CRS[^/]{1,20})?/");
    private static final Pattern PROGRAM = Pattern.compile("\\u00A9(?:too|swr|enc).{4,20}?([\\x20-\\x7E]{4,100})", Pattern.DOTALL);
    private static final Pattern DEVICE = Pattern.compile("\\u00A9(?:mak|mod).{4,20}?[\\x20-\\x7E]{2,100}|com\\.apple\\.quicktime\\.(?:make|model)|com\\.android\\.(?:manufacturer|model)", Pattern.DOTALL);
    private static final Pattern AUTHOR = Pattern.compile("\\u00A9(?:ART|aut|wrt|dir).{4,20}?[^\\x00-\\x1F]{2,100}|com\\.apple\\.quicktime\\.author", Pattern.DOTALL);

    private Video() {}

    static boolean isMp4(byte[] b) {
        return b.length > 12 && b[4] == 'f' && b[5] == 't' && b[6] == 'y' && b[7] == 'p' && !Exif.isHeif(b)
                || b.length > 12 && (box(b, "moov") || box(b, "mdat") || box(b, "wide"));
    }

    private static boolean box(byte[] b, String type) {
        return b[4] == type.charAt(0) && b[5] == type.charAt(1) && b[6] == type.charAt(2) && b[7] == type.charAt(3);
    }

    static boolean isWebm(byte[] b) {
        return b.length > 12 && (b[0] & 0xFF) == 0x1A && b[1] == 0x45 && (b[2] & 0xFF) == 0xDF && (b[3] & 0xFF) == 0xA3;
    }

    /** Whether the part of an MP4 file that has the metadata is there: it is at the start or at the end. */
    static boolean hasHeader(byte[] b) {
        final String s = Text.latin1(b);
        final int at = s.indexOf("moov");
        return at >= 0 && s.indexOf("mvhd", at) > 0;
    }

    static List<Item> mp4(byte[] b) {
        final String s = Text.latin1(b);
        final List<Item> items = new ArrayList<>(Xmp.read(s));
        final int from = s.indexOf("moov");
        if (from < 0) {
            return items;
        }
        final String m = s.substring(from);
        final boolean named = m.contains("\u00A9xyz") || m.contains("location.ISO6709") || m.contains("com.android");
        if (named && POSITION.matcher(m).find() || m.contains("loci\0")) {
            items.add(new Item(Severity.HIGH, "the position where it was taken (GPS)", ""));
        }
        if (AUTHOR.matcher(m).find()) {
            items.add(new Item(Severity.HIGH, "the name of its author", ""));
        }
        if (DEVICE.matcher(m).find()) {
            items.add(new Item(Severity.LOW, "the model of the camera", ""));
        }
        final Matcher p = PROGRAM.matcher(m);
        if (p.find()) {
            items.add(new Item(Severity.LOW, "the program that wrote it", p.group(1).strip()));
        }
        // Seconds since 1904, or 0: "mvhd", a version and three flags, the time
        final int h = m.indexOf("mvhd");
        if (h > 0 && h + 16 < m.length() && !m.substring(h + 8, h + (m.charAt(h + 4) == 1 ? 16 : 12)).chars().allMatch(c -> c == 0)) {
            items.add(new Item(Severity.LOW, "the time it was made", ""));
        }
        return items.stream().distinct().toList();
    }

    /* Matroska: an identifier, a length, the value */
    static List<Item> webm(byte[] b) {
        final String s = Text.latin1(b);
        final List<Item> items = new ArrayList<>();
        final String program = value(s, "WA");
        if (!program.isEmpty()) {
            items.add(new Item(Severity.LOW, "the program that wrote it", program));
        }
        if (s.contains("\u0044\u0061\u0088")) {
            items.add(new Item(Severity.LOW, "the time it was made", ""));
        }
        if (s.matches("(?s).*\u0045\u00A3.(?:LOCATION|location|com\\.apple\\.quicktime\\.location).*") && POSITION.matcher(s).find()) {
            items.add(new Item(Severity.HIGH, "the position where it was taken (GPS)", ""));
        }
        if (s.matches("(?s).*\u0045\u00A3.(?:ARTIST|DIRECTOR|AUTHOR|COMPOSER).*")) {
            items.add(new Item(Severity.HIGH, "the name of its author", ""));
        }
        return items;
    }

    private static String value(String s, String id) {
        for (int at = s.indexOf(id); at >= 0 && at + 3 < s.length(); at = s.indexOf(id, at + 1)) {
            final int length = s.charAt(at + 2) & 0x7F;
            if (s.charAt(at + 2) > 0x80 && at + 3 + length <= s.length()) {
                final String v = s.substring(at + 3, at + 3 + length);
                if (v.matches("[\\x20-\\x7E]{4,}")) {
                    return v;
                }
            }
        }
        return "";
    }
}
