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
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.check.Metadata.Item;

/** The properties of documents by Microsoft Office and LibreOffice, and the metadata of the images in them. */
final class Office {
    private static final int MAX_ENTRIES = 2000;
    private static final int MAX_ENTRY = 256 * 1024;
    /* What is not looked at is unpacked too: no document should make that go on for ever */
    private static final long MAX_UNPACKED = 64L * 1024 * 1024;

    private record Field(Severity severity, String what, boolean show, Pattern pattern) {}

    private static Field field(Severity severity, String what, boolean show, String names) {
        return new Field(severity, what, show, Pattern.compile("<(?:" + names + ")(?:\\s[^>]{0,200})?>\\s{0,20}([^<\\s][^<]{0,300})<"));
    }

    private static final List<Field> FIELDS = List.of(
            field(Severity.HIGH, "the name of its author", false, "dc:creator|meta:initial-creator"),
            field(Severity.HIGH, "the name of who changed it last", false, "cp:lastModifiedBy|meta:printed-by"),
            field(Severity.HIGH, "the name of a company", false, "Company|Manager"),
            field(Severity.LOW, "the program that wrote it", true, "Application|meta:generator"));

    /** @param complete whether the properties were found */
    record Result(List<Item> items, boolean complete) {}

    private Office() {}

    /** By the name of its first file, which stands at the start; other archives have other names there. */
    static boolean is(byte[] file) {
        if (file.length < 30 || file[0] != 'P' || file[1] != 'K' || file[2] != 3 || file[3] != 4) {
            return false;
        }
        final String s = Text.latin1(java.util.Arrays.copyOfRange(file, 30, Math.min(file.length, 60)));
        return s.startsWith("[Content_Types].xml") || s.startsWith("mimetype") || s.startsWith("_rels/") || s.startsWith("docProps/")
                || s.startsWith("word/") || s.startsWith("xl/") || s.startsWith("ppt/") || s.startsWith("customXml/");
    }

    static Result read(byte[] file) {
        final List<Item> items = new ArrayList<>();
        boolean properties = false;
        long unpacked = 0;
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(file))) {
            ZipEntry e = z.getNextEntry();
            for (int i = 0; e != null && i < MAX_ENTRIES && unpacked < MAX_UNPACKED; i++, e = z.getNextEntry()) {
                final String n = e.getName();
                final ByteArrayOutputStream b = new ByteArrayOutputStream();
                try {
                    unpacked += copy(z, b, MAX_UNPACKED - unpacked);
                } finally {
                    if (n.equals("docProps/core.xml") || n.equals("docProps/app.xml") || n.equals("meta.xml")) {
                        properties = true;
                        fields(b.toString(StandardCharsets.UTF_8), items);
                    } else if (Exif.isImage(b.toByteArray())) {
                        for (Item x : Exif.read(b.toByteArray())) {
                            items.add(new Item(x.severity(), "an image with " + x.what(), x.value()));
                        }
                    }
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            // cut, damaged or encrypted: what came out is good
        }
        return new Result(items.stream().distinct().toList(), properties);
    }

    private static void fields(String xml, List<Item> items) {
        for (Field f : FIELDS) {
            final Matcher m = f.pattern().matcher(xml);
            if (m.find()) {
                items.add(new Item(f.severity(), f.what(), f.show() ? m.group(1).strip() : ""));
            }
        }
    }

    private static long copy(InputStream in, ByteArrayOutputStream out, long max) throws IOException {
        final byte[] buffer = new byte[8192];
        long n = 0;
        for (int got = in.read(buffer); got >= 0 && n < max; got = in.read(buffer)) {
            n += got;
            if (out.size() < MAX_ENTRY) {
                out.write(buffer, 0, got);
            }
        }
        return n;
    }
}
