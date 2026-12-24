package org.mhatta.hokorobi.check;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.check.Metadata.Item;

/** XMP, the metadata that Adobe's programs and many others write, as XML inside a file. */
final class Xmp {
    private static final String START = "<x:xmpmeta";
    private static final String END = "</x:xmpmeta>";
    private static final int MAX = 256 * 1024;

    private record Field(Severity severity, String what, Pattern pattern) {}

    /* As an attribute or as an element, and not empty */
    private static Pattern field(String names) {
        return Pattern.compile("\\b(?:" + names + ")(?:=[\"'](?=[^\"'])|>\\s{0,20}(?:<rdf:(?:Seq|Bag|Alt)[^>]{0,200}>\\s{0,20}<rdf:li[^>]{0,200}>\\s{0,20})?(?=[^<\\s]))"
                + "([^\"'<]{1,1000})");
    }

    private static final List<Field> FIELDS = List.of(
            new Field(Severity.HIGH, "the name of its author", field("dc:creator|tiff:Artist|photoshop:AuthorsPosition")),
            new Field(Severity.HIGH, "the position where it was taken (GPS)", field("exif:GPSLatitude")),
            new Field(Severity.HIGH, "the serial number of the camera", field("aux:SerialNumber|exifEX:BodySerialNumber")),
            new Field(Severity.HIGH, "the name of the camera's owner", field("aux:OwnerName|exifEX:CameraOwnerName")));
    private static final Pattern TOOL = field("xmp:CreatorTool");

    private Xmp() {}

    static List<Item> read(byte[] file) {
        return read(Text.latin1(file));
    }

    static List<Item> read(String s) {
        final List<Item> items = new ArrayList<>();
        final int from = s.indexOf(START);
        if (from < 0) {
            return items;
        }
        final int end = s.indexOf(END, from);
        final String x = s.substring(from, Math.min(end < 0 ? s.length() : end, from + MAX));
        for (Field f : FIELDS) {
            if (f.pattern().matcher(x).find()) {
                items.add(new Item(f.severity(), f.what(), ""));
            }
        }
        final Matcher m = TOOL.matcher(x);
        if (m.find()) {
            items.add(new Item(Severity.LOW, "the program that wrote it", m.group(1)));
        }
        return items;
    }
}
