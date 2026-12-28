package org.mhatta.hokorobi.check;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.Test;
import org.mhatta.hokorobi.TestSite;

/** The videos were made by ffmpeg, the key by GnuPG. */
public class FilesTest {
    private static byte[] file(String name) throws IOException {
        try (InputStream in = FilesTest.class.getResourceAsStream(name)) {
            return in.readAllBytes();
        }
    }

    private static String what(List<Metadata.Item> l) {
        return l.stream().map(Metadata.Item::what).sorted().collect(Collectors.joining(", "));
    }

    @Test
    public void videos() throws IOException {
        assertTrue(Video.isMp4(file("position.mp4")) && Video.hasHeader(file("position.mp4")));
        assertEquals("the position where it was taken (GPS), the program that wrote it, the time it was made", what(Video.mp4(file("position.mp4"))));
        assertTrue(what(Video.mp4(file("tags.mp4"))), what(Video.mp4(file("tags.mp4"))).contains("GPS"));
        assertEquals("", what(Video.mp4(file("clean.mp4"))));
        // The value, not the names of the boxes around it, nor what stands in the next one
        final String box = "\0\0\0\34\u00A9too\0\0\0\24data\0\0\0\1\0\0\0\0Lavf\0\0\0\55\u00A9nam\0\0\0\45data\0\0\0\1\0\0\0\0Hanako Yamada at home";
        assertEquals("[Lavf]", values("moov" + box));
        assertEquals("[]", values("moov" + box.replace("Lavf", "\0\0\0\0")));
        assertEquals("[Lavf]", values("moov\0\0\0\20\u00A9swr\0\4\25\u00C7Lavf"));
        assertTrue(values(new String(file("position.mp4"), StandardCharsets.ISO_8859_1)).startsWith("[Lavf6"));
        assertTrue(Video.isWebm(file("tags.webm")));
        assertEquals("the name of its author, the position where it was taken (GPS), the program that wrote it, the time it was made",
                what(Video.webm(file("tags.webm"))));
        assertFalse(what(Video.webm(file("stripped.webm"))).contains("GPS"));
        assertFalse(what(Video.webm(file("stripped.webm"))).contains("time"));
        // Cut anywhere, it must not fail
        for (String n : List.of("tags.mp4", "tags.webm")) {
            final byte[] b = file(n);
            for (int i = 0; i < b.length; i += 7) {
                Video.mp4(Arrays.copyOf(b, i));
                Video.webm(Arrays.copyOf(b, i));
            }
        }
    }

    private static String values(String mp4) {
        return Video.mp4(mp4.getBytes(StandardCharsets.ISO_8859_1)).stream().map(Metadata.Item::value).filter(v -> !v.isEmpty()).toList().toString();
    }

    static byte[] docx(String core, byte[] image) throws IOException {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(b)) {
            for (String[] e : new String[][] {{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<w/>"}, {"docProps/core.xml", core},
                {"docProps/app.xml", "<Properties><Application>Microsoft Office Word</Application><Company></Company></Properties>"}}) {
                z.putNextEntry(new ZipEntry(e[0]));
                z.write(e[1].getBytes(StandardCharsets.UTF_8));
            }
            z.putNextEntry(new ZipEntry("word/media/image1.jpg"));
            z.write(image);
        }
        return b.toByteArray();
    }

    @Test
    public void officeDocuments() throws IOException {
        final byte[] named = docx("<cp:coreProperties><dc:creator>山田</dc:creator><cp:lastModifiedBy>Hanako</cp:lastModifiedBy></cp:coreProperties>", TestSite.jpeg());
        assertTrue(Office.is(named));
        assertEquals("an image with the model of the camera, an image with the position where it was taken (GPS), an image with the serial number of the camera,"
                + " the name of its author, the name of who changed it last, the program that wrote it", what(Office.read(named).items()));
        final byte[] clean = docx("<cp:coreProperties><dc:creator></dc:creator><cp:lastModifiedBy/></cp:coreProperties>", new byte[0]);
        assertEquals("the program that wrote it", what(Office.read(clean).items()));
        assertFalse(Office.read(Arrays.copyOf(named, 100)).complete());
        for (int i = 30; i < named.length; i += 5) {
            Office.read(Arrays.copyOf(named, i));
        }
    }

    @Test
    public void heif() {
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes("\0\0\0\30ftypheic\0\0\0\0mif1heic".getBytes(StandardCharsets.ISO_8859_1));
        b.writeBytes("....Exif\0\0".getBytes(StandardCharsets.ISO_8859_1));
        b.writeBytes(TestSite.exif());
        assertTrue(Exif.isImage(b.toByteArray()) && !Video.isMp4(b.toByteArray()));
        assertTrue(what(Exif.read(b.toByteArray())).contains("GPS"));
    }

    @Test
    public void pgpKeys() throws IOException {
        final String s = new String(file("key.asc"), StandardCharsets.US_ASCII);
        final String armored = s.substring(s.indexOf("-----\n") + 6, s.indexOf("-----END"));
        final Contacts.Key k = Contacts.key(armored);
        assertEquals("8696680838b1fdd98613010fa1144ac56a95ddb8", k.fingerprint());
        assertEquals("[mail.example.net]", k.domains().toString());
        assertNull(Contacts.key("Version: x\n\nbm8ga2V5"));
        assertNull(Contacts.key("%%%"));
    }

    @Test
    public void paymentAddresses() {
        // The first block's, and those of BIP 173 and BIP 350
        assertTrue(Contacts.isBase58Check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assertTrue(Contacts.isBase58Check("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));
        assertFalse(Contacts.isBase58Check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));
        assertTrue(Contacts.isBech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assertTrue(Contacts.isBech32("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
        assertFalse(Contacts.isBech32("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
    }

    @Test
    public void namesInPaths() {
        for (String s : List.of("in /home/hanako/site/x.js", "\"/Users/hanako/dev/a.ts\"", "C:\\Users\\hanako\\a", "\"C:\\\\Users\\\\hanako\\\\a\"", "file:///home/hanako/a")) {
            assertTrue(s, Paths.names(s));
        }
        for (String s : List.of("https://example.org/home/hanako/x", "../home/hanako/x", "/home/user/x", "/home/runner/work/x", "at /home/", "C:\\Users\\Public\\x", "/homes/a/b")) {
            assertFalse(s, Paths.names(s));
        }
    }
}
