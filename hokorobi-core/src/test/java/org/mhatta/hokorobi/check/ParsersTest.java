package org.mhatta.hokorobi.check;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;
import java.util.zip.DeflaterOutputStream;

import org.junit.Test;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.TestSite;
import org.mhatta.hokorobi.Text;

public class ParsersTest {
    @Test
    public void readsExif() {
        for (byte[] f : new byte[][] {TestSite.jpeg(), TestSite.png(), TestSite.webp()}) {
            assertEquals("[Item[severity=LOW, what=the model of the camera, value=CAM 900],"
                    + " Item[severity=HIGH, what=the serial number of the camera, value=],"
                    + " Item[severity=HIGH, what=the position where it was taken (GPS), value=]]", Exif.read(f).toString());
        }
    }

    @Test(timeout = 20_000)
    public void brokenImagesDoNoHarm() {
        final Random random = new Random(1);
        for (byte[] f : new byte[][] {TestSite.jpeg(), TestSite.png(), TestSite.webp()}) {
            for (int n = 0; n <= f.length; n++) {
                Exif.read(Arrays.copyOf(f, n));
            }
            for (int i = 0; i < 100_000; i++) {
                final byte[] g = f.clone();
                for (int k = 0; k < 3; k++) {
                    g[random.nextInt(g.length)] = (byte) random.nextInt();
                }
                Exif.read(g);
            }
        }
    }

    @Test
    public void readsDocuments() throws Exception {
        final String expected = "[Item[severity=HIGH, what=the name of its author, value=],"
                + " Item[severity=LOW, what=the time zone it was made in, value=],"
                + " Item[severity=LOW, what=the program that wrote it, value=LibreOffice 7.4]]";
        assertEquals(expected, Pdf.read(TestSite.pdf()).toString());
        // In a compressed stream of objects, as from PDF 1.5 on
        final ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.writeBytes("%PDF-1.5\n5 0 obj\n<</Type /ObjStm\n/N 3 /First 9\n/Filter /FlateDecode>>\nstream\r\n".getBytes(StandardCharsets.US_ASCII));
        try (DeflaterOutputStream d = new DeflaterOutputStream(b)) {
            d.write(TestSite.pdf());
        }
        assertEquals(expected, Pdf.read(b.toByteArray()).toString());
        assertEquals("[]", Pdf.read("%PDF-1.4\n<</Author () /Producer( ) /CreationDate (D:20260102030405+00'00')>>".getBytes(StandardCharsets.US_ASCII)).toString());
        final Random random = new Random(1);
        for (int i = 0; i < 20_000; i++) {
            final byte[] g = b.toByteArray();
            g[random.nextInt(g.length)] = (byte) random.nextInt();
            Pdf.read(Arrays.copyOf(g, g.length - random.nextInt(3)));
        }
    }

    @Test(timeout = 20_000)
    public void hostileDocumentsDoNoHarm() {
        for (String s : new String[] {"/ObjStm ", "/ObjStm\n", "/Author(", "/Author (\\", "<x:xmpmeta dc:creator>", "/ObjStm stream\n", "::", "a:"}) {
            final byte[] f = ("%PDF-1.5\n" + s.repeat(2_000_000 / s.length())).getBytes(StandardCharsets.US_ASCII);
            Pdf.read(f);
            org.mhatta.hokorobi.Hosts.IPV6_IN_TEXT.matcher(Text.latin1(f)).results().count();
        }
    }

    @Test
    public void readsXmp() {
        assertEquals("[Item[severity=HIGH, what=the name of its author, value=],"
                + " Item[severity=HIGH, what=the position where it was taken (GPS), value=],"
                + " Item[severity=LOW, what=the program that wrote it, value=GIMP 2.10]]",
                Xmp.read("\0<x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf:Description exif:GPSLatitude=\"35,41N\" xmp:CreatorTool='GIMP 2.10'>"
                        + "<dc:creator> <rdf:Seq>\n<rdf:li>Taro</rdf:li></rdf:Seq></dc:creator></x:xmpmeta>\0").toString());
        assertEquals("[]", Xmp.read("<x:xmpmeta><rdf:Description tiff:Artist=\"\"><dc:creator><rdf:Seq/></dc:creator></x:xmpmeta>").toString());
        assertEquals("[]", Xmp.read("<dc:creator>A page about XMP</dc:creator>").toString());
    }

    @Test
    public void knowsKindsOfIpv6Addresses() {
        assertEquals(Addresses.Kind.PUBLIC, Addresses.kind6(Hosts.ipv6("2A01:4f8::1")));
        assertEquals(Addresses.Kind.PRIVATE, Addresses.kind6(Hosts.ipv6("fd12:3456::1")));
        assertEquals(Addresses.Kind.PRIVATE, Addresses.kind6(Hosts.ipv6("fe80::1")));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind6(Hosts.ipv6("2001:db8::1")));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind6(Hosts.ipv6("::1")));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind6(Hosts.ipv6("::")));
        for (String s : new String[] {"12:34:56", "1:2:3:4:5:6:7:8:9", "a::b::c", "example", "", ":", "12345::", "1.2.3.4"}) {
            assertEquals(s, null, Hosts.ipv6(s));
        }
    }

    @Test
    public void checksTheChecksumOfAKey() {
        assertTrue(Secrets.isWif(TestSite.WIF));
        assertFalse(Secrets.isWif(TestSite.WIF.replace("TJ", "TK")));
        // The compressed form, of the key 1
        assertTrue(Secrets.isWif("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"));
        // From the test of OnionScan 0.3: an uncompressed key with an L before it, which is no key
        assertFalse(Secrets.isWif("L5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF"));
    }

    @Test
    public void knowsKindsOfAddresses() {
        assertEquals(Addresses.Kind.PUBLIC, Addresses.kind(new int[] {185, 220, 101, 7}));
        assertEquals(Addresses.Kind.PRIVATE, Addresses.kind(new int[] {172, 31, 0, 1}));
        assertEquals(Addresses.Kind.PUBLIC, Addresses.kind(new int[] {172, 32, 0, 1}));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind(new int[] {127, 0, 0, 1}));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind(new int[] {203, 0, 113, 9}));
        assertEquals(Addresses.Kind.NEITHER, Addresses.kind(new int[] {1, 2, 3, 4}));
    }

    @Test
    public void textFromAServerCannotDriveTheTerminal() {
        assertEquals("a?[31mb?c d", Text.clean("a\u001b[31mb\u202ec\nd", 100));
        assertEquals("abc...", Text.clean("abcdef", 3));
    }
}
