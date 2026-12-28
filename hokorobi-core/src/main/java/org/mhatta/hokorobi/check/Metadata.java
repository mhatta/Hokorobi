package org.mhatta.hokorobi.check;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/** What cameras and programs wrote into images and documents. */
public final class Metadata implements Check {
    /**
     * @param what  the kind of data
     * @param value what it says, or "" for what a report should not repeat
     */
    record Item(Severity severity, String what, String value) {}

    private static final int END_OF_VIDEO = 512 * 1024;
    /* Inkscape writes where it last exported the drawing to */
    private static final Pattern SVG_PATH = Pattern.compile("(?:inkscape:export-filename|sodipodi:absref|sodipodi:docbase)=\"(?:/|[A-Za-z]:|file:)[^\"]+");
    private static final Pattern SVG_AUTHOR = Pattern.compile("<dc:creator>\\s{0,100}<cc:Agent[^>]{0,200}>\\s{0,100}<dc:title>\\s{0,100}[^<\\s]");
    private static final String SVG_ADVICE = "Save it as \"Optimized SVG\", or remove the attributes of Inkscape by hand.";

    private static void video(Context c, Response r) {
        final List<Item> items = new ArrayList<>();
        if (Video.isWebm(r.body())) {
            items.addAll(Video.webm(r.body()));
        } else if (Video.hasHeader(r.body()) || !r.truncated()) {
            items.addAll(Video.mp4(r.body()));
        } else {
            // Many programs write it when all the rest is done
            Response end = null;
            try {
                final String q = r.url().getRawQuery();
                end = c.site().http().getEnd(r.url().getRawPath() + (q == null ? "" : "?" + q), END_OF_VIDEO);
            } catch (IOException e) {
                // below
            }
            if (end == null || end.status() != 206 || !Video.hasHeader(end.body())) {
                c.report().notChecked(r.url() + ": the metadata of the video, which was not in the part that was read");
                return;
            }
            items.addAll(Video.mp4(end.body()));
        }
        for (Item i : items) {
            c.find("web.video-metadata", i.severity(), "A video has " + i.what(), r.url(), i.value(),
                    "Remove the metadata before you publish a video (ffmpeg -i FILE -map_metadata -1 -c copy -fflags +bitexact NEWFILE).");
        }
    }

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            if (r.status() != 200) {
                continue;
            }
            final byte[] b = r.body();
            final boolean pdf = Pdf.is(b);
            if (pdf) {
                for (Item i : Pdf.read(b)) {
                    c.find("web.document-metadata", i.severity(), "A document has " + i.what(), r.url(), i.value(),
                            "Remove the metadata before you publish a document (for PDF: exiftool -all= FILE, then"
                                    + " qpdf --linearize FILE NEWFILE, as exiftool alone only hides it).");
                }
            } else if (Video.isMp4(b) || Video.isWebm(b)) {
                video(c, r);
            } else if (b.length > 8 && (b[0] & 0xFF) == 0xD0 && (b[1] & 0xFF) == 0xCF && b[2] == 0x11 && (b[3] & 0xFF) == 0xE0) {
                c.report().notChecked(r.url() + ": the metadata of a document in Microsoft Office's old format");
            } else if (Office.is(b)) {
                final Office.Result o = Office.read(b);
                for (Item i : o.items()) {
                    c.find("web.document-metadata", i.severity(), "A document has " + i.what(), r.url(), i.value(),
                            "Remove the metadata before you publish a document (File, Properties in the program that made it, or exiftool"
                                    + " to look; a PDF file made without them is safer).");
                }
                if (!o.complete() && r.truncated()) {
                    c.report().notChecked(r.url() + ": the document's properties, which were not in the part that was read");
                }
            } else if (r.isText() && Text.latin1(b).contains("<svg")) {
                final String s = r.text();
                if (SVG_PATH.matcher(s).find()) {
                    c.find("web.image-metadata", Severity.HIGH, "An image has the path of a file on its author's computer", r.url(), "", SVG_ADVICE);
                }
                if (SVG_AUTHOR.matcher(s).find()) {
                    c.find("web.image-metadata", Severity.HIGH, "An image has the name of its author", r.url(), "", SVG_ADVICE);
                }
            } else if (Exif.isImage(b)) {
                final List<Item> items = new ArrayList<>(Exif.read(b));
                items.addAll(Xmp.read(b));
                for (Item i : items) {
                    c.find("web.image-metadata", i.severity(), "An image has " + i.what(), r.url(), i.value(),
                            "Remove the metadata from the images (exiftool -all= FILE), those that users send too.");
                }
            }
        }
    }
}
