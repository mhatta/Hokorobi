package org.mhatta.hokorobi.check;

import java.util.ArrayList;
import java.util.List;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** What cameras and programs wrote into images and documents. */
public final class Metadata implements Check {
    /**
     * @param what  the kind of data
     * @param value what it says, or "" for what a report should not repeat
     */
    record Item(Severity severity, String what, String value) {}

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
