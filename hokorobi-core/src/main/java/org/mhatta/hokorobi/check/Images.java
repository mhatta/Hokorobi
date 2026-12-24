package org.mhatta.hokorobi.check;

import java.util.List;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** What cameras and programs wrote into the images. */
public final class Images implements Check {
    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            if (r.status() != 200) {
                continue;
            }
            final List<Exif.Item> items = Exif.read(r.body());
            for (Exif.Item i : items) {
                c.find("web.image-metadata", i.severity(), "An image has " + i.what(), r.url(), i.value(),
                        "Remove the metadata from the images (exiftool -all= FILE), those that users send too.");
            }
        }
    }
}
