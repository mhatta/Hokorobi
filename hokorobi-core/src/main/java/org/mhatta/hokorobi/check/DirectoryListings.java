package org.mhatta.hokorobi.check;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** Directories that the server lists: those the site's own files are in. */
public final class DirectoryListings implements Check {
    private static final int MAX_DIRECTORIES = 15;
    private static final int MAX_KNOWN = 1000;
    private static final int MAX_DEPTH = 8;
    private static final Pattern LISTING =
            Pattern.compile("(?i)<(title|h1)>\\s*(index of /|directory listing for /|directory: /)");

    @Override
    public void run(Context c) {
        final Set<String> asked = new LinkedHashSet<>();
        for (Response r : c.site().responses()) {
            asked.add(r.url().getRawPath());
        }
        final Set<String> directories = new LinkedHashSet<>();
        for (Link l : c.site().links()) {
            if (!l.to().getAuthority().equalsIgnoreCase(c.site().http().base().getAuthority())) {
                continue;
            }
            if (directories.size() >= MAX_KNOWN) {
                break;
            }
            String p = l.to().getRawPath();
            for (int i = 0; i < MAX_DEPTH && p != null && p.lastIndexOf('/') > 0; i++) {
                p = p.substring(0, p.lastIndexOf('/'));
                directories.add(p + "/");
            }
        }
        directories.removeAll(asked);
        directories.removeIf(Context::mayChangeSomething);
        directories.stream().limit(MAX_DIRECTORIES).forEach(c::probe);
        if (directories.size() > MAX_DIRECTORIES) {
            c.report().notChecked((directories.size() - MAX_DIRECTORIES) + " more directories for listings");
        }
        for (Response r : c.site().responses()) {
            if (r.status() == 200 && r.isHtml() && LISTING.matcher(r.text()).find()) {
                c.find("web.directory-listing", Severity.MEDIUM, "The server lists a directory", r.url(), "",
                        "Turn listings off (Apache: Options -Indexes; nginx: autoindex off).  They show files that no"
                                + " page links to: old versions, originals of images, backups.");
            }
        }
    }
}
