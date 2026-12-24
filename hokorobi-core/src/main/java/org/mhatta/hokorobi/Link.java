package org.mhatta.hokorobi;

import java.net.URI;

/**
 * A reference from a page.
 *
 * @param from   the page
 * @param to     the absolute address
 * @param loaded whether a browser fetches it by itself (an image, a script, a frame)
 */
public record Link(URI from, URI to, boolean loaded) {}
