package org.mhatta.hokorobi.plugin;

import java.io.IOException;

import org.mhatta.hokorobi.Transport;

/** The way to one site, which has to be opened first and closed at the end. */
interface Way extends Transport, AutoCloseable {
    /** Takes a while.  {@link #close} from another thread puts an end to it. */
    void open() throws IOException;

    @Override
    void close();
}
