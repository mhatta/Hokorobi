package org.mhatta.hokorobi.check;

import org.mhatta.hokorobi.Context;

/** One kind of loose thread to look for. */
@FunctionalInterface
public interface Check {
    void run(Context c);
}
