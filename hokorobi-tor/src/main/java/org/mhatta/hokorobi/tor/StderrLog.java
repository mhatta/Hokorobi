package org.mhatta.hokorobi.tor;

import com.subgraph.orchid.logging.LogHandler;
import com.subgraph.orchid.logging.SysLog;

/** Orchid's log on standard error; only errors, unless all of it is asked for. */
final class StderrLog implements LogHandler {
    private final boolean all;

    StderrLog(boolean all) {
        this.all = all;
    }

    @Override
    public void log(SysLog level, String name, String message, Throwable throwable) {
        if (all || level.isGreaterOrEqual(SysLog.ERROR)) {
            System.err.println("orchid: " + name + ": " + message);
        }
    }
}
