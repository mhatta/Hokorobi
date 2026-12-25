package org.mhatta.hokorobi.audit;

import java.util.Collection;
import java.util.function.Function;

/** What a rule does for visitors of the service, against what it does for anyone else. */
enum Verdict {
    /** The same for both. */
    SAME,
    /** It goes by the address of the client, in a way that is not understood. */
    UNCLEAR,
    /** It lets in visitors of the service, and no one else. */
    LETS_IN;

    /** @param passes whether a client passes; null if there is no rule for it */
    static Verdict of(Collection<Client> visitors, Function<Client, Truth> passes, boolean byAddress) {
        Truth outside = passes.apply(Client.OUTSIDE);
        Verdict worst = SAME;
        for (Client c : visitors) {
            Truth t = passes.apply(c);
            if (t == null && outside == null) {
                continue;
            }
            // A rule for one of them only: the other gets what is there
            t = t == null ? Truth.TRUE : t;
            outside = outside == null ? Truth.TRUE : outside;
            if (t == Truth.FALSE || outside == Truth.TRUE) {
                continue;
            }
            if (t == Truth.TRUE && outside == Truth.FALSE) {
                return LETS_IN;
            }
            if (byAddress) {
                worst = UNCLEAR;
            }
        }
        return worst;
    }
}
