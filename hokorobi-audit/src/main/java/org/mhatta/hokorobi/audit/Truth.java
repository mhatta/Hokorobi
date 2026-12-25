package org.mhatta.hokorobi.audit;

/** True, false, or not to be told from the settings alone. */
enum Truth {
    FALSE, UNKNOWN, TRUE;

    static Truth of(boolean b) {
        return b ? TRUE : FALSE;
    }

    Truth not() {
        return values()[2 - ordinal()];
    }

    Truth and(Truth t) {
        return compareTo(t) < 0 ? this : t;
    }

    Truth or(Truth t) {
        return compareTo(t) > 0 ? this : t;
    }

    Truth not(boolean really) {
        return really ? not() : this;
    }
}
