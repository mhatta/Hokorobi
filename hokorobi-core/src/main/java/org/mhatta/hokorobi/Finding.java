package org.mhatta.hokorobi;

import java.util.Objects;

/**
 * One loose thread.
 *
 * <p>Reports get passed around, so a finding never repeats a secret: it says
 * that a key, a position or a personal name is there and where, not what it
 * is.  {@link Report#add} sees to the strings the operator listed.
 *
 * @param id       the stable name of the check, such as {@code web.mod-status}
 * @param severity how much it matters
 * @param title    one line
 * @param where    a URL, or a port
 * @param evidence what was seen; may be empty
 * @param advice   what to do about it
 */
public record Finding(String id, Severity severity, String title, String where, String evidence, String advice) {
    public Finding {
        Objects.requireNonNull(id);
        Objects.requireNonNull(severity);
        Objects.requireNonNull(advice);
    }

    /** In the words of a network. */
    Finding on(Network n) {
        return new Finding(id, severity, n.tell(title), where, evidence, n.tell(advice));
    }

    /** Masked first and cut after: half a secret would no longer be recognized. */
    Finding fitForReport(Masker m) {
        return new Finding(id, severity, Text.clean(m.mask(title), 200), Text.clean(m.mask(where), 300),
                Text.clean(m.mask(evidence), 300), advice);
    }
}
