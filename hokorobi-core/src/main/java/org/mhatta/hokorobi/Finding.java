package org.mhatta.hokorobi;

import java.util.Objects;

/**
 * One loose thread.
 *
 * <p>Reports get passed around, so a finding never repeats a secret: it says
 * that a key, a position or a personal name is there and where, not what it
 * is.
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
        title = Text.clean(title, 200);
        where = Text.clean(where, 300);
        evidence = Text.clean(evidence, 300);
        Objects.requireNonNull(advice);
    }
}
