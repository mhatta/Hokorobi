package org.mhatta.hokorobi.report;

import java.util.List;
import java.util.stream.Collectors;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Report;

/** A report for people. */
public final class TextReport {
    private TextReport() {}

    private static final int MAX_PLACES = 5;

    public static String of(Report r) {
        return of(r, new Known());
    }

    /** New findings in full, and one line for each that is known. */
    public static String of(Report r, Known known) {
        final StringBuilder b = new StringBuilder();
        b.append("Hokorobi: ").append(r.target()).append("\n");
        if (!r.counts().isEmpty()) {
            b.append(r.counts().entrySet().stream().map(e -> e.getKey() + ": " + e.getValue())
                    .collect(Collectors.joining(", "))).append("\n");
        }
        final List<Known.Item> items = known.sort(r);
        for (Known.Item i : items) {
            if (i.status() == Known.Status.NEW) {
                full(b, i.group());
            }
        }
        final boolean compared = known.target() != null;
        if (items.isEmpty()) {
            b.append("\nNothing found").append(known.isComplete(r) ? ".\n" : " in what could be checked: this scan is not complete, see below.\n");
        } else if (items.stream().noneMatch(i -> i.status() == Known.Status.NEW)) {
            b.append("\nNothing new found").append(known.isComplete(r) ? ".\n" : " in what could be checked: this scan is not complete, see below.\n");
        }
        brief(b, "Found before, and still there:", items, Known.Status.KNOWN);
        brief(b, "Accepted:", items, Known.Status.ACCEPTED);
        if (compared) {
            list(b, known.isComplete(r) ? "No longer found:" : "Not found this time (the scan is not complete):", known.gone(r));
        }
        list(b, "Not checked:", r.notChecked());
        b.append("\nThis looks for known mistakes only.  It cannot show that a service is anonymous.\n");
        return b.toString();
    }

    private static void full(StringBuilder b, Report.Group g) {
        final Finding f = g.finding();
        b.append("\n[").append(f.severity()).append("] ").append(f.title()).append("  (").append(f.id()).append(")\n");
        if (!f.evidence().isEmpty()) {
            b.append("  seen:  ").append(f.evidence()).append("\n");
        }
        g.places().stream().limit(MAX_PLACES).forEach(p -> b.append("  where: ").append(p).append("\n"));
        final int more = g.more() + Math.max(0, g.places().size() - MAX_PLACES);
        if (more > 0) {
            b.append("         and ").append(more).append(" more\n");
        }
        wrap(b, "  do:    ", f.advice());
    }

    private static void brief(StringBuilder b, String title, List<Known.Item> items, Known.Status status) {
        list(b, title, items.stream().filter(i -> i.status() == status).map(i -> {
            final Finding f = i.group().finding();
            final int n = i.group().places().size() + i.group().more();
            return "[" + f.severity() + "] " + f.title() + "  (" + f.id() + ")" + (f.evidence().isEmpty() ? "" : ": " + f.evidence()) + (n > 1 ? ", in " + n + " places" : "");
        }).toList());
    }

    private static void list(StringBuilder b, String title, List<String> lines) {
        if (!lines.isEmpty()) {
            b.append("\n").append(title).append("\n");
            lines.forEach(l -> b.append("  - ").append(l).append("\n"));
        }
    }

    private static void wrap(StringBuilder b, String first, String text) {
        int column = first.length();
        b.append(first);
        boolean start = true;
        for (String word : text.split(" +")) {
            if (!start && column + 1 + word.length() > 78) {
                b.append("\n").append(" ".repeat(first.length()));
                column = first.length();
                start = true;
            }
            if (!start) {
                b.append(' ');
                column++;
            }
            b.append(word);
            column += word.length();
            start = false;
        }
        b.append("\n");
    }
}
