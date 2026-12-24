package org.mhatta.hokorobi.report;

import java.util.stream.Collectors;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;

/** A report for people. */
public final class TextReport {
    private TextReport() {}

    public static String of(Report r) {
        final StringBuilder b = new StringBuilder();
        b.append("Hokorobi: ").append(r.target()).append("\n");
        if (!r.counts().isEmpty()) {
            b.append(r.counts().entrySet().stream().map(e -> e.getKey() + ": " + e.getValue())
                    .collect(Collectors.joining(", "))).append("\n");
        }
        for (Report.Group g : r.groups()) {
            final Finding f = g.finding();
            b.append("\n[").append(f.severity()).append("] ").append(f.title()).append("  (").append(f.id()).append(")\n");
            if (!f.evidence().isEmpty()) {
                b.append("  seen:  ").append(f.evidence()).append("\n");
            }
            for (String p : g.places()) {
                b.append("  where: ").append(p).append("\n");
            }
            if (g.more() > 0) {
                b.append("         and ").append(g.more()).append(" more\n");
            }
            wrap(b, "  do:    ", f.advice());
        }
        if (r.groups().isEmpty()) {
            b.append("\nNothing found.\n");
        }
        if (!r.notChecked().isEmpty()) {
            b.append("\nNot checked:\n");
            for (String s : r.notChecked()) {
                b.append("  - ").append(s).append("\n");
            }
        }
        b.append("\nThis looks for known mistakes only.  It cannot show that a service is anonymous.\n");
        return b.toString();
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
