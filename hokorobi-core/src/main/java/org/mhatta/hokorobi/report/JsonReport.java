package org.mhatta.hokorobi.report;

import java.util.List;
import java.util.stream.Collectors;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Text;

/** A report for programs. */
public final class JsonReport {
    /** Goes up when a field changes its meaning or goes away. */
    public static final int FORMAT = 1;

    private JsonReport() {}

    public static String of(Report r) {
        return of(r, new Known());
    }

    public static String of(Report r, Known known) {
        final StringBuilder b = new StringBuilder();
        b.append("{\n  \"format\": ").append(FORMAT);
        b.append(",\n  \"target\": ").append(quote(r.target()));
        b.append(",\n  \"complete\": ").append(known.isComplete(r));
        b.append(",\n  \"counts\": {").append(r.counts().entrySet().stream()
                .map(e -> quote(e.getKey()) + ": " + e.getValue()).collect(Collectors.joining(", "))).append("}");
        b.append(",\n  \"findings\": [");
        final List<Known.Item> items = known.sort(r);
        String comma = "";
        for (Known.Item i : items) {
            final Report.Group g = i.group();
            final Finding f = g.finding();
            b.append(comma).append("\n    {\"id\": ").append(quote(f.id()))
                    .append(", \"severity\": ").append(quote(Text.lower(f.severity().name())))
                    .append(", \"status\": ").append(quote(Text.lower(i.status().name())))
                    .append(", \"title\": ").append(quote(f.title()))
                    .append(",\n     \"evidence\": ").append(quote(f.evidence()))
                    .append(",\n     \"places\": ").append(array(g.places()))
                    .append(", \"morePlaces\": ").append(g.more())
                    .append(",\n     \"advice\": ").append(quote(f.advice())).append("}");
            comma = ",";
        }
        b.append(items.isEmpty() ? "]" : "\n  ]");
        b.append(",\n  \"gone\": ").append(array(known.gone(r)));
        b.append(",\n  \"notChecked\": ").append(array(r.notChecked())).append("\n}\n");
        return b.toString();
    }

    private static String array(List<String> l) {
        return l.stream().map(JsonReport::quote).collect(Collectors.joining(", ", "[", "]"));
    }

    static String quote(String s) {
        final StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            final char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20 || Character.isSurrogate(c)) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }
}
