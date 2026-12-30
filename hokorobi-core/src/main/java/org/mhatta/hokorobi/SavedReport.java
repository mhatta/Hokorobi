package org.mhatta.hokorobi;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A report as {@link org.mhatta.hokorobi.report.JsonReport} wrote it, to be
 * shown again.
 *
 * @param complete   whether all that should have been checked was
 * @param gone       what the report before this one had
 * @param notChecked what was not checked, the failures first
 */
public record SavedReport(String target, boolean complete, List<Item> findings, List<String> gone, List<String> notChecked) {

    /**
     * @param places where it was seen
     * @param more   in how many places besides those
     */
    public record Item(Finding finding, Known.Status status, List<String> places, int more) {}

    /** @throws IllegalArgumentException if it is no such report */
    public static SavedReport parse(String json) {
        final Map<?, ?> root = map(Json.parse(json));
        if (!(root.get("format") instanceof Double d) || d != 1) {
            throw new IllegalArgumentException("not a report of a format that this version knows");
        }
        return new SavedReport(string(root, "target"), Boolean.TRUE.equals(root.get("complete")),
                list(root.get("findings")).stream().map(o -> item(map(o))).toList(),
                strings(root, "gone"), strings(root, "notChecked"));
    }

    private static Item item(Map<?, ?> m) {
        final List<String> places = strings(m, "places");
        final Finding f = new Finding(string(m, "id"), Severity.valueOf(string(m, "severity").toUpperCase(Locale.ROOT)), string(m, "title"),
                places.isEmpty() ? "" : places.get(0), string(m, "evidence"), string(m, "advice"));
        return new Item(f, Known.Status.valueOf(string(m, "status").toUpperCase(Locale.ROOT)), places,
                m.get("morePlaces") instanceof Double n ? n.intValue() : 0);
    }

    private static String string(Map<?, ?> m, String name) {
        if (m.get(name) instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException("not a report: no " + name);
    }

    private static List<String> strings(Map<?, ?> m, String name) {
        return list(m.get(name)).stream().map(String::valueOf).toList();
    }

    private static Map<?, ?> map(Object o) {
        if (o instanceof Map<?, ?> m) {
            return m;
        }
        throw new IllegalArgumentException("not a report");
    }

    private static List<?> list(Object o) {
        if (o instanceof List<?> l) {
            return l;
        }
        throw new IllegalArgumentException("not a report");
    }
}
