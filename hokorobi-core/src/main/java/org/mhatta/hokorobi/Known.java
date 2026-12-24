package org.mhatta.hokorobi;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Tells the findings that are new from those the operator knows: those of
 * an earlier report, and those that are accepted.
 */
public final class Known {
    public enum Status { NEW, KNOWN, ACCEPTED }

    /**
     * A finding to leave alone.
     *
     * @param id    the kind of finding
     * @param place where, or null for everywhere; a '*' at the end stands for any rest
     */
    public record Accepted(String id, String place) {
        boolean matches(String otherId, String otherPlace) {
            if (!id.equals(otherId)) {
                return false;
            }
            if (place == null) {
                return true;
            }
            if (otherPlace == null) {
                return false;
            }
            return place.endsWith("*") ? otherPlace.startsWith(place.substring(0, place.length() - 1)) : place.equals(otherPlace);
        }
    }

    /** One group of a report, or the part of it that has one status. */
    public record Item(Report.Group group, Status status) {}

    private final Set<String> places = new HashSet<>();
    /* Groups with more places than the earlier report listed: a further one cannot be called new */
    private final Set<String> open = new HashSet<>();
    private final Map<String, String> earlier = new LinkedHashMap<>();
    private final List<Accepted> accepted;
    private String target;

    /** Nothing is known. */
    public Known() {
        this(null, List.of());
    }

    /**
     * @param baseline an earlier report, as {@link org.mhatta.hokorobi.report.JsonReport} wrote it, or null
     * @throws IllegalArgumentException if that is no such report
     */
    public Known(String baseline, List<Accepted> accepted) {
        this.accepted = List.copyOf(accepted);
        if (baseline == null) {
            return;
        }
        final Map<?, ?> root = map(Json.parse(baseline));
        target = String.valueOf(root.get("target"));
        if (!(root.get("format") instanceof Double d) || d != 1) {
            throw new IllegalArgumentException("not a report of a format that this version knows");
        }
        for (Object o : list(root.get("findings"))) {
            final Map<?, ?> f = map(o);
            final String key = f.get("id") + "\n" + f.get("title") + "\n" + f.get("evidence");
            earlier.put(key, f.get("title") + "  (" + f.get("id") + ")");
            for (Object p : list(f.get("places"))) {
                places.add(key + "\n" + p);
            }
            if (f.get("morePlaces") instanceof Double n && n > 0) {
                open.add(key);
            }
        }
    }

    /** The target of the earlier report, or null if there is none. */
    public String target() {
        return target;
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

    private static String key(Finding f) {
        return f.id() + "\n" + f.title() + "\n" + f.evidence();
    }

    /** The groups of a report, split where only some of the places are new. */
    public List<Item> sort(Report r) {
        final List<Item> out = new ArrayList<>();
        for (Report.Group g : r.groups()) {
            final Map<Status, List<String>> by = new LinkedHashMap<>();
            for (String p : g.places()) {
                by.computeIfAbsent(status(g.finding(), p), s -> new ArrayList<>()).add(p);
            }
            final Status rest = g.more() > 0 ? status(g.finding(), null) : null;
            for (Status s : Status.values()) {
                if (by.containsKey(s) || s == rest) {
                    out.add(new Item(new Report.Group(g.finding(), by.getOrDefault(s, List.of()), s == rest ? g.more() : 0), s));
                }
            }
        }
        return out;
    }

    /* Without a place: for those that the report only counts */
    private Status status(Finding f, String place) {
        for (Accepted a : accepted) {
            if (a.matches(f.id(), place)) {
                return Status.ACCEPTED;
            }
        }
        final String key = key(f);
        if (place == null) {
            return earlier.containsKey(key) ? Status.KNOWN : Status.NEW;
        }
        return open.contains(key) || places.contains(key + "\n" + place) ? Status.KNOWN : Status.NEW;
    }

    /**
     * The severity of the worst findings that the report only counts, or null.
     * Any of them may be new.  Those of a kind that is accepted do not matter.
     */
    public Severity worstNotListed(Report r) {
        return r.notListed().stream().filter(k -> accepted.stream().noneMatch(a -> a.matches(k.id(), null)))
                .map(Report.Kind::severity).max(Comparator.naturalOrder()).orElse(null);
    }

    /** Whether the report has all that should be in it. */
    public boolean isComplete(Report r) {
        return r.isComplete() && worstNotListed(r) == null;
    }

    /** What the earlier report had and this one does not. */
    public List<String> gone(Report r) {
        final Map<String, String> left = new LinkedHashMap<>(earlier);
        for (Report.Group g : r.groups()) {
            left.remove(key(g.finding()));
        }
        return left.values().stream().map(s -> Text.clean(s, 300)).toList();
    }

    /** The severity of the worst new finding, or null if there is none. */
    public Severity worstNew(Report r) {
        Severity worst = null;
        for (Item i : sort(r)) {
            final Severity s = i.group().finding().severity();
            if (i.status() == Status.NEW && (worst == null || s.compareTo(worst) > 0)) {
                worst = s;
            }
        }
        return worst;
    }
}
