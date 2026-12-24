package org.mhatta.hokorobi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** What a scan found, and what it could not look at. */
public final class Report {
    /* One finding for each page of a site is no use to anyone */
    private static final int MAX_PLACES = 5;

    private final String target;
    private final Map<String, List<Finding>> findings = new LinkedHashMap<>();
    private final Map<String, Integer> more = new LinkedHashMap<>();
    private final List<String> notChecked = new ArrayList<>();
    private final Map<String, Integer> counts = new LinkedHashMap<>();

    public Report(String target) {
        this.target = target;
    }

    public String target() {
        return target;
    }

    /** Adds a finding, unless the same thing was seen in the same place or in enough places already. */
    public void add(Finding f) {
        final String key = f.id() + "\n" + f.title() + "\n" + f.evidence();
        final List<Finding> same = findings.computeIfAbsent(key, k -> new ArrayList<>());
        for (Finding g : same) {
            if (g.where().equals(f.where())) {
                return;
            }
        }
        if (same.size() >= MAX_PLACES) {
            more.merge(key, 1, Integer::sum);
            return;
        }
        same.add(f);
    }

    public void notChecked(String what) {
        final String s = Text.clean(what, 300);
        if (!notChecked.contains(s)) {
            notChecked.add(s);
        }
    }

    public void count(String what, int n) {
        counts.merge(what, n, Integer::sum);
    }

    /** Findings that differ only in their place, together; the worst first. */
    public List<Group> groups() {
        final List<Group> l = new ArrayList<>();
        findings.forEach((k, v) -> l.add(new Group(v.get(0), v.stream().map(Finding::where).toList(),
                more.getOrDefault(k, 0))));
        l.sort(Comparator.comparing((Group g) -> g.finding().severity()).reversed()
                .thenComparing(g -> g.finding().id()));
        return l;
    }

    public List<String> notChecked() {
        return Collections.unmodifiableList(notChecked);
    }

    public Map<String, Integer> counts() {
        return Collections.unmodifiableMap(counts);
    }

    /** The severity of the worst finding, or null if there is none. */
    public Severity worst() {
        final List<Group> g = groups();
        return g.isEmpty() ? null : g.get(0).finding().severity();
    }

    /**
     * @param places where it was seen
     * @param more   in how many places besides those
     */
    public record Group(Finding finding, List<String> places, int more) {}
}
