package org.mhatta.hokorobi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** What a scan found, and what it could not look at. */
public final class Report {
    /* A report for people shows fewer; a later scan is compared with all of these */
    private static final int MAX_PLACES = 100;
    /* No one needs thousands of one kind, which a server could send to fill the memory */
    private static final int MAX_OF_A_KIND = 50;
    /* From here on they are only counted, not even compared with those before */
    private static final int MAX_LOOKED_AT = 2000;
    private static final int MAX_NOTES = 200;

    private final String target;
    private final Masker masker;
    private Network network = Network.TOR;
    private final Map<String, List<Finding>> findings = new LinkedHashMap<>();
    private final Map<String, Integer> more = new LinkedHashMap<>();
    private final Set<Finding> seen = new HashSet<>();
    private final Map<Kind, Integer> kinds = new LinkedHashMap<>();
    private final Map<Kind, Integer> lookedAt = new LinkedHashMap<>();
    private final Map<Kind, Integer> dropped = new LinkedHashMap<>();
    private final Set<String> failed = new LinkedHashSet<>();
    private final Set<String> notes = new LinkedHashSet<>();
    private final Map<String, Integer> counts = new LinkedHashMap<>();

    public Report(String target) {
        this(target, List.of());
    }

    /**
     * @param secrets strings that the report must not repeat
     */
    public Report(String target, List<String> secrets) {
        this.target = target;
        this.masker = new Masker(secrets);
    }

    /** Tells findings from here on in the words of another network than Tor. */
    public void setNetwork(Network network) {
        this.network = network;
    }

    public String target() {
        return target;
    }

    /** Adds a finding, unless the same thing was seen in the same place or in enough places already. */
    public void add(Finding finding) {
        // One address many times on a page is one finding, not many
        if (!seen.add(finding)) {
            return;
        }
        // By severity too: many small ones must not push out a great one
        final Kind kind = new Kind(finding.id(), finding.severity());
        if (lookedAt.merge(kind, 1, Integer::sum) > MAX_LOOKED_AT) {
            dropped.merge(kind, 1, Integer::sum);
            seen.remove(finding);
            return;
        }
        final Finding f = finding.on(network).fitForReport(masker);
        final String key = f.id() + "\n" + f.title() + "\n" + f.evidence();
        List<Finding> same = findings.get(key);
        if (same == null) {
            if (kinds.merge(kind, 1, Integer::sum) > MAX_OF_A_KIND) {
                dropped.merge(kind, 1, Integer::sum);
                return;
            }
            same = new ArrayList<>();
            findings.put(key, same);
        }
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

    /** Something left out by design or by a limit that was set. */
    public void notChecked(String what) {
        note(notes, what);
    }

    /** Something that should have been checked and could not be: the report is not complete. */
    public void failed(String what) {
        note(failed, what);
    }

    private void note(Set<String> to, String what) {
        if (to.size() < MAX_NOTES) {
            to.add(Text.clean(masker.mask(what), 300));
        }
    }

    public void count(String what, int n) {
        counts.merge(what, n, Integer::sum);
    }

    /** Whether all that should have been checked was. */
    public boolean isComplete() {
        return failed.isEmpty();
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

    /** All that was not checked, the failures first. */
    public List<String> notChecked() {
        final List<String> l = new ArrayList<>(failed);
        l.addAll(notes);
        dropped.forEach((k, n) -> l.add(k.id() + ", " + Text.lower(k.severity().name()) + ": " + n + " more, too many to list"));
        return l;
    }

    /** Findings of one name and severity. */
    public record Kind(String id, Severity severity) {}

    /** Kinds of which there were too many to list them all. */
    public Set<Kind> notListed() {
        return Collections.unmodifiableSet(dropped.keySet());
    }

    /** A text fit for the report, without what is secret, and cut only then. */
    String fit(String s, int max) {
        return Text.clean(masker.mask(s), max);
    }

    public Map<String, Integer> counts() {
        return Collections.unmodifiableMap(counts);
    }

    /**
     * @param places where it was seen
     * @param more   in how many places besides those
     */
    public record Group(Finding finding, List<String> places, int more) {}
}
