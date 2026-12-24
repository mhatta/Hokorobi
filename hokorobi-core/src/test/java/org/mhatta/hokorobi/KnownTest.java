package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.Known.Accepted;
import org.mhatta.hokorobi.Known.Status;
import org.mhatta.hokorobi.report.JsonReport;
import org.mhatta.hokorobi.report.TextReport;

public class KnownTest {
    private static Report report(String... idAndPlace) {
        final Report r = new Report("x.onion");
        for (String s : idAndPlace) {
            final String[] p = s.split(" ");
            r.add(new Finding(p[0], p[0].equals("web.a") ? Severity.HIGH : Severity.LOW, "\"T\" \u5c71 \ud83d\ude00\\", p[1], "e", "a"));
        }
        return r;
    }

    private static String sorted(Known k, Report r) {
        final StringBuilder b = new StringBuilder();
        for (Known.Item i : k.sort(r)) {
            b.append(i.status()).append(' ').append(i.group().finding().id()).append(i.group().places()).append(i.group().more()).append(';');
        }
        return b.toString();
    }

    @Test
    public void tellsWhatIsNew() {
        final Report before = report("web.a /1", "web.a /2", "web.gone /");
        final Known k = new Known(JsonReport.of(before), List.of());
        final Report now = report("web.a /1", "web.a /3", "web.b /");
        assertEquals("NEW web.a[/3]0;KNOWN web.a[/1]0;NEW web.b[/]0;", sorted(k, now));
        assertEquals(1, k.gone(now).size());
        assertEquals(Severity.HIGH, k.worstNew(now));
        assertNull(k.worstNew(before));
        final String t = TextReport.of(now, k);
        assertTrue(t, t.contains("Found before, and still there:") && t.contains("No longer found:"));
        assertTrue(TextReport.of(before, k).contains("Nothing new found."));
        // One report after the other
        final Known next = new Known(JsonReport.of(now, k), List.of());
        assertNull(next.worstNew(now));
        assertEquals(List.of(), next.gone(now));
    }

    @Test
    public void nothingIsKnownWithoutAReport() {
        assertEquals(Severity.HIGH, new Known().worstNew(report("web.a /")));
        assertFalse(TextReport.of(report("web.a /")).contains("Found before"));
    }

    @Test
    public void acceptsAKindOrAPlace() {
        final Report r = report("web.a /img/1", "web.a /2", "web.b /");
        assertEquals("NEW web.a[/2]0;ACCEPTED web.a[/img/1]0;NEW web.b[/]0;",
                sorted(new Known(null, List.of(new Accepted("web.a", "/img/*"))), r));
        assertEquals(Severity.LOW, new Known(null, List.of(new Accepted("web.a", null))).worstNew(r));
        assertEquals("NEW web.a[/img/1, /2]0;NEW web.b[/]0;", sorted(new Known(null, List.of(new Accepted("web.a", "/img"))), r));
    }

    @Test
    public void whatIsOnlyCountedIsNotAcceptedByPlace() {
        final String[] many = new String[120];
        for (int i = 0; i < many.length; i++) {
            many[i] = "web.a /img/" + i;
        }
        final Report r = report(many);
        assertTrue(sorted(new Known(null, List.of(new Accepted("web.a", "/img/*"))), r).startsWith("NEW web.a[]20;ACCEPTED"));
        assertNull(new Known(null, List.of(new Accepted("web.a", null))).worstNew(r));
        assertNull(new Known(JsonReport.of(r), List.of()).worstNew(r));
    }

    @Test
    public void whatIsNotListedMayBeNew() {
        final Report before = new Report("x.onion");
        final Report now = new Report("x.onion");
        for (int i = 0; i < 60; i++) {
            final Finding f = new Finding("web.ip-address", Severity.MEDIUM, "t", "/", "91." + i + ".7.9", "a");
            now.add(f);
            now.add(f);
            if (i < 50) {
                before.add(f);
            }
        }
        final Known k = new Known(JsonReport.of(before), List.of());
        assertTrue(k.isComplete(before));
        assertNull(k.worstNew(now));
        assertEquals(Severity.MEDIUM, k.worstNotListed(now));
        assertFalse(TextReport.of(now, k).contains("Nothing new found."));
        assertTrue(JsonReport.of(now, k).contains("\"complete\": false"));
        assertTrue(now.notChecked().toString(), now.notChecked().contains("web.ip-address, medium: 10 more, too many to list"));
        assertTrue(new Known(null, List.of(new Accepted("web.ip-address", null))).isComplete(now));
        assertFalse(new Known(null, List.of(new Accepted("web.ip-address", "/*"))).isComplete(now));
        // The same thing seen thousands of times is one
        final Report same = new Report("x.onion");
        for (int i = 0; i < 5000; i++) {
            same.add(new Finding("web.ip-address", Severity.MEDIUM, "t", "/", "91.1.7.9", "a"));
        }
        assertTrue(new Known().isComplete(same));
    }

    @Test
    public void refusesWhatIsNoReport() {
        for (String s : List.of("", "{", "[]", "{}", "{\"format\": 2, \"findings\": []}", "{\"format\": 1}", "{\"format\": 1, \"findings\": [1]}",
                "[".repeat(100_000), "{\"format\": 1, \"findings\": []} x", "\"\\u12", "{\"a\": 1.2.3}")) {
            try {
                new Known(s, List.of());
                fail(s);
            } catch (IllegalArgumentException e) {
                // as it should be
            }
        }
    }

    @Test
    public void readsAReportOfTheFirstVersion() {
        final Known k = new Known("""
                {
                  "format": 1,
                  "target": "x.onion",
                  "counts": {"pages read": 1},
                  "findings": [
                    {"id": "web.a", "severity": "high", "title": "t", "evidence": "",
                     "places": ["/"], "morePlaces": 3, "advice": "a"}
                  ],
                  "notChecked": []
                }
                """, List.of());
        final Report r = new Report("x.onion");
        r.add(new Finding("web.a", Severity.HIGH, "t", "/other", "", "a"));
        assertEquals("x.onion", k.target());
        assertEquals("KNOWN web.a[/other]0;", sorted(k, r));
        assertEquals(Status.KNOWN, k.sort(r).get(0).status());
    }
}
