package org.mhatta.hokorobi.report;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

public class JsonReportTest {
    @Test
    public void quotes() {
        assertEquals("\"a\\\"\\\\\\u0001\"", JsonReport.quote("a\"\\\u0001"));
    }

    @Test
    public void putsTheSameThingTogetherAndTheWorstFirst() {
        final Report r = new Report("t");
        for (int i = 0; i < 103; i++) {
            r.add(new Finding("low", Severity.LOW, "x", "/" + i, "", "a"));
            r.add(new Finding("low", Severity.LOW, "x", "/0", "", "a"));
        }
        r.add(new Finding("high", Severity.HIGH, "y", "/", "", "a"));
        assertEquals(2, r.groups().size());
        assertEquals("high", r.groups().get(0).finding().id());
        assertEquals(100, r.groups().get(1).places().size());
        assertEquals(3, r.groups().get(1).more());
        assertTrue(JsonReport.of(r).contains("\"morePlaces\": 3"));
        assertTrue(TextReport.of(r).contains("and 98 more"));
    }
}
