package org.mhatta.hokorobi.tor;

import static org.junit.Assert.assertEquals;

import com.subgraph.orchid.OnionServiceInfo;

import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.report.JsonReport;

public class DescriptorCheckTest {
    private static Report check(int points, boolean pow, long effort, long revision) {
        final Report r = new Report("x");
        DescriptorCheck.check(new OnionServiceInfo(false, false, false, points, true, 31, pow, effort, revision, 180), "x.onion", r);
        return r;
    }

    private static List<String> ids(Report r) {
        return r.groups().stream().map(g -> g.finding().id()).toList();
    }

    @Test
    public void whatTheDescriptorTells() {
        final Report usual = check(3, true, 0, 1);
        assertEquals("[]", ids(usual).toString());
        assertEquals("{introduction points=3, descriptor lifetime in minutes=180, suggested effort=0}", usual.counts().toString());
        assertEquals("[tor.few-introduction-points, tor.no-pow]", ids(check(2, false, 0, 1)).toString());
        assertEquals("{introduction points=5, descriptor lifetime in minutes=180}", check(5, false, 0, 1).counts().toString());
        assertEquals("[tor.many-introduction-points]", ids(check(6, true, 0, 1)).toString());
        assertEquals("[tor.pow-active]", ids(check(3, true, 200, 1)).toString());
        // A server may send any number
        assertEquals(Integer.valueOf(Integer.MAX_VALUE), check(3, true, 1L << 40, 1).counts().get("suggested effort"));
    }

    /** Scans from cron: nothing is new because a number has changed. */
    @Test
    public void otherNumbersAreNothingNew() {
        final Known before = new Known(JsonReport.of(check(8, true, 200, 1)), List.of());
        final Report now = check(9, true, 300, 2);
        assertEquals(2, now.groups().size());
        assertEquals(null, before.worstNew(now));
        assertEquals("[]", before.gone(now).toString());
        assertEquals(Severity.INFO, new Known().worstNew(now));
    }
}
