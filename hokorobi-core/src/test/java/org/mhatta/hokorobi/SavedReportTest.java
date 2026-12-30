package org.mhatta.hokorobi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.report.JsonReport;

public class SavedReportTest {
    @Test
    public void isWhatWasSaved() {
        final Report r = new Report("x.i2p");
        final Finding f = new Finding("web.a", Severity.HIGH, "\"T\" \u5c71 \ud83d\ude00\\", "/1", "e\u00e9", "do it");
        r.add(f);
        r.add(new Finding("web.a", Severity.HIGH, f.title(), "/2", f.evidence(), f.advice()));
        r.add(new Finding("web.b", Severity.LOW, "b", "/", "", ""));
        r.notChecked("this");
        SavedReport s = SavedReport.parse(JsonReport.of(r));
        assertEquals("x.i2p", s.target());
        assertTrue(s.complete());
        assertEquals(List.of("this"), s.notChecked());
        assertEquals(new SavedReport.Item(f, Known.Status.NEW, List.of("/1", "/2"), 0), s.findings().get(0));
        assertEquals("web.b", s.findings().get(1).finding().id());
        r.failed("that");
        s = SavedReport.parse(JsonReport.of(new Report("x.i2p"), new Known(JsonReport.of(r), List.of())));
        assertEquals(2, s.gone().size());
        assertFalse(SavedReport.parse(JsonReport.of(r)).complete());
    }

    @Test
    public void refusesWhatIsNone() {
        for (String s : List.of("", "[]", "{}", "{\"format\": 2}", "{\"format\": 1, \"target\": \"x\", \"findings\": 3}",
                "{\"format\": 1, \"target\": \"x\", \"findings\": [{\"id\": \"x\", \"severity\": \"odd\"}]}")) {
            assertThrows(s, IllegalArgumentException.class, () -> SavedReport.parse(s));
        }
    }
}
