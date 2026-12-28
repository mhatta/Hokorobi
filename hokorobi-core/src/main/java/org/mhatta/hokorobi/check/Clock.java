package org.mhatta.hokorobi.check;

import java.io.IOException;
import java.time.DateTimeException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** The server's clock, which is off by some seconds on many, and its time zone. */
public final class Clock implements Check {
    /* A machine with NTP is not off by more, nor is the one that Hokorobi runs on */
    private static final long TOLERATED_MILLIS = 10_000;
    /* "2026-12-28T10:11:12+09:00", and "Mon, 28 Dec 2026 10:11:12 +0900" as in feeds */
    private static final Pattern LOCAL_TIME = Pattern.compile("\\b\\d{4}-\\d\\d-\\d\\d(?:T\\d\\d:\\d\\d(?::\\d\\d)?| \\d\\d:\\d\\d:\\d\\d)(?:\\.\\d{1,9})?\\s?[+-](?!00:?00\\b)[01]\\d:?[0-5]\\d\\b"
            + "|\\b\\d{1,2} [A-Z][a-z]{2} \\d{4} \\d\\d:\\d\\d:\\d\\d [+-](?!0000\\b)[01]\\d[0-5]\\d\\b");

    /**
     * How far the server's clock is ahead of ours, in milliseconds.  "Date"
     * has whole seconds and the way over Tor takes some: each answer gives a
     * range, and many together a narrow one.
     *
     * @param from it is ahead by at least this
     * @param to   it is ahead by at most this
     */
    public record Offset(long from, long to) {
        public boolean isOff() {
            return from > TOLERATED_MILLIS || to < -TOLERATED_MILLIS;
        }
    }

    /** Null if the answers do not tell. */
    public static Offset offset(List<Response> responses) {
        long from = Long.MIN_VALUE;
        long to = Long.MAX_VALUE;
        for (Response r : responses) {
            final Instant d = date(r);
            // What a cache kept has the time of then
            if (d != null && r.header("Age") == null && r.sent() > 0) {
                from = Math.max(from, d.toEpochMilli() - r.received());
                to = Math.min(to, d.toEpochMilli() + 1000 - r.sent());
            }
        }
        return from == Long.MIN_VALUE || from > to ? null : new Offset(from, to);
    }

    private static Instant date(Response r) {
        try {
            final String s = r.header("Date");
            return s == null ? null : Instant.from(DateTimeFormatter.RFC_1123_DATE_TIME.parse(s));
        } catch (DateTimeException e) {
            return null;
        }
    }

    @Override
    public void run(Context c) {
        final Offset o = offset(c.site().responses());
        if (o != null && o.isOff()) {
            final long by = Math.max(o.from(), -o.to()) / 1000;
            // In steps, so that the next report has the same
            c.find("web.clock", Severity.LOW, "The server's clock is wrong", c.site().http().base(),
                    "by more than " + (by >= 86_400 ? "a day" : by >= 3600 ? "an hour" : by >= 60 ? "a minute" : "10 seconds"),
                    "Let the server set its clock by itself (chrony, systemd-timesyncd), if this machine's own is right.  Every service of a machine"
                            + " is off by the same time: whoever looks for a clearnet server with that error finds it.");
        }
        for (Response r : c.pages()) {
            if (r.isText() && LOCAL_TIME.matcher(r.text()).find()) {
                Applications.zone(c, r.url(), "in the times on the page");
            }
        }
        try {
            gzip(c, c.site().http().getCompressed("/", 1024));
        } catch (IOException e) {
            c.report().failed("the time in compressed answers: " + e.getMessage());
        }
    }

    /* Windows writes its local time into the header of gzip data, where UTC belongs */
    static void gzip(Context c, Response r) {
        final Instant d = date(r);
        if (r.gzipTime() == 0 || d == null) {
            return;
        }
        final long off = r.gzipTime() - d.getEpochSecond();
        final long quarters = Math.round(off / 900.0);
        if (quarters != 0 && Math.abs(quarters) <= 14 * 4 && Math.abs(off - quarters * 900) <= 5) {
            Applications.zone(c, r.url(), "in the header of compressed answers");
        }
    }
}
