package org.mhatta.hokorobi.check;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.http.Response;

/** What the server says about itself when something goes wrong. */
public final class ErrorPages implements Check {
    static final String MISSING = "/hokorobi-no-such-page";
    private static final Pattern SIGNATURE =
            Pattern.compile("<address>([^<]{1,200}?) (?:Server )?at ([A-Za-z0-9.-]{1,253}) Port \\d+</address>");
    private static final Pattern TRACE = Pattern.compile("Traceback \\(most recent call last\\)"
            + "|\\bat [\\w.$]{3,200}\\([\\w$]{1,100}\\.java:\\d+\\)"
            + "|(?:Fatal error|Warning|Notice)</b>:  ?[^<]{1,500} in <b>/"
            + "|You're seeing this error because you have <code>DEBUG = True</code>");

    @Override
    public void run(Context c) {
        c.probe(MISSING);
        for (Response r : c.site().responses()) {
            if (!r.isText()) {
                continue;
            }
            final String text = r.text();
            final Matcher m = SIGNATURE.matcher(text);
            if (m.find()) {
                final String host = m.group(2);
                final boolean other = !c.site().isOwnHost(host) && Site.isClearnetHost(host);
                c.find("web.server-signature", other ? Severity.HIGH : Severity.LOW,
                        other ? "The server signs its pages with another host name" : "The server signs its pages",
                        r.url(), m.group(1) + (other ? " at " + host : ""),
                        "Set ServerSignature Off and ServerTokens Prod"
                                + (other ? ", and a ServerName that is the onion address (UseCanonicalName Off)." : "."));
            }
            if (TRACE.matcher(text).find()) {
                c.find("web.stack-trace", Severity.MEDIUM, "An error page shows the program's insides", r.url(), "",
                        "Turn the framework's debug mode off.  Traces show paths, user names, versions and settings.");
            }
        }
    }
}
