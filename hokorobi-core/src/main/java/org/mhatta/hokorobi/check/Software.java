package org.mhatta.hokorobi.check;

import java.util.List;
import java.util.regex.Pattern;

import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.http.Response;

/** Headers that name the software and its version. */
public final class Software implements Check {
    private static final List<String> HEADERS =
            List.of("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Runtime", "Via");
    private static final Pattern DETAIL = Pattern.compile("\\d|\\(");

    @Override
    public void run(Context c) {
        for (Response r : c.site().responses()) {
            for (String name : HEADERS) {
                final String v = r.header(name);
                if (v != null && (DETAIL.matcher(v).find() || !name.equals("Server"))) {
                    // The run time differs in every answer; the header matters, not its value
                    c.find("web.software", Severity.LOW, "The server names its software", r.url(),
                            name + (name.equals("X-Runtime") ? "" : ": " + v),
                            "Hide it (Apache: ServerTokens Prod; nginx: server_tokens off; PHP: expose_php = Off)."
                                    + "  Together with other details it makes a fingerprint to find the server by.");
                }
            }
        }
    }
}
