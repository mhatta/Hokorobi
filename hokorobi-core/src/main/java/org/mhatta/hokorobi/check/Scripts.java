package org.mhatta.hokorobi.check;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Element;
import org.mhatta.hokorobi.Context;
import org.mhatta.hokorobi.Hosts;
import org.mhatta.hokorobi.Link;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.Site;
import org.mhatta.hokorobi.Text;
import org.mhatta.hokorobi.http.Response;

/**
 * Clearnet addresses in scripts.  No script is run: this reads the addresses
 * that are written out in quotes, and what stands before them.
 */
public final class Scripts implements Check {
    /* How far back to look for what an address is used for */
    private static final int BEFORE = 120;

    /* A slash in JSON may be written \/, or \u002F */
    private static final Pattern SLASH = Pattern.compile("\\\\(?:/|u002[fF]|x2[fF])");
    /* Group 1: the scheme, or null if it is the page's; 2: the host */
    private static final Pattern ADDRESS = Pattern.compile("(?i)[\"'`](?:(https?|wss?):)?//([a-z0-9][a-z0-9_.-]{1,252})(?=[:/?#\"'`]|\\$\\{)");
    private static final Pattern ICE = Pattern.compile("(?i)[\"'`](?:stuns?|turns?):([a-z0-9][a-z0-9_.-]{1,252})(?=[:?\"'`])");
    private static final Pattern NAME = Pattern.compile("(?:[a-z0-9_-]{1,63}\\.){1,20}(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\\.?");
    private static final Pattern IPV4 = Pattern.compile("(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})");

    /* What makes a browser go there, right before the quote */
    private static final Pattern USE = Pattern.compile("(?:"
            + "(?<![\\w$.])(?:window\\.|self\\.|globalThis\\.)?(?:fetch|importScripts|import|EventSource|WebSocket|Worker|SharedWorker|Request|io|io\\.connect|axios|axios\\.\\w{1,10})\\s{0,9}\\(\\s{0,9}"
            + "|(?<![\\w$])(?:\\$|jQuery)\\.(?:get|post|ajax|getJSON|getScript)\\s{0,9}\\(\\s{0,9}"
            + "|\\.sendBeacon\\s{0,9}\\(\\s{0,9}"
            + "|\\.open\\s{0,9}\\(\\s{0,9}[\"'`][A-Za-z]{3,7}[\"'`]\\s{0,9},\\s{0,9}"
            + "|(?<![\\w$.])(?:from|import)\\s{0,9}"
            + "|\\.src\\s{0,9}=\\s{0,9}"
            + "|(?<![\\w$])location(?:\\.href)?\\s{0,9}=\\s{0,9}|(?<![\\w$])location\\.(?:assign|replace)\\s{0,9}\\(\\s{0,9}"
            + ")$");
    /* apiUrl: "...", "baseURL": "...", SOCKET_HOST = "..." */
    private static final Pattern SETTING = Pattern.compile("(?i)(?<![\\w$-])[\\w$-]{0,40}?(?:api|ajax|rest|graphql|endpoint|backend|server|socket|gateway|(?:base|site|home|root|app|host|asset|cdn|media|upload|static|public)[_-]?(?:ur[li]|path|host|origin)?)"
            + "(?:[_-]?(?:ur[li]|root|base|host|path|origin|endpoint|server|address))?[\"'`]?\\s{0,9}[:=]\\s{0,9}$");

    /* In the scripts of thousands of sites: names of standards, manuals, messages of errors.  With the names below them. */
    private static final Set<String> EVERYWHERE = Set.of("w3.org", "schema.org", "purl.org", "xmlns.com", "ogp.me", "json-schema.org", "ecma-international.org",
            "whatwg.org", "ietf.org", "mozilla.org", "reactjs.org", "react.dev", "fb.me", "vuejs.org", "angular.io", "angular.dev", "angularjs.org", "svelte.dev",
            "nextjs.org", "jquery.com", "jquery.org", "jqueryui.com", "getbootstrap.com", "npmjs.com", "npmjs.org", "nodejs.org", "opensource.org", "gnu.org",
            "apache.org", "creativecommons.org", "wikipedia.org", "stackoverflow.com", "github.com", "gitlab.com", "github.io", "mths.be", "bugs.chromium.org",
            "crbug.com", "webkit.org", "caniuse.com", "openjsf.org", "lodash.com", "underscorejs.org", "momentjs.com", "adobe.com");
    private static final Pattern RESERVED = Pattern.compile("(?:.*\\.)?(?:example|test|invalid|localhost|example\\.(?:com|org|net|edu))");

    @Override
    public void run(Context c) {
        final Set<String> linked = new HashSet<>();
        for (Link l : c.site().links()) {
            final String host = Hosts.of(l.to());
            if (host != null) {
                linked.add(Text.lower(host));
            }
        }
        for (Response r : c.pages()) {
            if (r.isHtml()) {
                final StringBuilder b = new StringBuilder();
                for (Element e : Jsoup.parse(r.words()).select("script")) {
                    // What it says to search engines is no script
                    if (!Text.lower(e.attr("type")).contains("ld+json")) {
                        b.append(e.data()).append('\n');
                    }
                }
                look(c, r, b.toString(), linked);
            } else if (r.mediaType().endsWith("javascript") && !Paths.isCommon(r.url().getRawPath())) {
                look(c, r, r.words(), linked);
            }
        }
    }

    private static void look(Context c, Response r, String script, Set<String> linked) {
        final String s = SLASH.matcher(script).replaceAll("/");
        final Map<String, Boolean> used = new LinkedHashMap<>();
        final Matcher m = ADDRESS.matcher(s);
        while (m.find()) {
            final String host = clearnet(c, m.group(2));
            if (host == null) {
                continue;
            }
            final String before = s.substring(Math.max(0, m.start() - BEFORE), m.start());
            final boolean socket = m.group(1) != null && Text.lower(m.group(1)).startsWith("ws");
            if (socket || USE.matcher(before).find() || SETTING.matcher(before).find()) {
                used.put(host, true);
            } else if (m.group(1) != null) { // without a scheme it may be anything
                used.putIfAbsent(host, false);
            }
        }
        used.forEach((host, yes) -> {
            if (yes) {
                c.find("web.clearnet-script", Severity.MEDIUM, "A script goes to the clearnet, or is set to", r.url(), host,
                        "Give the application the onion address as its base URL, and serve what it needs from the onion service itself."
                                + "  That host sees each visit; if it is your own, it ties the two sites together.");
            } else if (!isEverywhere(host) && !linked.contains(host)) {
                c.find("web.script-address", Severity.INFO, "A script has a clearnet address in it", r.url(), host,
                        "Look whether it is yours.  In a library it is mostly that of its author, and says nothing.");
            }
        });
        final Matcher ice = ICE.matcher(s);
        while (ice.find()) {
            final String host = clearnet(c, ice.group(1));
            if (host != null) {
                c.find("web.webrtc-server", Severity.MEDIUM, "A script names a STUN or TURN server on the clearnet", r.url(), host,
                        "Do without WebRTC on the onion service.  Tor Browser has it turned off, but another browser that is set to use Tor may"
                                + " go to this server past it, and show the visitor's own address.  If the server is yours, it gives you away as well.");
            }
        }
    }

    /* The host in lower case, or null if it is ours, no real one, or not on the clearnet */
    private static String clearnet(Context c, String host) {
        final String h = Text.lower(host.endsWith(".") ? host.substring(0, host.length() - 1) : host);
        final Matcher m = IPV4.matcher(h);
        if (m.matches()) {
            final int[] a = new int[4];
            for (int i = 0; i < 4; i++) {
                a[i] = Integer.parseInt(m.group(i + 1));
                if (a[i] > 255) {
                    return null;
                }
            }
            return Addresses.kind(a) == Addresses.Kind.NEITHER || c.site().isOwnHost(h) ? null : h;
        }
        return NAME.matcher(h).matches() && !RESERVED.matcher(h).matches() && !c.site().isOwnHost(h) && Site.isClearnetHost(h) ? h : null;
    }

    private static boolean isEverywhere(String host) {
        for (String h = host; h.indexOf('.') >= 0; h = h.substring(h.indexOf('.') + 1)) {
            if (EVERYWHERE.contains(h)) {
                return true;
            }
        }
        return false;
    }
}
