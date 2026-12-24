package org.mhatta.hokorobi;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Keeps out of a report what must not be in it: the strings the operator
 * listed as secret, and the values in the query of an address, which may be
 * session or reset codes.
 */
final class Masker {
    private static final Pattern QUERY = Pattern.compile("([?&][^=&#\\s]{1,200})=[^&#\\s]+");
    private static final Pattern USER = Pattern.compile("(://)[^/@\\s]{1,300}@");

    private record Entry(Pattern pattern, String name) {}

    private final List<Entry> entries = new ArrayList<>();
    /* IPv6 addresses, which have many spellings */
    private final Map<String, String> addresses = new HashMap<>();

    Masker(List<String> secrets) {
        for (int i = 0; i < secrets.size(); i++) {
            final String name = "[entry " + (i + 1) + " of your list]";
            if (Hosts.ipv6(secrets.get(i)) != null) {
                addresses.put(Hosts.ipv6(secrets.get(i)), name);
            }
            for (String v : variants(secrets.get(i))) {
                entries.add(new Entry(Pattern.compile(Pattern.quote(v), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE),
                        name));
            }
        }
        // The longest first: one entry may be a part of another
        entries.sort((a, b) -> b.pattern().pattern().length() - a.pattern().pattern().length());
    }

    /** The ways in which a string may come out of a server's answer. */
    static Set<String> variants(String secret) {
        final Set<String> v = new LinkedHashSet<>();
        v.add(secret);
        v.add(new String(secret.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1));
        v.add(URLEncoder.encode(secret, StandardCharsets.UTF_8));
        v.add(URLEncoder.encode(secret, StandardCharsets.UTF_8).replace("+", "%20"));
        final String ip = Hosts.ipv6(secret);
        if (ip != null) {
            v.add(ip); // other spellings: see mask()
        }
        return v;
    }

    String mask(String s) {
        if (s == null) {
            return "";
        }
        String t = Hosts.IPV6_IN_TEXT.matcher(s).replaceAll(m -> {
            final String name = addresses.get(Hosts.ipv6(m.group()));
            return Matcher.quoteReplacement(name != null ? name : m.group());
        });
        for (Entry e : entries) {
            t = e.pattern().matcher(t).replaceAll(Matcher.quoteReplacement(e.name()));
        }
        return USER.matcher(QUERY.matcher(t).replaceAll("$1=*")).replaceAll("$1*@");
    }
}
