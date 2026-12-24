package org.mhatta.hokorobi;

import java.nio.charset.Charset;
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
public final class Masker {
    private static final Pattern QUERY = Pattern.compile("([?&][^=&#\\s]{1,200})=[^&#\\s]+");
    private static final Pattern PARAMETER = Pattern.compile("(;[^=;/?#\\s]{1,200})=[^;/?#&\\s]+");
    private static final Pattern USER = Pattern.compile("(://)[^/@\\s]{1,300}@");

    private static final List<String> CHARSETS = List.of("UTF-8", "ISO-8859-1", "Shift_JIS", "EUC-JP", "ISO-2022-JP", "EUC-KR", "GB18030", "Big5");

    private record Entry(Pattern pattern, String name, int length) {}

    private final List<Entry> entries = new ArrayList<>();
    /* IPv6 addresses, which have many spellings */
    private final Map<String, String> addresses = new HashMap<>();

    Masker(List<String> secrets) {
        for (int i = 0; i < secrets.size(); i++) {
            final String name = "[entry " + (i + 1) + " of your list]";
            if (Hosts.ipv6(secrets.get(i)) != null) {
                addresses.put(Hosts.ipv6(secrets.get(i)), name);
            }
            entries.add(new Entry(pattern(secrets.get(i)), name, secrets.get(i).length()));
        }
        // The longest first: one entry may be a part of another
        entries.sort((a, b) -> b.length() - a.length());
    }

    /**
     * Finds a string as it stands, and in the bytes of a server's answer, a
     * char for each byte: in the encodings that are in use, and with any of
     * the bytes percent-encoded.
     */
    public static Pattern pattern(String secret) {
        final Set<String> v = new LinkedHashSet<>();
        v.add(Pattern.quote(secret));
        for (String name : CHARSETS) {
            // A small Java runtime may lack some
            if (Charset.isSupported(name) && Charset.forName(name).newEncoder().canEncode(secret)) {
                final StringBuilder b = new StringBuilder();
                for (byte x : secret.getBytes(Charset.forName(name))) {
                    b.append(String.format("(?:\\x%02X|%%%02X%s)", x & 0xFF, x & 0xFF, x == ' ' ? "|\\+" : ""));
                }
                v.add(b.toString());
            }
        }
        return Pattern.compile(String.join("|", v), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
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
        t = PARAMETER.matcher(QUERY.matcher(t).replaceAll("$1=*")).replaceAll("$1=*");
        return USER.matcher(t).replaceAll("$1*@");
    }
}
