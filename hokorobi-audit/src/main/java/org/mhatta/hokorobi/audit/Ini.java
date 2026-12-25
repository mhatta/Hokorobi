package org.mhatta.hokorobi.audit;

import java.util.LinkedHashMap;
import java.util.Map;

import org.mhatta.hokorobi.Text;

/** Settings as {@code name = value} in sections, as those of PHP and Grafana. */
final class Ini {
    private Ini() {}

    /** Section to name to value; "" for what stands before the first section. */
    static Map<String, Map<String, String>> parse(String text) {
        final Map<String, Map<String, String>> all = new LinkedHashMap<>();
        Map<String, String> at = all.computeIfAbsent("", k -> new LinkedHashMap<>());
        for (String line : text.split("\r?\n")) {
            final String s = line.strip();
            if (s.isEmpty() || s.startsWith(";") || s.startsWith("#")) {
                continue;
            }
            if (s.startsWith("[") && s.contains("]")) {
                at = all.computeIfAbsent(s.substring(1, s.indexOf(']')), k -> new LinkedHashMap<>());
                continue;
            }
            final int eq = s.indexOf('=');
            if (eq > 0) {
                at.put(Text.lower(s.substring(0, eq).strip()), s.substring(eq + 1).replaceFirst("\\s;.*", "").strip().replaceAll("^\"|\"$", ""));
            }
        }
        return all;
    }
}
