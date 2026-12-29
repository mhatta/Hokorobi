package org.mhatta.hokorobi.audit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mhatta.hokorobi.Report;

/** Compares what the audit says of access rules with what the real Apache and nginx did ({@code tools/access-rules.sh}). */
public class AccessRulesTest {
    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private void file(String path, String text) throws IOException {
        final Path p = folder.getRoot().toPath().resolve(path);
        Files.createDirectories(p.getParent());
        Files.writeString(p, text);
    }

    private String found(String id) throws Exception {
        final Report r = new Report("x");
        Audit.run(new Audit.Settings(folder.getRoot().toPath(), List.of(), List.of(), List.of(), List.of()), r);
        return r.groups().stream().filter(g -> g.finding().id().equals(id)).map(g -> g.finding().severity().name()).findFirst().orElse("");
    }

    private void compare(String kind, int atLeast) throws Exception {
        final List<String> wrong = new ArrayList<>();
        int n = 0;
        final String all;
        try (InputStream in = AccessRulesTest.class.getResourceAsStream(kind + "-rules.tsv")) {
            all = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        file("etc/tor/torrc", "HiddenServiceDir /var/lib/tor/s\nHiddenServicePort 80 127.0.0.1:8097\n");
        for (String line : all.split("\n")) {
            if (line.startsWith("#")) {
                continue;
            }
            final String[] p = line.split("\t", 2);
            final String[] parts = p[1].split("@@", 2);
            final String outside = parts.length > 1 ? parts[0] : "";
            final String body = parts[parts.length - 1];
            if (kind.equals("apache")) {
                file("etc/apache2/apache2.conf", "Listen 8097\nDocumentRoot /srv/www\n" + outside.replace(" ; ", "\n")
                        + "\n<Directory /srv/www>\n" + body.replace(" ; ", "\n") + "\n</Directory>\n");
            } else {
                file("etc/nginx/nginx.conf", "http { " + outside + "\nserver { listen 8097; root /srv/www; location / { " + body + " } } }\n");
            }
            final String found = found(kind + ".local-access");
            if (!found.equals(p[0].equals("open") ? "MEDIUM" : "")) {
                wrong.add(p[0] + ", but found \"" + found + "\": " + p[1]);
            }
            n++;
        }
        assertEquals(String.join("\n", wrong), 0, wrong.size());
        assertTrue(n >= atLeast);
    }

    @Test
    public void apache() throws Exception {
        compare("apache", 70);
    }

    @Test
    public void nginx() throws Exception {
        compare("nginx", 30);
    }
}
