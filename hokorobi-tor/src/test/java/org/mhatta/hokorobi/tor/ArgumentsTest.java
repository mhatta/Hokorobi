package org.mhatta.hokorobi.tor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.Test;
import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;
import org.mhatta.hokorobi.report.JsonReport;

public class ArgumentsTest {
    static final String ONION = "a".repeat(56) + ".onion";
    private static final Path DIR = Path.of("d");

    private static void refused(String... args) {
        try {
            Arguments.parse(args, DIR);
            fail(List.of(args).toString());
        } catch (Arguments.UsageException e) {
            // as it should be
        }
    }

    @Test
    public void takesOnionsAndThisMachineOnly() throws Exception {
        assertEquals(ONION, Arguments.parse(new String[] {"scan", ONION.toUpperCase()}, DIR).onion);
        assertEquals(ONION, Arguments.parse(new String[] {"scan", "http://" + ONION + "/"}, DIR).onion);
        assertEquals("www." + ONION, Arguments.parse(new String[] {"token", "www." + ONION}, DIR).onion);
        final Arguments local = Arguments.parse(new String[] {"scan", "--host", "X.onion", "http://127.0.0.1:8080"}, DIR);
        assertNull(local.onion);
        assertEquals(8080, local.local.getPort());
        assertEquals("x.onion", local.hostHeader);

        refused("scan");
        refused("scan", "http://192.168.0.1/");
        refused("scan", "example.com");
        refused("scan", "http://127.0.0.1.example.com/");
        refused("scan", "http://127.0.0.1:99999/");
        refused("scan", "maschqwtr4lqt2pj.onion");
        refused("scan", ONION, ONION);
        refused("scan", "--host", "x", ONION);
        refused("token", "http://127.0.0.1/");
        refused("attack", ONION);
    }

    @Test
    public void takesI2pSites() throws Exception {
        final String b32 = "a".repeat(52) + ".b32.i2p";
        final Arguments a = Arguments.parse(new String[] {"scan", "http://Example.i2p/", "--sam", "[::1]:7000"}, DIR);
        assertEquals("example.i2p", a.i2p);
        assertEquals("example.i2p", a.name());
        assertNull(a.onion);
        assertEquals(7000, a.sam.getPort());
        assertEquals(b32, Arguments.parse(new String[] {"token", b32}, DIR).site());
        assertEquals("127.0.0.1:7656", Arguments.parse(new String[] {"scan", b32}, DIR).sam.toString().replaceFirst(".*/", ""));
        assertEquals("10.0.0.1:7656", Arguments.parse(new String[] {"scan", b32, "--sam", "10.0.0.1"}, DIR).sam.toString().replaceFirst(".*/", ""));

        refused("scan", "short.b32.i2p");
        refused("scan", "example.i2p.example.org");
        refused("scan", "--host", "x", b32);
        refused("scan", "--ports", "22", b32);
        refused("scan", "--key-dir", "/x", b32);
        refused("scan", "--sam", "router.example.org:7656", b32);
        refused("scan", "--sam", "127.0.0.1:0", b32);
        refused("scan", "--sam", "127.0.0.1:7656", ONION);
        refused("compare", b32, "www.example.org");
        refused("scan", "--i2p-dir", "/x", b32);

        assertEquals("[/a, /]", Arguments.parse(new String[] {"audit", "--i2p-dir", "/a/", "--i2p-dir", "/"}, DIR).audit.i2p().toString());
        refused("audit", "--i2p-dir", "a");
    }

    @Test
    public void comparesTwoSitesOfOneOperator() throws Exception {
        final Arguments a = Arguments.parse(new String[] {"compare", "https://WWW.example.org/", "--ports", "2222", ONION}, DIR);
        assertEquals(ONION, a.onion);
        assertEquals("www.example.org", a.other.clearnet);
        assertEquals(ONION + " and www.example.org", a.name());
        assertEquals("[2222]", a.sshPorts.toString());
        assertEquals("[22]", Arguments.parse(new String[] {"compare", ONION, "www.example.org"}, DIR).sshPorts.toString());
        assertEquals("www.example.org", Arguments.parse(new String[] {"token", "www.example.org"}, DIR).clearnet);
        assertEquals("http://127.0.0.1:80", Arguments.parse(new String[] {"compare", ONION, "http://127.0.0.1:80"}, DIR).other.local.toString());

        assertEquals(true, Arguments.parse(new String[] {"token", "--path", "www.example.org"}, DIR).pathOnly);
        refused("scan", "--path", ONION);
        refused("compare");
        refused("compare", ONION);
        refused("compare", ONION, ONION);
        refused("compare", ONION, "www.example.org", "example.org");
        refused("compare", "www.example.org", "www.example.net");
        refused("compare", "--without-token", ONION, "www.example.org");
        for (String s : List.of("192.0.2.1", "server", "server.local", "nas.lan", "x.i2p", "http://www.example.org:8080/", "https://www.example.org/x",
                "-x.example.org", "user@example.org", "maschqwtr4lqt2pj.onion", "http://127.1/", "[2001:db8::1]")) {
            refused("compare", ONION, s);
        }
        final Path dir = Files.createTempDirectory("hokorobi");
        try {
            Files.writeString(dir.resolve("two"), ONION + "\nwww.example.org\n");
            assertEquals("www.example.org", Arguments.parse(new String[] {"compare", "--address-file", dir.resolve("two").toString()}, DIR).other.clearnet);
            refused("scan", "--address-file", dir.resolve("two").toString());
            Files.writeString(dir.resolve("hostname"), ONION + "\n");
            final Arguments k = Arguments.parse(new String[] {"compare", "--key-dir", dir.toString(), "www.example.org", ONION}, DIR);
            assertEquals(true, k.keyDir);
            assertEquals(false, k.other.keyDir);
            refused("compare", "--key-dir", dir.toString(), "b".repeat(56) + ".onion", "www.example.org");
            refused("compare", "--key-dir", dir.toString(), "http://127.0.0.1/", "www.example.org");
        } finally {
            Files.delete(dir.resolve("two"));
            Files.delete(dir.resolve("hostname"));
            Files.delete(dir);
        }
    }

    @Test
    public void readsTheAddressFromAFileOrTheServicesDirectory() throws Exception {
        final Path dir = Files.createTempDirectory("hokorobi");
        final Path hostname = dir.resolve("hostname");
        try {
            Files.writeString(hostname, ONION + "\n");
            assertEquals(ONION, Arguments.parse(new String[] {"token", "--address-file", hostname.toString()}, DIR).onion);
            assertEquals(false, Arguments.parse(new String[] {"scan", "--address-file", hostname.toString()}, DIR).keyDir);
            assertEquals(true, Arguments.parse(new String[] {"scan", "--key-dir", dir.toString()}, DIR).keyDir);
            assertEquals("www." + ONION, Arguments.parse(new String[] {"scan", "--key-dir", dir.toString(), "www." + ONION}, DIR).onion);
            refused("scan", "--address-file", hostname.toString(), ONION);
            refused("scan", "--key-dir", dir.toString(), "b".repeat(56) + ".onion");
            refused("scan", "--key-dir", dir.toString(), "http://127.0.0.1/");
            final InputStream in = System.in;
            try {
                System.setIn(new ByteArrayInputStream((ONION + "\n").getBytes(StandardCharsets.US_ASCII)));
                assertEquals(ONION, Arguments.parse(new String[] {"scan", "--address-file", "-"}, DIR).onion);
            } finally {
                System.setIn(in);
            }
            Files.writeString(hostname, "example.com\n");
            refused("scan", "--key-dir", dir.toString());
        } finally {
            Files.delete(hostname);
            Files.delete(dir);
        }
        refused("scan", "--key-dir", dir.toString(), ONION);
    }

    @Test
    public void comparesWithAReportOnTheSameAddressOnly() throws Exception {
        final Path file = Files.createTempFile("hokorobi", ".json");
        try {
            final Report r = new Report(ONION);
            Main.save(file, JsonReport.of(r));
            assertEquals(ONION, Arguments.parse(new String[] {"scan", "--baseline", file.toString(), ONION}, DIR).known.target());
            refused("scan", "--baseline", file.toString(), "www." + ONION);
            Files.writeString(file, "no report");
            refused("scan", "--baseline", file.toString(), ONION);
        } finally {
            Files.delete(file);
        }
        refused("scan", "--baseline", file.toString(), ONION);
        // The first of a series
        Arguments.parse(new String[] {"scan", "--baseline", file.toString(), "--save", file.toString(), ONION}, DIR);
    }

    @Test
    public void theExitStatusTellsAnIncompleteScan() throws Exception {
        final Arguments a = Arguments.parse(new String[] {"scan", ONION}, DIR);
        final Report r = new Report(ONION);
        assertEquals(0, Main.status(r, a));
        r.notChecked("a limit");
        assertEquals(0, Main.status(r, a));
        r.failed("a page");
        assertEquals(3, Main.status(r, a));
        assertEquals(0, Main.status(r, Arguments.parse(new String[] {"scan", "--allow-incomplete", ONION}, DIR)));
        r.add(new Finding("web.x", Severity.MEDIUM, "t", "/", "", "a"));
        assertEquals(1, Main.status(r, a));
    }

    @Test
    public void saysBeforeTheScanThatAReportCannotBeSaved() {
        refused("scan", "--save", "/nonexistent/x.json", ONION);
        refused("scan", "--save", System.getProperty("java.io.tmpdir"), ONION);
    }

    @Test
    public void tooManyToListCountFromFailOnUp() throws Exception {
        final Report r = new Report(ONION);
        for (int i = 0; i < 60; i++) {
            r.add(new Finding("web.x", Severity.LOW, "t" + i, "/", "", "a"));
        }
        assertEquals(0, Main.status(r, Arguments.parse(new String[] {"scan", ONION}, DIR)));
        assertEquals(1, Main.status(r, Arguments.parse(new String[] {"scan", "--fail-on", "low", ONION}, DIR)));
    }

    @Test
    public void saysWhenNoBridgeCanBeUsed() throws Exception {
        Main.checkBridges(0, 0, 0);
        Main.checkBridges(2, 1, 1);
        try {
            Main.checkBridges(2, 2, 0);
            fail();
        } catch (Main.NoScanException e) {
            // as it should be
        }
    }

    @Test
    public void anAuditTakesItsOwnOptionsAndNoAddress() throws Exception {
        final Arguments a = Arguments.parse(new String[] {"audit", "--torrc", "/a", "--torrc", "/b", "--service-ports", "80,8080", "--search", "/c",
            "--format", "json", "--fail-on", "high"}, DIR);
        assertEquals(java.util.List.of("/a", "/b"), a.audit.torrc());
        assertEquals(java.util.List.of(80, 8080), a.audit.servicePorts());
        assertEquals("audit of this server", a.name());
        refused("audit", ONION);
        refused("audit", "--without-token");
        refused("audit", "--torrc", "relative");
        refused("audit", "--root", "/nonexistent");
        refused("scan", "--torrc", "/a", ONION);
        // A report on something else is nothing to compare with
        final Path file = Files.createTempFile("hokorobi", ".json");
        try {
            Main.save(file, JsonReport.of(new Report(ONION)));
            refused("audit", "--baseline", file.toString());
            Main.save(file, JsonReport.of(new Report("audit of this server")));
            Arguments.parse(new String[] {"audit", "--baseline", file.toString()}, DIR);
        } finally {
            Files.delete(file);
        }
    }

    @Test
    public void helpAndVersionNeedNoAddress() throws Exception {
        assertEquals(Arguments.Command.HELP, Arguments.parse(new String[0], DIR).command);
        assertEquals(Arguments.Command.HELP, Arguments.parse(new String[] {"scan", "--help"}, DIR).command);
        assertEquals(Arguments.Command.VERSION, Arguments.parse(new String[] {"--version"}, DIR).command);
    }

    @Test
    public void readsOptions() throws Exception {
        final Path secrets = Files.createTempFile("hokorobi", "");
        final Path auth = Files.createTempFile("hokorobi", "");
        try {
            Files.writeString(secrets, "192.0.2.1\n\n  mail.example.com \n");
            Files.writeString(auth, "b".repeat(56) + ":descriptor:x25519:" + "C".repeat(52) + "\n"
                    + "a".repeat(56) + ":descriptor:x25519:" + "D".repeat(52) + "\n");
            final Arguments a = Arguments.parse(new String[] {"scan", "--ports", "22,80", "--fail-on", "low", "--format", "json",
                "--timeout", "5", "--secrets-file", secrets.toString(), "--client-auth-file", auth.toString(), ONION}, DIR);
            assertEquals(List.of(22, 80), a.options.ports());
            assertEquals(List.of("192.0.2.1", "mail.example.com"), a.options.secrets());
            assertEquals(5000, a.options.timeoutMillis());
            assertEquals(Severity.LOW, a.failOn);
            assertEquals(false, a.withoutToken);
            assertEquals(true, Arguments.parse(new String[] {"scan", "--without-token", ONION}, DIR).withoutToken);
            assertEquals("D".repeat(52), a.clientAuthKey);
            assertEquals(List.of(), Arguments.parse(new String[] {"scan", "--ports", "none", ONION}, DIR).options.ports());
            refused("scan", "--client-auth-file", secrets.toString(), ONION);
            refused("scan", "--ports", "0", ONION);
            refused("scan", "--fail-on", "never", ONION);
            refused("scan", ONION, "--timeout");
            Files.writeString(secrets, "# mine\nweb.software\nport.open port 22\nown-secret http://x/*\n");
            refused("scan", "--accept-file", auth.toString(), ONION);
            refused("scan", "--bridges-file", auth.toString(), ONION);
            Arguments.parse(new String[] {"scan", "--accept-file", secrets.toString(), ONION}, DIR);
            Files.writeString(auth, "# from BridgeDB\nBridge obfs4 192.0.2.2:443 4A2F8C1E9B7D3A5F6E0C2B4D8A1F3E5C7B9D0A2E cert=x iat-mode=0\n"
                    + "192.0.2.1:443\n");
            assertEquals(2, Arguments.parse(new String[] {"scan", "--bridges-file", auth.toString(), ONION}, DIR).bridges.size());
            Files.writeString(secrets, "\u5c71\u7530\n");
            Arguments.parse(new String[] {"scan", "--secrets-file", secrets.toString(), ONION}, DIR);
            Files.writeString(secrets, "\u5c71\n");
            refused("scan", "--secrets-file", secrets.toString(), ONION);
            Files.writeString(secrets, "abc\n");
            refused("scan", "--secrets-file", secrets.toString(), ONION);
        } finally {
            Files.delete(secrets);
            Files.delete(auth);
        }
    }
}
