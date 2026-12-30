package org.mhatta.hokorobi.audit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.report.TextReport;

public class I2pTest {
    private static final String JAVA = "/var/lib/i2p/i2p-config";
    private static final String TUNNEL = "name=My site\ntype=httpserver\ntargetHost=127.0.0.1\ntargetPort=8080\nspoofedHost=example.i2p\n"
            + "privKeyFile=eepsite/eepPriv.dat\nstartOnLoad=true\n";
    private static final String KEY = "public part, sixty-four bytes of it, as random as they can be: 1234567890" + "k".repeat(600);

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();
    private Path root;

    /** A server with a site on Java I2P, where all is well. */
    @Before
    public void goodServer() throws IOException {
        root = folder.getRoot().toPath();
        file("/etc/passwd", "root:x:0:0::/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/false\ni2psvc:x:110:110::/var/lib/i2p:/bin/false\n");
        file("/etc/nftables.conf", "table inet f {\n chain o {\n  type filter hook output priority 0; policy accept;\n  meta skuid 33 reject\n }\n}\n");
        file("/etc/nginx/nginx.conf", "user www-data;\nhttp {\n include /etc/nginx/sites-enabled/*;\n}\n");
        file("/etc/nginx/sites-enabled/i2p", "server {\n listen 127.0.0.1:8080;\n server_name example.i2p;\n root /var/www/i2p;\n}\n");
        file("/var/www/i2p/index.html", "<p>Hello");
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", "# NOTE: ...\n" + TUNNEL);
        file(JAVA + "/clients.config.d/00-console.config", "clientApp.0.args=7657 ::1,127.0.0.1 ./webapps/\n"
                + "clientApp.0.main=net.i2p.router.web.RouterConsoleRunner\nclientApp.0.startOnLoad=true\n");
        file(JAVA + "/router.config", "i2cp.port=7654\n");
        file(JAVA + "/eepsite/eepPriv.dat", KEY);
        mode(JAVA + "/eepsite/eepPriv.dat", "rw-------");
        listening("0100007F:1F90");
    }

    private void file(String path, String text) throws IOException {
        final Path p = root.resolve(path.substring(1));
        Files.createDirectories(p.getParent());
        Files.writeString(p, text, StandardCharsets.ISO_8859_1);
    }

    private void mode(String path, String mode) throws IOException {
        Files.setPosixFilePermissions(root.resolve(path.substring(1)), PosixFilePermissions.fromString(mode));
    }

    private void tunnel(String more) throws IOException {
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", TUNNEL + more);
    }

    private void listening(String... at) throws IOException {
        final StringBuilder b = new StringBuilder("  sl  local_address\n");
        for (String s : at) {
            b.append("   0: ").append(s).append(" 00000000:0000 0A 00000000:00000000 00:00000000 00000000 33 0 1 1 0 100 0 0 10 0\n");
        }
        file("/proc/net/tcp", b.toString());
    }

    private Report audit(String... dirs) {
        final Report r = new Report("test");
        try {
            Audit.run(new Audit.Settings(root, List.of(), List.of(), List.of(), List.of(dirs)), r);
        } catch (Audit.NoServiceException e) {
            throw new AssertionError(e.getMessage(), e);
        }
        return r;
    }

    private static String ids(Report r) {
        return r.groups().stream().map(g -> g.finding().severity() + " " + g.finding().id()).distinct().sorted().collect(Collectors.joining(", "));
    }

    private Report expect(String ids) {
        final Report r = audit();
        assertEquals(TextReport.of(r), ids, ids(r));
        assertTrue(TextReport.of(r), r.isComplete());
        assertFalse(TextReport.of(r), TextReport.of(r).matches("(?s).*\\b(HiddenServicePort|Tor connects|past Tor|onion service'?s? (a|is|and|on)|onion address)\\b.*"));
        return r;
    }

    @Test
    public void aGoodServerHasNoFindings() {
        final Report r = expect("");
        assertEquals(Integer.valueOf(1), r.counts().get("I2P tunnels to servers"));
    }

    @Test
    public void aStandardTunnelBeforeAWebSite() throws IOException {
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", TUNNEL.replace("httpserver", "server"));
        expect("LOW i2p.tunnel-type");
        // IRC and others have no use for the other kind
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", TUNNEL.replace("httpserver", "ircserver").replace("8080", "6667"));
        assertEquals("", ids(audit()));
    }

    @Test
    public void whereATunnelLeads() throws IOException {
        tunnel("option.targetForPort.443=192.168.1.5:443\n");
        assertEquals("LOW i2p.tunnel-target", ids(audit()));
        tunnel("option.targetForPort.443=www.example.org:443\n");
        assertEquals("MEDIUM i2p.tunnel-target", ids(audit()));
        tunnel("option.targetForPort.443=nonsense\n");
        assertFalse(audit().isComplete());
    }

    @Test
    public void theConsole() throws IOException {
        final String f = JAVA + "/clients.config.d/00-console.config";
        final String console = "clientApp.0.main=net.i2p.router.web.RouterConsoleRunner\nclientApp.0.args=";
        file(f, console + "7657 0.0.0.0 ./webapps/\n");
        expect("HIGH i2p.console");
        file(f, console + "-s 7667 192.168.1.5 ./webapps/\n");
        expect("LOW i2p.console");
        file(f, console + "7657 ::1 -s 7667 0.0.0.0 ./webapps/\n");
        expect("HIGH i2p.console");
        file(JAVA + "/router.config", "routerconsole.auth.enable=true\n");
        expect("LOW i2p.console");
        file(f, console + "7657\n"); // its default is this machine
        expect("");
        file(f, console + "7657 0.0.0.0\nclientApp.0.startOnLoad=false\n");
        expect("");
    }

    @Test
    public void aWayFromTheSiteToTheConsole() throws IOException {
        file("/etc/nginx/sites-enabled/i2p", "server {\n listen 127.0.0.1:8080;\n server_name example.i2p;\n location /console/ { proxy_pass http://127.0.0.1:7657/; }\n}\n");
        assertEquals("HIGH i2p.console", ids(audit()));
        file("/etc/nginx/sites-enabled/i2p", "server {\n listen 127.0.0.1:8080;\n server_name example.i2p;\n}\n");
        file(JAVA + "/i2ptunnel.config.d/01-x-i2ptunnel.config", "name=x\ntype=server\ntargetHost=localhost\ntargetPort=7657\nprivKeyFile=x.dat\n");
        assertEquals("HIGH i2p.console", ids(audit()));
    }

    @Test
    public void otherEntrances() throws IOException {
        file(JAVA + "/clients.config.d/01-sam.config", "clientApp.0.main=net.i2p.sam.SAMBridge\nclientApp.0.args=sam.keys 0.0.0.0 7656 i2cp.tcp.host=127.0.0.1 i2cp.tcp.port=7654\n");
        file(JAVA + "/i2ptunnel.config.d/02-proxy-i2ptunnel.config", "name=I2P HTTP Proxy\ntype=httpclient\ninterface=0.0.0.0\nlistenPort=4444\n");
        final Report r = expect("MEDIUM i2p.interface");
        assertEquals(2, r.groups().size());
        file(JAVA + "/router.config", "i2cp.tcp.bindAllInterfaces=true\n");
        assertEquals(3, audit().groups().size());
    }

    @Test
    public void aBridgeWithItsDefaults() throws IOException {
        file(JAVA + "/clients.config.d/01-sam.config", "clientApp.0.main=net.i2p.sam.SAMBridge\nclientApp.0.args=i2cp.tcp.port=7654\n");
        expect("");
        file(JAVA + "/clients.config.d/01-sam.config", "clientApp.0.main=net.i2p.sam.SAMBridge\n");
        expect("");
    }

    @Test
    public void whoMayReadTheKeyAndCopiesOfIt() throws IOException {
        for (Path p = root.resolve("var/lib/i2p/i2p-config/eepsite"); !p.equals(root.getParent()); p = p.getParent()) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        mode(JAVA + "/eepsite/eepPriv.dat", "rw-r--r--");
        expect("HIGH i2p.key-permissions");
        mode(JAVA + "/eepsite/eepPriv.dat", "rw-------");
        file("/home/a/old.dat", KEY);
        file("/home/a/other.dat", "x" + KEY.substring(1)); // of the same size
        expect("MEDIUM key.copy");
        file("/var/www/i2p/k.bin", KEY);
        final Report r = expect("HIGH key.copy, MEDIUM key.copy");
        assertFalse(TextReport.of(r), TextReport.of(r).contains("sixty"));
    }

    /* In ~/.i2p, where copies are looked for */
    @Test
    public void theBackupThatTheRouterMakes() throws IOException {
        final String dir = "/home/a/.i2p";
        final String backup = dir + "/i2ptunnel-keyBackup/abcdef.b32.i2p-1700000000000.dat";
        file(dir + "/i2ptunnel.config.d/00-site-i2ptunnel.config", "name=site\ntype=httpserver\ntargetHost=127.0.0.1\ntargetPort=8080\nprivKeyFile=eepsite/k.dat\n");
        file(dir + "/eepsite/k.dat", KEY);
        file(backup, KEY);
        mode(dir + "/eepsite/k.dat", "rw-------");
        mode(backup, "rw-------");
        assertFalse(ids(audit(dir)), ids(audit(dir)).contains("key.copy"));
        for (Path p = root.resolve(backup.substring(1)).getParent(); !p.equals(root.getParent()); p = p.getParent()) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        mode(backup, "rw-r--r--");
        assertTrue(ids(audit(dir)), ids(audit(dir)).contains("MEDIUM key.copy"));
        mode(backup, "rw-------");
        file("/home/b/i2ptunnel-keyBackup/k.dat", KEY);
        assertTrue(ids(audit(dir)), ids(audit(dir)).contains("MEDIUM key.copy"));
    }

    @Test
    public void theOldFileAndTunnelsThatWereNeverUsed() throws IOException {
        final Path dir = root.resolve("var/lib/i2p/i2p-config/i2ptunnel.config.d");
        Files.delete(dir.resolve("00-site-i2ptunnel.config"));
        Files.delete(dir);
        final String numbered = TUNNEL.replaceAll("(?m)^", "tunnel.0.").replaceAll("tunnel.0.$", "");
        final String unused = "tunnel.1.type=httpserver\ntunnel.1.targetHost=127.0.0.1\ntunnel.1.targetPort=7658\ntunnel.1.privKeyFile=none.dat\ntunnel.1.startOnLoad=false\n";
        file(JAVA + "/i2ptunnel.config", numbered.replace("type=httpserver", "type=server") + unused);
        final Report r = expect("LOW i2p.tunnel-type");
        assertEquals(Integer.valueOf(1), r.counts().get("I2P tunnels to servers"));
    }

    @Test
    public void rulesAndOtherSitesOfTheWebServer() throws IOException {
        file("/etc/nginx/sites-enabled/i2p", "server {\n listen 127.0.0.1:8080;\n server_name example.i2p;\n location /status { stub_status; allow 127.0.0.1; deny all; }\n}\n");
        expect("MEDIUM nginx.local-access");
        listening("00000000:1F90");
        file("/etc/nginx/sites-enabled/i2p", "server {\n listen 8080;\n server_name example.i2p;\n}\n");
        expect("HIGH listen.public");
    }

    @Test
    public void aTunnelThatDecidesOnTheName() throws IOException {
        file("/etc/nginx/sites-enabled/www", "server {\n listen 127.0.0.1:8080;\n server_name www.example.org;\n}\n");
        expect(""); // spoofedHost
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", TUNNEL.replace("spoofedHost=example.i2p\n", ""));
        expect("MEDIUM nginx.shared-port");
        file(JAVA + "/i2ptunnel.config.d/00-site-i2ptunnel.config", TUNNEL.replace("example.i2p", "mysite.i2p"));
        expect(""); // the first is ours
        file("/etc/nginx/sites-enabled/a", "server {\n listen 127.0.0.1:8080;\n server_name www.example.com;\n}\n");
        expect("HIGH nginx.shared-port");
        // An onion service at the same port asks for any
        tunnel("");
        file("/etc/tor/torrc", "HiddenServiceDir /var/lib/tor/x\nHiddenServicePort 80 127.0.0.1:8080\nHSLayer2Nodes A\n");
        assertEquals("HIGH nginx.shared-port", ids(audit()));
    }

    private void i2pd(String conf, String tunnels) throws IOException {
        for (String f : List.of("/i2ptunnel.config.d/00-site-i2ptunnel.config", "/clients.config.d/00-console.config", "/router.config")) {
            Files.deleteIfExists(root.resolve((JAVA + f).substring(1)));
        }
        Files.deleteIfExists(root.resolve((JAVA + "/i2ptunnel.config.d").substring(1)));
        Files.deleteIfExists(root.resolve((JAVA + "/clients.config.d").substring(1)));
        file("/etc/i2pd/i2pd.conf", conf);
        file("/etc/i2pd/tunnels.conf.d/site.conf", tunnels);
        file("/var/lib/i2pd/site.dat", KEY);
        mode("/var/lib/i2pd/site.dat", "rw-------");
    }

    @Test
    public void i2pd() throws IOException {
        final String site = "[site]\ntype = http\nhost = 127.0.0.1\nport = 8080\nkeys = site.dat\n";
        i2pd("ipv4 = true\n[http]\naddress = 127.0.0.1\n", site);
        file("/etc/i2pd/tunnels.conf", "[irc]\ntype = client\naddress = 127.0.0.1\nport = 6668\ndestination = irc.example.i2p\n");
        assertEquals(Integer.valueOf(1), expect("").counts().get("I2P tunnels to servers"));
        i2pd("ipv4 = true\n[http]\naddress = 0.0.0.0\n[sam]\naddress = 0.0.0.0\n", site.replace("type = http", "type = server"));
        expect("HIGH i2p.console, LOW i2p.tunnel-type, MEDIUM i2p.interface");
        i2pd("http.address = 0.0.0.0\nhttp.auth = true\nsam.address = 0.0.0.0\nsam.enabled = false\n", site);
        expect("LOW i2p.console");
        i2pd("[http]\nenabled = false\naddress = 0.0.0.0\n", site);
        file("/home/a/copy", KEY);
        expect("MEDIUM key.copy");
    }

    @Test
    public void i2pdConnectsFromManyAddresses() throws IOException {
        final String site = "[site]\ntype = http\nhost = 127.0.0.1\nport = 8080\nkeys = site.dat\n";
        final String status = "server {\n listen 127.0.0.1:8080;\n location /status { stub_status; allow %s; deny all; }\n}\n";
        i2pd("", site);
        file("/etc/nginx/sites-enabled/i2p", String.format(status, "127.0.0.1"));
        expect(""); // no visitor has this one
        file("/etc/nginx/sites-enabled/i2p", String.format(status, "127.0.0.0/8"));
        expect("MEDIUM nginx.local-access");
        i2pd("", site + "enableuniquelocal = false\n");
        file("/etc/nginx/sites-enabled/i2p", String.format(status, "127.0.0.1"));
        expect("MEDIUM nginx.local-access");
    }

    @Test
    public void aDirectoryThatWasNamed() throws IOException {
        file("/opt/r/i2ptunnel.config", "tunnel.0.type=server\ntunnel.0.name=a\ntunnel.0.targetHost=::1\ntunnel.0.targetPort=80\n");
        assertEquals("LOW i2p.tunnel-type", ids(audit("/opt/r")));
        file("/opt/d/tunnels.conf", "[a]\ntype = server\nhost = ::1\nport = 80\nkeys = a.dat\n");
        assertEquals("LOW i2p.tunnel-type", ids(audit("/opt/d")));
        try {
            Audit.run(new Audit.Settings(root, List.of(), List.of(), List.of(), List.of("/opt")), new Report("test"));
            fail();
        } catch (Audit.NoServiceException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("/opt: no settings of an I2P router"));
        }
    }
}
