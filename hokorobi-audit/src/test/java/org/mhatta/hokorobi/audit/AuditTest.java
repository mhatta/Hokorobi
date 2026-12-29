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

/** Servers made of files: each mistake is found, and what is right is left alone. */
public class AuditTest {
    private static final String ONION = "a".repeat(55) + "d.onion";
    private static final String KEY = "== ed25519v1-secret: type0 ==\0\0\0" + "k".repeat(64);
    private static final String NONE = "";

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();
    private Path root;

    /** A server where all is well. */
    @Before
    public void goodServer() throws IOException {
        root = folder.getRoot().toPath();
        file("/etc/tor/torrc", "HiddenServiceDir /var/lib/tor/site/\nHiddenServicePort 80 127.0.0.1:8080\nHSLayer2Nodes A,B\n");
        file("/var/lib/tor/site/hs_ed25519_secret_key", KEY);
        mode("/var/lib/tor/site/hs_ed25519_secret_key", "rw-------");
        mode("/var/lib/tor/site", "rwx------");
        file("/etc/passwd", "root:x:0:0::/root:/bin/sh\nwww-data:x:33:33::/var/www:/bin/false\ndebian-tor:x:110:110::/var/lib/tor:/bin/false\n");
        file("/etc/nftables.conf", "table inet f {\n chain o {\n  type filter hook output priority 0; policy accept;\n"
                + "  tcp dport { 80, 443 } meta skuid 33 reject\n }\n}\n");
        file("/etc/apache2/envvars", "export APACHE_RUN_USER=www-data\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n");
        file("/etc/apache2/apache2.conf", "User ${APACHE_RUN_USER}\nInclude mods-enabled/*.load\nInclude mods-enabled/*.conf\nInclude ports.conf\n"
                + "<Directory />\n Require all denied\n</Directory>\nIncludeOptional sites-enabled/*.conf\n");
        file("/etc/apache2/mods-enabled/mpm.load", "LoadModule mpm_event_module x.so\n");
        file("/etc/apache2/ports.conf", "Listen 127.0.0.1:8080\n<IfModule ssl_module>\n Listen 443\n</IfModule>\n");
        file("/etc/apache2/sites-available/onion.conf", "<VirtualHost 127.0.0.1:8080>\n ServerName " + ONION
                + "\n DocumentRoot /var/www/onion\n</VirtualHost>\n");
        Files.createDirectories(root.resolve("etc/apache2/sites-enabled"));
        Files.createSymbolicLink(root.resolve("etc/apache2/sites-enabled/onion.conf"), Path.of("../sites-available/onion.conf"));
        file("/var/www/onion/index.html", "<p>Hello");
        sockets("0100007F:1F90 0A 33");
    }

    private void file(String path, String text) throws IOException {
        final Path p = root.resolve(path.substring(1));
        Files.createDirectories(p.getParent());
        Files.writeString(p, text, StandardCharsets.ISO_8859_1);
    }

    private void more(String path, String text) throws IOException {
        file(path, Files.readString(root.resolve(path.substring(1))) + text);
    }

    private void mode(String path, String mode) throws IOException {
        Files.setPosixFilePermissions(root.resolve(path.substring(1)), PosixFilePermissions.fromString(mode));
    }

    /* "LOCAL STATE UID", or with the other side after it */
    private void sockets(String... lines) throws IOException {
        final StringBuilder b = new StringBuilder("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n");
        int n = 0;
        for (String s : lines) {
            final String[] p = s.split(" ");
            b.append("   ").append(n++).append(": ").append(p[0]).append(' ').append(p.length > 3 ? p[3] : "00000000:0000").append(' ')
                    .append(p[1]).append(" 00000000:00000000 00:00000000 00000000 ").append(p[2]).append(" 0 1 1 0 100 0 0 10 0\n");
        }
        file("/proc/net/tcp", b.toString());
    }

    /* Someone else than who runs the tests: who owns the key counts as tor's user */
    private int other() throws IOException {
        return Files.getAttribute(root, "unix:uid").equals(4001) ? 4002 : 4001;
    }

    private Report audit(Integer... servicePorts) {
        final Report r = new Report("test");
        try {
            Audit.run(new Audit.Settings(root, List.of(), List.of(servicePorts), List.of(), List.of()), r);
        } catch (Audit.NoServiceException e) {
            throw new AssertionError(e.getMessage(), e);
        }
        return r;
    }

    private static String ids(Report r) {
        return r.groups().stream().map(g -> g.finding().severity() + " " + g.finding().id()).distinct().sorted().collect(Collectors.joining(", "));
    }

    private void expect(String ids) {
        final Report r = audit();
        assertEquals(TextReport.of(r), ids, ids(r));
        assertTrue(TextReport.of(r), r.isComplete());
    }

    @Test
    public void aGoodServerHasNoFindings() {
        expect(NONE);
    }

    @Test
    public void singleOnion() throws IOException {
        more("/etc/tor/torrc", "SocksPort 0\nhiddenservicenonanonymousmode 1\nHiddenServiceSingleHopMode 1\n");
        expect("HIGH torrc.single-onion");
    }

    @Test
    public void aRelayBesideTheService() throws IOException {
        file("/etc/tor/instances/relay/torrc", "ORPort 9001 # public\n");
        expect("MEDIUM torrc.relay");
        file("/etc/tor/instances/relay/torrc", "#ORPort 9001\nORPort 0\n");
        expect(NONE);
    }

    @Test
    public void torrcIncludesAndContinues() throws IOException {
        file("/etc/tor/torrc", "%include /etc/tor/torrc.d/*.conf\nHSLayer2Nodes A\n");
        file("/etc/tor/torrc.d/a.conf", "HiddenServiceDir \"/var/lib/tor/site\"\nHiddenServicePort 80 \\\n# in between\n unix:/run/web.sock\n");
        file("/etc/tor/torrc.d/b.conf", "HiddenServicePort 22 ssh.example.org:22\nORPort \\\n 9001");
        final Report r = audit();
        assertEquals("MEDIUM torrc.port-target, MEDIUM torrc.relay", ids(r));
    }

    @Test
    public void whoMayReadTheKey() throws IOException {
        mode("/var/lib/tor/site/hs_ed25519_secret_key", "rw-r--r--");
        expect(NONE); // the directory is closed
        for (Path p = root.resolve("var/lib/tor/site"); !p.equals(root.getParent()); p = p.getParent()) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
        expect("HIGH torrc.key-permissions");
        mode("/var/lib/tor/site/hs_ed25519_secret_key", "rw-r-----");
        expect("MEDIUM torrc.key-permissions");
    }

    @Test
    public void whereTheServerListens() throws IOException {
        file("/etc/apache2/sites-available/onion.conf", "<VirtualHost *:8080>\n ServerName " + ONION + "\n DocumentRoot /var/www/onion\n</VirtualHost>\n");
        expect(NONE);
        sockets("00000000:1F90 0A 33");
        expect("HIGH listen.public");
        sockets("0501A8C0:1F90 0A 33"); // 192.168.1.5
        expect("MEDIUM listen.public");
        // From the settings alone
        Files.delete(root.resolve("proc/net/tcp"));
        expect(NONE);
        file("/etc/apache2/ports.conf", "Listen 8080\n");
        expect("HIGH listen.public");
    }

    @Test
    public void aSiteBoundToLoopbackIsNotPublic() throws IOException {
        // The port is, but others get another site there
        file("/etc/apache2/ports.conf", "Listen 8080\n");
        file("/etc/apache2/sites-enabled/public.conf", "<VirtualHost *:8080>\n ServerName www.example.org\n DocumentRoot /var/www/public\n</VirtualHost>\n");
        sockets("00000000:1F90 0A 33");
        expect(NONE);
    }

    @Test
    public void serverStatus() throws IOException {
        file("/etc/apache2/mods-enabled/status.conf", "<IfModule mod_status.c>\n<Location \"/server-status\">\n SetHandler server-status\n Require local\n"
                + "</Location>\n</IfModule>\n");
        expect(NONE); // the module is not loaded
        file("/etc/apache2/mods-enabled/status.load", "LoadModule status_module x.so\n");
        expect("HIGH apache.local-access");
        final String site = Files.readString(root.resolve("etc/apache2/sites-available/onion.conf"));
        file("/etc/apache2/sites-available/onion.conf", site.replace("</V", "<Location /server-status>\n Require all denied\n</Location>\n</V"));
        expect(NONE);
    }

    @Test
    public void rulesForLocalClients() throws IOException {
        final String[] open = {"Require local", "Require ip 10.0.0.0/8 127.0.0.1", "Require host localhost",
            "Order deny,allow\nDeny from all\nAllow from 127.0.0.0/255.0.0.0 ::1", "<RequireAny>\nRequire local\nRequire valid-user\n</RequireAny>",
            "<RequireAll>\nRequire all granted\nRequire local\n</RequireAll>", "Require expr %{REMOTE_ADDR} == '127.0.0.1'",
            "require \\\n local"};
        final String[] closed = {"Require ip ::1", "Require all denied", "Require valid-user", "Require ip 10.0.0.0/8", "Require all granted",
            "<RequireAll>\nRequire local\nRequire valid-user\n</RequireAll>", "# Require local", "Require not ip 127.0.0.1",
            "<IfModule mod_nothing.c>\nRequire local\n</IfModule>"};
        for (String s : open) {
            file("/etc/apache2/mods-enabled/x.conf", "<Location /x>\n" + s + "\n</Location>\n");
            expect("MEDIUM apache.local-access");
        }
        for (String s : closed) {
            file("/etc/apache2/mods-enabled/x.conf", "<Location /x>\n" + s + "\n</Location>\n");
            expect(NONE);
        }
    }

    @Test
    public void rulesThatVisitorsDoNotMeet() throws IOException {
        file("/etc/apache2/mods-enabled/x.conf", "<Directory /srv/elsewhere>\n Require local\n</Directory>\n");
        file("/etc/apache2/sites-enabled/other.conf", "<VirtualHost *:9090>\n<Location /x>\n Require local\n</Location>\n</VirtualHost>\n");
        expect(NONE);
        file("/etc/apache2/mods-enabled/x.conf", "Alias /y /srv/elsewhere/y\n<Directory /srv/elsewhere>\n Require local\n</Directory>\n");
        expect("MEDIUM apache.global-alias, MEDIUM apache.local-access");
        file("/etc/apache2/mods-enabled/x.conf", "Alias /icons/ /usr/share/apache2/icons/\n");
        expect(NONE);
    }

    @Test
    public void htaccess() throws IOException {
        file("/var/www/onion/admin/.htaccess", "Require local\n");
        expect("MEDIUM apache.local-access");
        file("/var/www/onion/admin/.htaccess", "Require valid-user\n");
        expect(NONE);
    }

    @Test
    public void clearnetSitesAtTheSamePort() throws IOException {
        file("/etc/apache2/sites-enabled/z.conf", "<VirtualHost 127.0.0.1:8080>\n ServerName www.example.org\n</VirtualHost>\n");
        expect("MEDIUM apache.shared-port");
        file("/etc/apache2/sites-enabled/a.conf", "<VirtualHost 127.0.0.1:8080>\n ServerName www.example.org:80\n</VirtualHost>\n");
        expect("HIGH apache.shared-port");
    }

    @Test
    public void whatApacheFetches() throws IOException {
        final String[] out = {"ProxyPass /a https://cdn.example.org/a", "RewriteRule ^/b(.*) http://203.0.113.5/$1 [P,L]"};
        for (String s : out) {
            file("/etc/apache2/mods-enabled/p.conf", s + "\n");
            expect("MEDIUM outbound.proxy");
        }
        file("/etc/apache2/mods-enabled/p.conf", "ProxyPass /a http://10.0.0.5/\nProxyPass /c http://app:3000/\nProxyPass /d !\nRewriteRule ^/b https://example.org/ [R]\n");
        expect(NONE);
        file("/etc/apache2/mods-enabled/p.conf", "SSLUseStapling on\n");
        expect("LOW outbound.stapling");
    }

    private void nginx(String server) throws IOException {
        Files.delete(root.resolve("etc/apache2/apache2.conf"));
        file("/etc/nginx/nginx.conf", "user www-data;\nhttp {\n include /etc/nginx/sites/*;\n upstream app { server 127.0.0.1:3000; }\n}\n");
        file("/etc/nginx/sites/onion", server);
        file("/etc/apache2/apache2.conf", "Listen 9090\n");
    }

    @Test
    public void nginxRules() throws IOException {
        final String start = "server { listen 127.0.0.1:8080; server_name " + ONION + "; root /var/www/onion;\n";
        nginx(start + "}\n");
        expect(NONE);
        final String[] open = {"location /s { stub_status; allow 127.0.0.1; deny all; }", "location ~ \"^/a{2}\" { allow 127.0.0.1; deny all; }",
            "allow 127.0.0.0/8; deny all;", "location /a { satisfy any; auth_basic x; allow 127.0.0.1; deny all; }",
            "location /a { if ($remote_addr = 127.0.0.1) { return 200; } }"};
        final String[] closed = {"location /s { allow ::1; deny all; }", "location /s { deny all; }", "location /a { auth_basic x; allow 127.0.0.1; deny all; }",
            "location /a { allow 10.0.0.0/8; deny all; }", "# allow 127.0.0.1; deny all;\n",
            "location /l { content_by_lua_block { if x then allow = \"127.0.0.1\"; end } deny all; }"};
        for (String s : open) {
            file("/etc/nginx/sites/onion", start + s + "}\n");
            expect("MEDIUM nginx.local-access");
        }
        for (String s : closed) {
            file("/etc/nginx/sites/onion", start + s + "}\n");
            expect(NONE);
        }
    }

    @Test
    public void nginxSharedAndFetching() throws IOException {
        nginx("server { listen 127.0.0.1:8080; server_name " + ONION + "; ssl_stapling on; location / { proxy_pass https://x.example.org; } }\n"
                + "server { listen 127.0.0.1:8080 default_server; server_name example.org; }\n");
        expect("HIGH nginx.shared-port, LOW outbound.stapling, MEDIUM outbound.proxy");
    }

    @Test
    public void followsAProxyToTheServerBehindIt() throws IOException {
        nginx("server { listen 127.0.0.1:8080; server_name _; location / { proxy_pass http://app/x; } location /p { proxy_pass http://localhost:9090; } }\n");
        file("/etc/apache2/apache2.conf", "Listen 9090\n<Location /x>\nRequire local\n</Location>\n");
        file("/etc/grafana/grafana.ini", "[auth.proxy]\nenabled = true ; yes\nwhitelist = 127.0.0.1\n[auth.anonymous]\n;enabled = true\n");
        sockets("0100007F:1F90 0A 33", "00000000:0BB8 0A 40", "0100007F:2382 0A 33");
        expect("HIGH grafana.auth-proxy, HIGH listen.public, MEDIUM apache.local-access");
    }

    @Test
    public void haproxy() throws IOException {
        file("/etc/tor/torrc", "HiddenServiceDir /var/lib/tor/site\nHiddenServicePort 80 127.0.0.1:7000\nHSLayer3Nodes A\nHSLayer2Nodes A\n");
        file("/etc/haproxy/haproxy.cfg", "defaults\n mode http\nfrontend f\n bind 127.0.0.1:7000\n acl inside src -f x 127.0.0.0/8 10.0.0.0/8\n"
                + " stats enable\nbackend b\n server s 127.0.0.1:8080 check\n");
        sockets("0100007F:1F90 0A 33", "0100007F:1B58 0A 33");
        file("/etc/apache2/mods-enabled/x.conf", "<Location /x>\nRequire local\n</Location>\n");
        final Report r = audit();
        assertEquals("MEDIUM apache.local-access, MEDIUM haproxy.stats", ids(r)); // "-f x" is a file, not an address
        file("/etc/haproxy/haproxy.cfg", "frontend f\n bind 127.0.0.1:7000\n http-request deny if !{ src 127.0.0.1 }\n stats enable\n stats auth a:b\n");
        expect("MEDIUM haproxy.local-access");
    }

    @Test
    public void phpStatus() throws IOException {
        file("/etc/php/8.3/fpm/pool.d/www.conf", "[www]\nuser = www-data\n;pm.status_path = /s\npm.status_path = /status\n");
        expect(NONE);
        file("/etc/apache2/mods-enabled/php.conf", "<FilesMatch \\.php$>\nSetHandler \"proxy:unix:/run/php.sock|fcgi://localhost\"\n</FilesMatch>\n");
        expect("LOW php.status-path");
    }

    @Test
    public void sshHostKeys() throws IOException {
        more("/etc/tor/torrc", "HiddenServiceDir /var/lib/tor/ssh\nHiddenServicePort 22\n");
        file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nMatch User x\n Port 99\n");
        sockets("0100007F:1F90 0A 33", "00000000:0016 0A 0");
        expect("HIGH ssh.shared-host-key");
        sockets("0100007F:1F90 0A 33", "0100007F:0016 0A 0");
        expect(NONE);
        // Without a table of sockets, what the settings say
        Files.delete(root.resolve("proc/net/tcp"));
        assertEquals("HIGH ssh.shared-host-key", ids(audit()));
        file("/etc/ssh/sshd_config.d/a.conf", "ListenAddress 127.0.0.1\nListenAddress [::1]:22\n");
        assertEquals(NONE, ids(audit()));
    }

    @Test
    public void aSecondSshdWithTheSameOrOtherKeys() throws IOException {
        file("/etc/tor/torrc", "HiddenServiceDir /var/lib/tor/ssh\nHiddenServicePort 22 127.0.0.1:2222\nHSLayer2Nodes A\n");
        file("/etc/ssh/sshd_config", "Port 22\n");
        file("/etc/ssh/onion", "Port 2222\nListenAddress 127.0.0.1\nHostKey /etc/ssh/onion_key\n");
        file("/proc/77/cmdline", "/usr/sbin/sshd\0-f\0/etc/ssh/onion\0");
        sockets("00000000:0016 0A 0", "0100007F:08AE 0A 0");
        assertEquals(NONE, ids(audit()));
        file("/etc/ssh/onion", "Port 2222\nListenAddress 127.0.0.1\n");
        assertEquals("HIGH ssh.shared-host-key", ids(audit()));
    }

    @Test
    public void copiesOfTheKey() throws IOException {
        file("/var/backups/old/renamed", KEY);
        expect("MEDIUM key.copy");
        Files.delete(root.resolve("var/backups/old/renamed"));
        file("/var/www/onion/x/key.bak", KEY);
        expect("HIGH key.copy");
        Files.delete(root.resolve("var/www/onion/x/key.bak"));
        file("/home/me/site/.git/index", "DIRC\0\0\0\2...tor/hs_ed25519_secret_key\0...");
        expect("HIGH key.copy");
        file("/home/me/site/.git/index", "DIRC\0\0\0\2...tor/hostname\0...");
        file("/home/me/relay/ed25519_master_id_secret_key", KEY);
        file("/home/me/text", "x".repeat(96));
        expect(NONE);
    }

    @Test
    public void connectionsPastTor() throws IOException {
        file("/proc/1/cmdline", "init\0");
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-k\0start\0");
        sockets("0100007F:1F90 0A 33", "00000000:0016 0A 0",
                "0501A8C0:9C40 01 110 057100CB:01BB", // tor's own
                "0501A8C0:0016 01 0 057100CB:9999",   // someone came in over SSH
                "0100007F:9C41 01 33 0100007F:0CEA",  // the web server and its database
                "0501A8C0:9C42 01 33 0601A8C0:0CEA"); // the same, in the local network
        expect(NONE);
        sockets("0100007F:1F90 0A 33", "0501A8C0:9C40 01 33 057100CB:01BB", "0501A8C0:9C41 02 " + other() + " 057100CB:0050");
        expect("LOW outbound.connection, MEDIUM outbound.connection");
        assertFalse(TextReport.of(audit()).contains("203.0.113"));
    }

    @Test
    public void connectionsOfInstancesOfTor() throws IOException {
        // As Debian's tor-instance-create names them
        more("/etc/passwd", "_tor-relay:x:111:111::/var/lib/tor-instances/relay:/bin/false\nme:x:" + other() + ":100::/home/me:/bin/sh\n");
        file("/etc/tor/instances/relay/torrc", "ORPort 9001\n");
        final String[] s = new String[61];
        s[0] = "0100007F:1F90 0A 33";
        for (int i = 1; i < s.length; i++) {
            s[i] = String.format("0501A8C0:%04X 01 111 057100CB:%04X", 40_000 + i, 9000 + i);
        }
        sockets(s);
        expect("MEDIUM torrc.relay");
        // Of others, one finding however many there are
        for (int i = 1; i < s.length; i++) {
            s[i] = s[i].replace(" 111 ", " " + other() + " ");
        }
        sockets(s);
        final Report r = audit();
        assertEquals("[user me]", r.groups().stream().filter(g -> g.finding().id().equals("outbound.connection"))
                .flatMap(g -> g.places().stream()).toList().toString());
    }

    @Test
    public void controlPort() throws IOException {
        final String torrc = java.nio.file.Files.readString(root.resolve("etc/tor/torrc"));
        for (String ok : List.of("ControlPort 0", "ControlPort unix:/run/tor/control", "ControlPort 9051\nCookieAuthentication 1",
                "ControlPort 9051\nHashedControlPassword 16:00")) {
            file("/etc/tor/torrc", torrc + "\n" + ok + "\n");
            expect(NONE);
        }
        file("/etc/tor/torrc", torrc + "\nControlPort 9051\n#CookieAuthentication 1\n");
        expect("MEDIUM torrc.control-port");
        // Debian sets it for its users
        file("/usr/share/tor/tor-service-defaults-torrc", "User debian-tor\nCookieAuthentication 1\n");
        expect(NONE);
        // A tor that is running tells whether it reads them
        file("/proc/1/cmdline", "init\0");
        file("/proc/50/cmdline", "/usr/bin/tor\0--defaults-torrc\0/usr/share/tor/tor-service-defaults-torrc\0-f\0/etc/tor/torrc\0");
        assertFalse(ids(audit()).contains("control-port"));
        file("/proc/50/cmdline", "/usr/bin/tor\0-f\0/etc/tor/torrc\0");
        assertTrue(ids(audit()).contains("control-port"));
    }

    @Test
    public void mail() throws IOException {
        file("/etc/postfix/main.cf", "inet_interfaces = loopback-only\ndefault_transport = error\nrelay_transport = error\n");
        file("/etc/exim4/update-exim4.conf.conf", "dc_eximconfig_configtype='local'\n");
        expect(NONE);
        file("/etc/postfix/main.cf", "#default_transport = error\nrelayhost = mail.example.org\n");
        expect("MEDIUM outbound.mail");
    }

    @Test
    public void firewalls() throws IOException {
        file("/etc/nftables.conf", "table inet f { chain i { type filter hook input priority 0; policy drop; }\n"
                + " chain o { type filter hook output priority 0; policy accept;\n ct state invalid drop\n } }\n");
        expect("LOW outbound.no-firewall");
        file("/etc/iptables/rules.v4", "*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n");
        assertTrue(TextReport.of(audit()), TextReport.of(audit()).contains("over IPv4, not IPv6"));
        file("/etc/iptables/rules.v6", "*filter\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -m owner --uid-owner 33 -j REJECT\nCOMMIT\n");
        expect(NONE);
        Files.delete(root.resolve("etc/iptables/rules.v4"));
        file("/etc/systemd/system/apache2.service.d/x.conf", "[Service]\nIPAddressDeny = any\nIPAddressAllow=localhost\n");
        expect(NONE);
    }

    @Test
    public void torOnAnotherMachine() throws IOException {
        Files.delete(root.resolve("etc/tor/torrc"));
        file("/etc/apache2/apache2.conf", "Listen 8080\n<Location /a>\nRequire local\n</Location>\n<Location /b>\nRequire ip 192.168\n</Location>\n");
        sockets("0501A8C0:1F90 0A 33");
        final Report r = audit(8080);
        assertEquals("MEDIUM apache.local-access", ids(r));
        assertTrue(TextReport.of(r).contains("/b") && !TextReport.of(r).contains("/a>"));
    }

    @Test
    public void saysWhenThereIsNothingToAudit() throws IOException {
        file("/etc/tor/torrc", "SocksPort 9050\n");
        try {
            Audit.run(new Audit.Settings(root, List.of(), List.of(), List.of(), List.of()), new Report("x"));
            fail();
        } catch (Audit.NoServiceException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("--torrc"));
        }
    }

    @Test
    public void leavesOutServersThatDoNotRun() throws IOException {
        file("/etc/apache2/mods-enabled/x.conf", "<Location /x>\nRequire local\n</Location>\n");
        expect("MEDIUM apache.local-access");
        file("/proc/1/cmdline", "init\0");
        expect(NONE);
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-k\0start\0");
        expect("MEDIUM apache.local-access");
        file("/proc/51/cmdline", "/usr/bin/tor\0-f\0/in/a/container\0");
        assertFalse(audit().isComplete());
    }

    @Test(timeout = 60_000)
    public void isNotCaughtInCircles() throws IOException {
        more("/etc/tor/torrc", "%include /etc/tor/torrc\n");
        file("/etc/apache2/mods-enabled/loop.conf", "Include mods-enabled/loop.conf\n");
        file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config\n");
        Files.createSymbolicLink(root.resolve("etc/passwd2"), Path.of("passwd2"));
        Files.createSymbolicLink(root.resolve("var/www/onion/up"), Path.of("/"));
        Files.delete(root.resolve("etc/passwd"));
        Files.createSymbolicLink(root.resolve("etc/passwd"), Path.of("passwd2"));
        final Report r = audit();
        assertFalse(r.isComplete());
        assertTrue(TextReport.of(r), TextReport.of(r).contains("include each other"));
    }

    @Test
    public void linksStayInTheCopy() throws IOException {
        // What the copy calls /secret is not this machine's
        final Path outside = folder.getRoot().toPath().resolveSibling(folder.getRoot().getName() + "-outside");
        Files.writeString(outside, "Listen 8080\n");
        try {
            Files.delete(root.resolve("etc/apache2/ports.conf"));
            Files.createSymbolicLink(root.resolve("etc/apache2/ports.conf"), outside);
            final Machine m = new Machine(root, new Report("x"));
            assertEquals(null, m.read("/etc/apache2/ports.conf"));
            assertEquals(null, m.read("/etc/apache2/../../../../" + outside));
            Files.createSymbolicLink(root.resolve("etc/link"), Path.of("/etc/../../etc/tor/torrc"));
            assertTrue(m.read("/etc/link").startsWith("HiddenServiceDir"));
        } finally {
            Files.delete(outside);
        }
    }

    private String notChecked() {
        final Report r = audit();
        assertEquals(TextReport.of(r), NONE, ids(r));
        return String.join("\n", r.notChecked());
    }

    @Test
    public void saysWhichServersItDoesNotKnow() throws IOException {
        assertFalse(notChecked().contains("none whose settings"));
        more("/etc/tor/torrc", "HiddenServicePort 81 127.0.0.1:9000\nHiddenServicePort 82 unix:/run/app.sock\n");
        sockets("0100007F:1F90 0A 33", "0100007F:2328 0A 1000");
        assertTrue(notChecked(), notChecked().contains("port 9000: its server is none") && notChecked().contains("/run/app.sock: its server"));
    }

    @Test
    public void readsTheSettingsThatAServerRunsWith() throws IOException {
        file("/srv/a.conf", "Listen 127.0.0.1:8080\n<Location /server-status>\nSetHandler server-status\nRequire local\n</Location>\n");
        file("/proc/1/cmdline", "init\0");
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-f\0/srv/a.conf\0-k\0start\0");
        expect("HIGH apache.local-access");
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-f\0/not/there.conf\0");
        assertFalse(audit().isComplete());
        // One that anyone started is not believed, and root's is still read
        file("/proc/51/cmdline", "apache2\0-f\0/srv/a.conf\0");
        file("/proc/51/status", "Uid:\t1000\t1000\t1000\t1000\n");
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-k\0start\0");
        assertTrue(notChecked(), notChecked().contains("not root started: /srv/a.conf"));
        nginx("server { listen 127.0.0.1:8080; }\n");
        file("/srv/n.conf", "http { server { listen 127.0.0.1:8080; allow 127.0.0.1; deny all; } }\n");
        file("/proc/50/cmdline", "nginx: master process /usr/sbin/nginx -c /srv/n.conf\0");
        expect("MEDIUM nginx.local-access");
    }

    @Test
    public void noOneCanSpeakForTor() throws IOException {
        file("/proc/1/cmdline", "init\0");
        file("/proc/50/cmdline", "/usr/sbin/apache2\0-k\0start\0");
        file("/proc/60/cmdline", "tor\0-f\0/home/me/torrc\0");
        file("/proc/60/status", "Uid:" + ("\t" + other()).repeat(4) + "\n");
        file("/home/me/torrc", "ORPort 9001\n");
        sockets("0100007F:1F90 0A 33", "0501A8C0:9C41 01 " + other() + " 057100CB:0050");
        final Report r = audit();
        assertEquals("LOW outbound.connection", ids(r));
        assertTrue(TextReport.of(r).contains("reads /home/me/torrc"));
        file("/proc/60/status", "Uid:\t110\t110\t110\t110\n");
        assertEquals("LOW outbound.connection, MEDIUM torrc.relay", ids(audit()));
    }

    @Test
    public void searchesWhatLinksOnTheSiteLeadTo() throws IOException {
        file("/data/files/k", KEY);
        file("/data/htaccess/.htaccess", "Require local\n");
        Files.createSymbolicLink(root.resolve("var/www/onion/nowhere"), Path.of("/gone"));
        expect(NONE);
        Files.createSymbolicLink(root.resolve("var/www/onion/files"), Path.of("/data/files"));
        Files.createSymbolicLink(root.resolve("var/www/onion/more"), Path.of("../../../data/htaccess"));
        expect("HIGH key.copy, MEDIUM apache.local-access");
        // Also where it was searched already, as no part of the site
        Files.delete(root.resolve("var/www/onion/files"));
        Files.delete(root.resolve("var/www/onion/more"));
        file("/home/me/pub/k", KEY);
        expect("MEDIUM key.copy");
        Files.createSymbolicLink(root.resolve("var/www/onion/me"), Path.of("/home/me/pub/k"));
        assertTrue(ids(audit()).contains("HIGH key.copy"));
    }

    @Test
    public void readsAnIndexInParts() throws IOException {
        for (int before : new int[] {0, 1024 * 1024 - 40, 1024 * 1024 - 10, 3_000_000}) {
            file("/home/me/x/.git/index", "DIRC\0\0\0\2" + "x".repeat(before) + "tor/hs_ed25519_secret_key\0" + "y".repeat(50));
            expect("HIGH key.copy");
        }
        file("/home/me/x/.git/index", "DIRC\0\0\0\4..tor/hs_ed25519_public_key\0" + "x".repeat(2_000_000) + "secret_key\0");
        expect("HIGH key.copy");
    }

    @Test
    public void firewallsThatAreNotInUse() throws IOException {
        Files.createDirectories(root.resolve("etc/systemd/system/sysinit.target.wants"));
        expect("LOW outbound.no-firewall");
        file("/etc/systemd/system/sysinit.target.wants/nftables.service", "");
        expect(NONE);
        file("/etc/nftables.conf", "table inet f { chain o { type filter hook output priority 0; policy accept;\n ip daddr 192.0.2.1 drop\n } }\n");
        expect("LOW outbound.no-firewall");
        file("/etc/nftables.conf", "table inet f { chain o { type filter hook output priority 0; policy accept;\n meta skuid 33 ip daddr != 127.0.0.0/8 drop\n } }\n");
        expect(NONE);
    }

    @Test
    public void settingsWithoutEnd() throws IOException {
        file("/etc/apache2/mods-enabled/x.conf", "<Location /a>\n".repeat(60_000));
        assertTrue(String.join("", audit().notChecked()).contains("blocks in each other"));
        final StringBuilder b = new StringBuilder("Define A0 xxxxxxxxxx\n");
        for (int i = 1; i < 60; i++) {
            b.append("Define A").append(i).append(" ${A").append(i - 1).append("}${A").append(i - 1).append("}\n");
        }
        file("/etc/apache2/mods-enabled/x.conf", b.toString());
        assertFalse(audit().isComplete());
    }

    @Test(timeout = 60_000)
    public void anHtaccessFileMadeToBeSlow() throws IOException {
        final String[] slow = {"SetEnvIf Remote_Addr ((.?){50}){50}x a\nRequire env a\n", "Require expr " + "!".repeat(8000) + "-R '10.0.0.0/8'\n",
            "RewriteCond %{REMOTE_ADDR} (((.*)*)*)*x [" + ",".repeat(8000) + "]\nRewriteRule ^ - [" + ",".repeat(8000) + "]\n",
            ("Require expr " + "REMOTE_ADDR && ".repeat(500) + "\n").repeat(8), "<Files x>\n".repeat(5000)};
        for (String s : slow) {
            file("/var/www/onion/.htaccess", s);
            audit();
        }
    }

    @Test
    public void whatAHostNameWithAPasswordIs() {
        assertEquals("api.example.org", Reach.elsewhere("https://user:secret@api.example.org/"));
    }

    @Test
    public void addresses() {
        assertEquals("127.0.0.1", Sockets.address("0100007F:0050").host());
        assertEquals("127.0.0.1", Sockets.address("0000000000000000FFFF00000100007F:0050").host());
        assertEquals(Address.Range.LOOPBACK, Sockets.address("00000000000000000000000001000000:0050").range());
        assertEquals(Address.Range.ALL, Sockets.address("00000000000000000000000000000000:0050").range());
        assertEquals(Address.Range.PUBLIC, Address.range("2001:db8::1"));
        assertEquals(Address.Range.PRIVATE, Address.range("fd00::1"));
        assertEquals(Address.Range.PRIVATE, Address.range("172.16.0.0/12"));
        assertEquals(Address.Range.PUBLIC, Address.range("172.32.0.1"));
        assertEquals(new Address("::1", 80), Address.parse("[::1]:80", 0));
        assertEquals(new Address("*", 8080), Address.parse("8080", 0));
        assertEquals(null, Address.parse("a:99999", 0));
    }
}
