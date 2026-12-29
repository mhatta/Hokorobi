package org.mhatta.hokorobi.audit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mhatta.hokorobi.Known;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.report.JsonReport;

/** Settings that make no sense: the audit must end, and with a report.  More of them: {@code -Dhokorobi.settings=N}. */
public class RandomSettingsTest {
    private static final Map<String, String> FILES = new LinkedHashMap<>();

    static {
        FILES.put("etc/tor/torrc", "HiddenServiceDir \"/var/lib/tor/s\"\nHiddenServicePort 80 127.0.0.1:80\nHiddenServicePort 22 unix:\"/run/s\"\n%include /etc/tor/*\nORPort [::]:9001\n\\\n");
        FILES.put("etc/apache2/apache2.conf", "ServerRoot \"/etc/apache2\"\nListen [::1]:80\nDefine X ${X}\nInclude ${X}*.conf\n<IfModule !mod_x.c>\n<VirtualHost *:80 [::1]>\nServerAlias a.example.org\n"
                + "<RequireAll>\nRequire ip ::1 127.0.0.1/8\n</RequireAll>\nProxyPass / \"http://127.0.0.1:81/\"\nRewriteRule ^ http://[::1]:82/ [P]\n</VirtualHost>\n</IfModule>\nAlias /a \"/b\\\"\"\n");
        FILES.put("etc/nginx/nginx.conf", "http { include *.conf; upstream u { server unix:/a; server 127.0.0.1:83 weight=1; }\nserver { listen [::1]:80 default_server; server_name ~^x$ a.example.org;\n"
                + " location ~ \"a{2}\" { allow 127.0.0.1; deny all; proxy_pass http://u/${b}; if ($remote_addr ~ 127\\.0) { return 1; } } x_by_lua_block { {} } } }\n");
        FILES.put("etc/haproxy/haproxy.cfg", "frontend f\n bind :80,ipv6@[::1]:81 ssl\n acl a src 127.0.0.0/8 ::1\n stats enable\n server a 127.0.0.1:84\n");
        FILES.put("etc/ssh/sshd_config", "Port 80\nListenAddress [::1]:22\nInclude *\nMatch all\nHostKey=/a\n");
        FILES.put("etc/grafana/grafana.ini", "[server]\nhttp_port = 81\n[auth.proxy]\nenabled = true\n");
        FILES.put("etc/nftables.conf", "table a { chain o { type filter hook output priority 0; policy drop; } }\n");
        FILES.put("etc/passwd", "a:x:33:33::/:\n");
        FILES.put("var/lib/i2p/i2p-config/i2ptunnel.config", "tunnel.0.type=server\ntunnel.0.targetHost=::1\ntunnel.0.targetPort=80\ntunnel.0.privKeyFile=a.dat\n"
                + "tunnel.1.type=httpserver\ntunnel.1.targetHost=127.0.0.1\ntunnel.1.targetPort=82\ntunnel.1.spoofedHost=a.example.org\ntunnel.1.option.targetForPort.443=a:1\n");
        FILES.put("var/lib/i2p/i2p-config/clients.config", "clientApp.0.main=net.i2p.router.web.RouterConsoleRunner\nclientApp.0.args=7657 ::1,0.0.0.0 -s 81 ./a/\n"
                + "clientApp.1.main=net.i2p.sam.SAMBridge\nclientApp.1.args=sam.keys 0.0.0.0 80 a=b\n");
        FILES.put("var/lib/i2p/i2p-config/a.dat", "k".repeat(700));
        FILES.put("etc/i2pd/i2pd.conf", "sam.address = ::\ndatadir = /var/lib/i2pd\n[http]\naddress = 0.0.0.0\nport = 80\nauth = true\n");
        FILES.put("etc/i2pd/tunnels.conf", "[a]\ntype = http\nhost = 127.0.0.1\nport = 80\nkeys = a.dat\nhostoverride = a.example.org\n[b]\ntype = client\naddress = ::\nport = 81\n");
        FILES.put("proc/net/tcp", "  0: 0100007F:0050 00000000:0000 0A 0:0 0:0 0 33 0 1\n  1: 0501A8C0:9C40 057100CB:01BB 01 0:0 0:0 0 33 0 1\n");
        FILES.put("proc/1/cmdline", "/usr/sbin/sshd\0-f\0/etc/ssh/sshd_config\0");
        FILES.put("var/www/.htaccess", "Require local\n");
    }

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void everyAuditEndsWithAReport() throws IOException {
        final int n = Integer.getInteger("hokorobi.settings", 300);
        for (int seed = 0; seed < n; seed++) {
            final Random random = new Random(seed);
            for (Map.Entry<String, String> e : FILES.entrySet()) {
                final Path p = folder.getRoot().toPath().resolve(e.getKey());
                Files.createDirectories(p.getParent());
                Files.write(p, changed(e.getValue(), random).getBytes(StandardCharsets.ISO_8859_1));
            }
            final Report r = new Report("x");
            try {
                Audit.run(new Audit.Settings(folder.getRoot().toPath(), List.of(), List.of(80), List.of(), List.of()), r);
                new Known(JsonReport.of(r), List.of());
            } catch (Audit.NoServiceException e) {
                throw new AssertionError("a port was given", e);
            } catch (RuntimeException | StackOverflowError e) {
                throw new AssertionError("seed " + seed, e);
            }
        }
    }

    private static String changed(String s, Random random) {
        final StringBuilder b = new StringBuilder(s);
        for (int i = random.nextInt(6); i > 0 && b.length() > 2; i--) {
            final int at = random.nextInt(b.length());
            final int to = Math.min(b.length(), at + 1 + random.nextInt(20));
            switch (random.nextInt(5)) {
                case 0 -> b.delete(at, to);
                case 1 -> b.insert(at, b.substring(at, to));
                case 2 -> b.insert(at, "\"'\\{}<>[]();#$*?\n\0:/%".charAt(random.nextInt(20)));
                case 3 -> b.setCharAt(at, (char) random.nextInt(256));
                default -> b.insert(at, b.substring(at, to).repeat(random.nextInt(400)));
            }
        }
        return b.toString();
    }
}
