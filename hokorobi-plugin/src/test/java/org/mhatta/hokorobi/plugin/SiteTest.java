package org.mhatta.hokorobi.plugin;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import net.i2p.client.I2PClientFactory;
import net.i2p.crypto.SigType;

public class SiteTest {
    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();
    private final List<String> problems = new ArrayList<>();

    /** Makes a key as a router would, and returns the address. */
    static String key(Path file) throws Exception {
        Files.createDirectories(file.getParent());
        try (OutputStream out = Files.newOutputStream(file)) {
            return I2PClientFactory.createClient().createDestination(out, SigType.EdDSA_SHA512_Ed25519).toBase32();
        }
    }

    private Path dir() {
        return folder.getRoot().toPath();
    }

    private void file(String name, String text) throws IOException {
        final Path p = dir().resolve(name);
        Files.createDirectories(p.getParent());
        Files.writeString(p, text);
    }

    private String all() {
        problems.clear();
        return Site.all(dir(), problems).stream().map(s -> s.name() + " " + s.host()).collect(Collectors.joining(", "));
    }

    @Test
    public void readsAFileForEachTunnel() throws Exception {
        assertEquals("", all());
        final String a = key(dir().resolve("eepsite/a.dat"));
        final String b = key(dir().resolve("b.dat"));
        file("i2ptunnel.config", "tunnel.0.name=old\ntunnel.0.type=httpserver\ntunnel.0.privKeyFile=b.dat\n"); // no longer read
        file("i2ptunnel.config.d/00-a-i2ptunnel.config", "name=a\ntype=httpserver\nprivKeyFile=eepsite/a.dat\nspoofedHost=mysite.i2p\n");
        file("i2ptunnel.config.d/01-b-i2ptunnel.config", "name=b & c\ntype=server\nprivKeyFile=" + dir().resolve("b.dat") + "\nspoofedHost=Shop.i2p\n");
        file("i2ptunnel.config.d/02-c-i2ptunnel.config", "name=proxy\ntype=httpclient\n");
        file("i2ptunnel.config.d/03-d-i2ptunnel.config", "name=irc\ntype=ircserver\nprivKeyFile=b.dat\n");
        file("i2ptunnel.config.d/04-e-i2ptunnel.config", "name=same key\ntype=server\nprivKeyFile=b.dat\n");
        assertEquals("a " + a + ", b & c shop.i2p", all());
        assertEquals(List.of(), problems);
        final List<Site> l = Site.all(dir(), problems);
        assertEquals(b, l.get(1).address());
        assertEquals(52, l.get(1).key().length());
        assertTrue(l.get(1).key(), l.get(1).key().matches("[a-z2-7]+"));
    }

    @Test
    public void readsTheOldFile() throws Exception {
        final String a = key(dir().resolve("a.dat"));
        file("i2ptunnel.config", "tunnel.0.name=proxy\ntunnel.0.type=client\ntunnel.12.name=a\ntunnel.12.type=httpbidirserver\ntunnel.12.privKeyFile=a.dat\n"
                + "tunnel.12.startOnLoad=false\ntunnel.99999999999.type=server\n");
        assertEquals("a " + a, all());
        assertTrue(Site.all(dir(), problems).get(0).startsLater());
    }

    @Test
    public void tellsWhatItCannotRead() throws Exception {
        file("short.dat", "no key");
        file("i2ptunnel.config.d/0.config", "name=short\ntype=server\nprivKeyFile=short.dat\n");
        file("i2ptunnel.config.d/1.config", "name=none\ntype=server\nprivKeyFile=none.dat\n");
        file("i2ptunnel.config.d/2.config", "name=I2P webserver\ntype=httpserver\nprivKeyFile=eepsite/eepPriv.dat\nstartOnLoad=false\n");
        file("i2ptunnel.config.d/3.config", "type=server\n");
        file("i2ptunnel.config.d/4.config", "type=server\nprivKeyFile=\\u0000\n");
        assertEquals("", all());
        assertEquals(problems.toString(), 4, problems.size());
    }

    @Test
    public void knowsWhichAddressesArePublic() throws Exception {
        for (String s : Arrays.asList("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.1.1", "169.254.1.1", "0.0.0.0", "::1", "fe80::1", "fd00::1")) {
            assertTrue(s, !Addresses.isPublic(InetAddress.getByName(s)));
        }
        for (String s : Arrays.asList("8.8.8.8", "100.1.2.3", "2001:4860:4860::8888")) {
            assertTrue(s, Addresses.isPublic(InetAddress.getByName(s)));
        }
        final List<String> l = Addresses.known(n -> n.equals("i2np.lastIP") ? "203.0.113.9" : n.equals("i2np.lastIPv6") ? "2001:db8:1::2" : n.equals("i2np.udp.host")
                ? "10.0.0.1, name.example.org,198.51.100.3" : null);
        assertTrue(l.toString(), l.containsAll(List.of("203.0.113.9", "2001:db8:1:0:0:0:0:2", "198.51.100.3")));
        assertTrue(l.toString(), !l.contains("10.0.0.1"));
    }
}
