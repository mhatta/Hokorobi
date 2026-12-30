package org.mhatta.hokorobi.plugin;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;

/** Where this machine is on the Internet: what none of its sites may show. */
final class Addresses {
    private Addresses() {}

    /** @param settings the router's: it keeps there what other routers saw, also from behind a NAT */
    static List<String> known(UnaryOperator<String> settings) {
        final List<InetAddress> all = new ArrayList<>();
        try {
            NetworkInterface.networkInterfaces().flatMap(NetworkInterface::inetAddresses).forEach(all::add);
        } catch (SocketException e) {
            // then only what the router knows
        }
        for (String name : List.of("i2np.lastIP", "i2np.lastIPv6", "i2np.udp.host")) {
            for (String s : String.valueOf(settings.apply(name)).split("[, ]+")) {
                // Digits and colons only: nothing that would be looked up
                if (s.matches("[0-9.]+|[0-9a-fA-F.]*:[0-9a-fA-F:.]*")) {
                    try {
                        all.add(InetAddress.getByName(s));
                    } catch (UnknownHostException e) {
                        // not an address after all
                    }
                }
            }
        }
        final Set<String> l = new LinkedHashSet<>();
        all.stream().filter(Addresses::isPublic).forEach(a -> l.add(a.getHostAddress().replaceFirst("%.*", "")));
        return List.copyOf(l);
    }

    /** Others are the same in many places, and tell nothing. */
    static boolean isPublic(InetAddress a) {
        final int[] b = new int[2];
        Arrays.setAll(b, i -> a.getAddress()[i] & 0xFF);
        final boolean shared = a instanceof Inet6Address ? (b[0] & 0xFE) == 0xFC : b[0] == 100 && (b[1] & 0xC0) == 64;
        return !(shared || a.isLoopbackAddress() || a.isAnyLocalAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress()
                || a.isMulticastAddress());
    }
}
