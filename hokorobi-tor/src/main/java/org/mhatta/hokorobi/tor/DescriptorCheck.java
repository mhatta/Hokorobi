package org.mhatta.hokorobi.tor;

import com.subgraph.orchid.OnionServiceInfo;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** What the service's descriptor tells everyone who has the address. */
final class DescriptorCheck {
    private DescriptorCheck() {}

    static void check(OnionServiceInfo info, String host, Report report) {
        if (info.isSingleOnionService()) {
            report.add(new Finding("tor.single-onion", Severity.HIGH, "The service is not anonymous: it is a single onion service",
                    host, "", "If its location should be hidden, remove HiddenServiceSingleHopMode and"
                            + " HiddenServiceNonAnonymousMode from torrc and make a new onion address: the relays that"
                            + " the service connected to have seen where it is.  If the site is public anyway, this is fine."));
        }
        if (info.isClientAuthUsed()) {
            report.add(new Finding("tor.client-auth", Severity.INFO, "The service uses client authorization", host, "",
                    "Nothing: visitors without a key cannot reach anything listed here."));
        }
        if (!info.hasProofOfWork()) {
            report.add(new Finding("tor.no-pow", Severity.INFO, "The service does not offer proof of work", host, "",
                    "Your choice.  HiddenServicePoWDefensesEnabled 1 helps the service to stay up under a denial of service"
                            + " attack (tor 0.4.8 and later, built with the GPL modules).  But then everyone can follow how"
                            + " hard its puzzle is during an attack, and whoever has records of the traffic of many servers"
                            + " could find the one that fits (arxiv.org/abs/2610.15198)."));
        }
    }
}
