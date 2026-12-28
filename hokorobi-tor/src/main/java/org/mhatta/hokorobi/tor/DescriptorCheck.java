package org.mhatta.hokorobi.tor;

import com.subgraph.orchid.OnionServiceInfo;

import org.mhatta.hokorobi.Finding;
import org.mhatta.hokorobi.Report;
import org.mhatta.hokorobi.Severity;

/** What the service's descriptor tells everyone who has the address. */
final class DescriptorCheck {
    /* tor has 3 unless told otherwise, and a few more for a moment when it starts */
    private static final int USUAL_POINTS = 3;
    private static final int MANY_POINTS = 6;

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
        // Numbers that change by themselves: as findings, they would be new in every scan
        final int points = info.getIntroductionPointCount();
        report.count("introduction points", points);
        report.count("descriptor lifetime in minutes", (int) Math.min(info.getLifetimeMinutes(), Integer.MAX_VALUE));
        if (info.hasProofOfWork()) {
            report.count("suggested effort", (int) Math.min(info.getPowSuggestedEffort(), Integer.MAX_VALUE));
        }
        if (points < USUAL_POINTS) {
            report.add(new Finding("tor.few-introduction-points", Severity.INFO, "The service has fewer introduction points than usual", host, "",
                    "Look again later: one may just be replaced.  If it stays so, see HiddenServiceNumIntroductionPoints in torrc, and tor's log."
                            + "  With one or two, the service is out of reach when their relays fail."));
        } else if (points >= MANY_POINTS) {
            report.add(new Finding("tor.many-introduction-points", Severity.INFO, "The service has more introduction points than most", host, "",
                    "Nothing, if you mean it.  Everyone who knows the address can see it, and take it for a service with several servers"
                            + " (Onionbalance) or with settings of its own."));
        }
        if (info.hasProofOfWork() && info.getPowSuggestedEffort() > 0) {
            report.add(new Finding("tor.pow-active", Severity.INFO, "The service asks its visitors for proof of work at the moment", host, "",
                    "It has more requests than it can take: from many visitors, or in an attack.  Look at tor's log and the load of the server."));
        }
    }
}
