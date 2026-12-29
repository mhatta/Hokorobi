package org.mhatta.hokorobi;

import java.util.regex.Pattern;

/**
 * The network that a site is on.  Mistakes are the same on both, and the
 * checks tell them in Tor's words, which are changed here for I2P.
 */
public enum Network {
    TOR,
    I2P;

    private record Word(Pattern tor, String i2p) {}

    private static Word word(String tor, String i2p) {
        return new Word(Pattern.compile(tor), i2p);
    }

    /* The longer first */
    private static final Word[] WORDS = {
        word("\\ban onion (service|site)", "an I2P site"),
        word("\\bonion (service|site)", "I2P site"),
        word("\\ban onion address", "an I2P address"),
        word("\\bonion address", "I2P address"),
        word("\\bno HiddenServicePort\\b", "no tunnel"),
        word("\\bHiddenServicePort\\b", "the tunnel"),
        word("\\btor's SocksPort", "an outproxy"),
        word("\\bonly tor's user", "only the user of the I2P router"),
        word("\\bTor\\b(?! Browser|'s control)", "I2P"),
    };

    /** Text of a check in the words of this network. */
    String tell(String s) {
        String t = s;
        if (this == I2P) {
            for (Word w : WORDS) {
                t = w.tor().matcher(t).replaceAll(w.i2p());
            }
        }
        return t;
    }

    /** The network of an address; Tor for one that is of none. */
    public static Network of(String host) {
        return Text.lower(host).endsWith(".i2p") ? I2P : TOR;
    }
}
