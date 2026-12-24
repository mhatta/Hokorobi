package org.mhatta.hokorobi;

/** How much a finding matters, the least first. */
public enum Severity {
    /** Worth knowing; nothing to repair by itself. */
    INFO,
    /** Helps to fingerprint the server. */
    LOW,
    /** Can link the service to another identity, or shows more than it should. */
    MEDIUM,
    /** Can identify the server or its operator by itself, or gives away a secret. */
    HIGH
}
