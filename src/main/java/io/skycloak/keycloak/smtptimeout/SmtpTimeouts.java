package io.skycloak.keycloak.smtptimeout;

import java.util.Map;

/**
 * Decides the connect, read and write timeouts of a send.
 *
 * <p>Keycloak sends mail while the request's database transaction is still open, so a mail
 * server that accepts a connection and never answers keeps a pooled connection "idle in
 * transaction" for as long as the send waits. Every wait is therefore bounded by {@link #CAP_MILLIS}.
 * A realm may ask for something shorter, with the optional SMTP attributes below (milliseconds),
 * and keeps it. A missing, unparseable, zero, negative or longer value falls back to the cap.
 */
final class SmtpTimeouts {

    /** Longest any one of connect, read and write may wait. */
    static final int CAP_MILLIS = 5_000;

    static final String CONNECT_KEY = "connectionTimeout";
    static final String READ_KEY = "timeout";
    static final String WRITE_KEY = "writeTimeout";

    private SmtpTimeouts() {
    }

    static int connectMillis(Map<String, String> realmSmtp) {
        return effective(realmSmtp.get(CONNECT_KEY));
    }

    static int readMillis(Map<String, String> realmSmtp) {
        return effective(realmSmtp.get(READ_KEY));
    }

    static int writeMillis(Map<String, String> realmSmtp) {
        return effective(realmSmtp.get(WRITE_KEY));
    }

    static int effective(String realmValue) {
        if (realmValue == null) {
            return CAP_MILLIS;
        }
        try {
            long requested = Long.parseLong(realmValue.trim());
            // 0 means "wait forever" to the mail library, which is exactly what the cap exists to stop.
            if (requested <= 0 || requested > CAP_MILLIS) {
                return CAP_MILLIS;
            }
            return (int) requested;
        } catch (NumberFormatException e) {
            return CAP_MILLIS;
        }
    }
}
